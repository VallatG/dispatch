use std::{
    collections::HashMap,
    fmt::{Display, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroUsize,
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use color_eyre::Help;
use eyre::{Context, Result};
use network_interface::{NetworkInterface, NetworkInterfaceConfig};

use crate::{
    net::{bind_socket, find_interface_index, get_valid_addresses},
    routing::{RouteDecision, RoutingRules},
    stats::{InterfaceStats, StatsRegistry},
};

const FAILURE_THRESHOLD: u32 = 3;
const QUARANTINE_DURATION: Duration = Duration::from_secs(15);
const REFRESH_DEBOUNCE: Duration = Duration::from_secs(3);
const STICKY_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_STICKY_ENTRIES: usize = 2048;

#[derive(Clone, Debug)]
pub struct ResolveOutcome {
    pub resolved: Vec<WeightedAddress>,
    pub missing: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct EndpointControlSnapshot {
    pub ip: IpAddr,
    pub label: String,
    pub weight: usize,
    pub effective_weight: usize,
    pub paused: bool,
    pub quarantined: bool,
    pub ewma_connect_ms: Option<f64>,
    pub active: usize,
    pub total: u64,
    pub failed: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum DispatchStrategy {
    /// Smooth Weighted Round Robin (interleaves connections evenly according to weights)
    #[default]
    SmoothWrr,
    /// Classic Weighted Round Robin (bursts of N connections per interface)
    Wrr,
    /// Weighted Least Connections (prefers the interface with fewest active connections per weight)
    LeastConn,
    /// Adaptive weighting based on measured throughput and TCP connect latency
    Adaptive,
}

impl Display for DispatchStrategy {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            DispatchStrategy::SmoothWrr => f.write_str("smooth-wrr"),
            DispatchStrategy::Wrr => f.write_str("wrr"),
            DispatchStrategy::LeastConn => f.write_str("least-conn"),
            DispatchStrategy::Adaptive => f.write_str("adaptive"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalEndpoint {
    pub ip: IpAddr,
    pub if_index: Option<u32>,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawWeightedAddress {
    interface: RawInterface,
    weight: NonZeroUsize,
}

impl RawWeightedAddress {
    pub fn weight(&self) -> NonZeroUsize {
        self.weight
    }
}

impl FromStr for RawWeightedAddress {
    type Err = eyre::Report;

    fn from_str(src: &str) -> Result<Self> {
        let mut items = src.split('/');

        let raw_interface = items
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| eyre::eyre!("Empty interface or IP address in `{}`", src))?;

        let interface: RawInterface = raw_interface.parse()?;

        let weight = match items.next() {
            Some(priority) => priority
                .parse::<NonZeroUsize>()
                .with_context(|| format!("Invalid weight `{}` in `{}`", priority, src))?,
            None => NonZeroUsize::new(1).unwrap(),
        };

        if items.next().is_some() {
            return Err(eyre::eyre!(
                "Invalid address format `{}`: expected `<address>[/priority]`",
                src
            ));
        }

        Ok(RawWeightedAddress { interface, weight })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawInterface(String);

impl RawInterface {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RawInterface {
    type Err = eyre::Report;

    fn from_str(src: &str) -> Result<Self> {
        Ok(RawInterface(src.to_string()))
    }
}

impl Display for RawInterface {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        self.0.fmt(f)
    }
}

#[derive(Clone, Debug)]
pub enum Interface {
    Named {
        name: String,
        if_index: Option<u32>,
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
    },
    Ip {
        ip: IpAddr,
        if_index: Option<u32>,
    },
}

#[derive(Clone, Debug)]
pub struct WeightedAddress {
    interface: Interface,
    weight: NonZeroUsize,
}

fn find_named_interface<'a>(
    name: &str,
    exact_map: &HashMap<&'a str, &'a NetworkInterface>,
    interfaces: &'a [NetworkInterface],
) -> Option<&'a NetworkInterface> {
    exact_map.get(name).copied().or_else(|| {
        interfaces
            .iter()
            .find(|iface| iface.name.eq_ignore_ascii_case(name))
    })
}

impl WeightedAddress {
    pub fn resolve(addresses: Vec<RawWeightedAddress>, ipv4_only: bool) -> Result<ResolveOutcome> {
        let interfaces = NetworkInterface::show()?;
        let outcome = Self::resolve_with_interfaces(&addresses, &interfaces, ipv4_only, true)?;
        if outcome.resolved.is_empty() {
            return Err(eyre::eyre!(
                "No configured network interfaces or IP addresses are currently available: {}",
                outcome.missing.join(", ")
            )
            .suggestion("Run `dispatch list` to inspect available interfaces."));
        }
        Ok(outcome)
    }

    fn resolve_with_interfaces(
        addresses: &[RawWeightedAddress],
        interfaces: &[NetworkInterface],
        ipv4_only: bool,
        strict: bool,
    ) -> Result<ResolveOutcome> {
        let filtered_interfaces: Vec<&NetworkInterface> = interfaces
            .iter()
            .filter(|iface| !crate::net::is_dispatch_tun_interface(iface))
            .collect();
        let interfaces_by_name = filtered_interfaces
            .iter()
            .map(|interface| (interface.name.as_str(), *interface))
            .collect::<HashMap<_, _>>();
        let owned_filtered: Vec<NetworkInterface> =
            filtered_interfaces.into_iter().cloned().collect();

        let mut resolved = Vec::with_capacity(addresses.len());
        let mut missing = Vec::new();

        'interfaces: for RawWeightedAddress { interface, weight } in addresses {
            if let Some(net_interface) =
                find_named_interface(interface.as_str(), &interfaces_by_name, &owned_filtered)
            {
                let mut ipv4_addrs = vec![];
                let mut ipv6_addrs = vec![];

                for addr in get_valid_addresses(&net_interface.addr) {
                    match addr {
                        IpAddr::V4(v4) => ipv4_addrs.push(v4),
                        IpAddr::V6(v6) => ipv6_addrs.push(v6),
                    }
                }

                let ipv4 = ipv4_addrs.into_iter().next();
                let ipv6 = if ipv4_only {
                    None
                } else {
                    ipv6_addrs.into_iter().next()
                };

                if ipv4.is_none() && ipv6.is_none() {
                    missing.push(format!("{} (no usable IP address)", net_interface.name));
                    continue 'interfaces;
                }

                let if_index = (net_interface.index != 0).then_some(net_interface.index);

                resolved.push(WeightedAddress {
                    interface: Interface::Named {
                        name: net_interface.name.clone(),
                        if_index,
                        ipv4,
                        ipv6,
                    },
                    weight: *weight,
                });
                continue 'interfaces;
            }

            match interface.as_str().parse::<IpAddr>() {
                Ok(ip) => {
                    if ipv4_only && ip.is_ipv6() {
                        if strict {
                            return Err(eyre::eyre!(
                                "IPv6 address `{}` cannot be used with --ipv4-only",
                                ip
                            ));
                        }
                        continue 'interfaces;
                    }
                    let if_index = find_interface_index(ip, interfaces);
                    if bind_socket(ip, if_index).is_err() {
                        missing.push(format!("{ip} (currently unavailable)"));
                        continue 'interfaces;
                    }
                    resolved.push(WeightedAddress {
                        interface: Interface::Ip { ip, if_index },
                        weight: *weight,
                    });
                }
                Err(_) => {
                    missing.push(format!("{} (interface not found)", interface.as_str()));
                }
            }
        }

        Ok(ResolveOutcome { resolved, missing })
    }

    pub fn to_endpoints(&self) -> Vec<(LocalEndpoint, NonZeroUsize)> {
        let mut out = Vec::new();
        match &self.interface {
            Interface::Named {
                name,
                if_index,
                ipv4,
                ipv6,
            } => {
                if let Some(ipv4) = ipv4 {
                    out.push((
                        LocalEndpoint {
                            ip: IpAddr::V4(*ipv4),
                            if_index: *if_index,
                            label: name.clone(),
                        },
                        self.weight,
                    ));
                }
                if let Some(ipv6) = ipv6 {
                    out.push((
                        LocalEndpoint {
                            ip: IpAddr::V6(*ipv6),
                            if_index: *if_index,
                            label: name.clone(),
                        },
                        self.weight,
                    ));
                }
            }
            Interface::Ip { ip, if_index } => {
                out.push((
                    LocalEndpoint {
                        ip: *ip,
                        if_index: *if_index,
                        label: ip.to_string(),
                    },
                    self.weight,
                ));
            }
        }
        out
    }
}

impl Display for WeightedAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        match &self.interface {
            Interface::Named {
                name, ipv4, ipv6, ..
            } => {
                f.write_fmt(format_args!("{name}/{}", self.weight))?;
                if let Some(ipv4) = ipv4 {
                    f.write_fmt(format_args!(" ({ipv4})"))?;
                }
                if let Some(ipv6) = ipv6 {
                    f.write_fmt(format_args!(" ({ipv6})"))?;
                }
            }
            Interface::Ip { ip, if_index } => {
                f.write_fmt(format_args!("{ip}/{}", self.weight))?;
                if let Some(idx) = if_index {
                    f.write_fmt(format_args!(" [if#{idx}]"))?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct EndpointEntry {
    endpoint: LocalEndpoint,
    weight: usize,
    effective_weight: usize,
    current_weight: i128,
    paused: bool,
    ewma_connect_ms: Option<f64>,
    ewma_throughput_bps: f64,
    last_sample_bytes: u64,
    last_sample_at: Instant,
    consecutive_failures: u32,
    unhealthy_until: Option<Instant>,
    stats: Option<Arc<InterfaceStats>>,
}

impl EndpointEntry {
    fn is_healthy(&self, now: Instant) -> bool {
        self.unhealthy_until.is_none_or(|until| now >= until)
    }

    fn is_selectable(&self, now: Instant) -> bool {
        !self.paused && self.is_healthy(now)
    }

    fn active_weight(&self, strategy: DispatchStrategy) -> usize {
        match strategy {
            DispatchStrategy::Adaptive => self.effective_weight.max(1),
            _ => self.weight.max(1),
        }
    }

    fn control_snapshot(&self, now: Instant) -> EndpointControlSnapshot {
        let (active, total, failed, bytes_rx, bytes_tx) = match &self.stats {
            Some(s) => {
                let snap = s.snapshot();
                (
                    snap.active,
                    snap.total,
                    snap.failed,
                    snap.bytes_rx,
                    snap.bytes_tx,
                )
            }
            None => (0, 0, 0, 0, 0),
        };
        EndpointControlSnapshot {
            ip: self.endpoint.ip,
            label: self.endpoint.label.clone(),
            weight: self.weight,
            effective_weight: self.effective_weight,
            paused: self.paused,
            quarantined: !self.is_healthy(now),
            ewma_connect_ms: self.ewma_connect_ms,
            active,
            total,
            failed,
            bytes_rx,
            bytes_tx,
        }
    }
}

#[derive(Debug)]
struct PoolState {
    entries: Vec<EndpointEntry>,
    rr_idx: usize,
    rr_count: usize,
}

impl PoolState {
    fn new(entries: Vec<EndpointEntry>) -> Self {
        Self {
            entries,
            rr_idx: 0,
            rr_count: 0,
        }
    }

    fn ordered_with_preferred(&self, preferred_idx: usize, now: Instant) -> Vec<LocalEndpoint> {
        let mut selectable = Vec::with_capacity(self.entries.len());
        let mut fallback = Vec::new();
        for (idx, entry) in self.entries.iter().enumerate() {
            if idx == preferred_idx {
                continue;
            }
            if entry.is_selectable(now) {
                selectable.push(idx);
            } else {
                fallback.push(idx);
            }
        }

        let mut ordered = Vec::with_capacity(self.entries.len());
        ordered.push(self.entries[preferred_idx].endpoint.clone());
        for idx in selectable.into_iter().chain(fallback) {
            ordered.push(self.entries[idx].endpoint.clone());
        }
        ordered
    }

    fn dispatch_pinned(&self, target: &str, now: Instant) -> Option<Vec<LocalEndpoint>> {
        let mut matched_selectable = Vec::new();
        let mut matched_other = Vec::new();
        let mut other_selectable = Vec::new();
        let mut other_fallback = Vec::new();

        for (idx, entry) in self.entries.iter().enumerate() {
            let is_match = entry.endpoint.label.eq_ignore_ascii_case(target)
                || entry.endpoint.ip.to_string() == target;
            let selectable = entry.is_selectable(now);
            match (is_match, selectable) {
                (true, true) => matched_selectable.push(idx),
                (true, false) => matched_other.push(idx),
                (false, true) => other_selectable.push(idx),
                (false, false) => other_fallback.push(idx),
            }
        }

        if matched_selectable.is_empty() && matched_other.is_empty() {
            return None;
        }

        let mut ordered = Vec::with_capacity(self.entries.len());
        for idx in matched_selectable
            .into_iter()
            .chain(other_selectable)
            .chain(matched_other)
            .chain(other_fallback)
        {
            ordered.push(self.entries[idx].endpoint.clone());
        }
        Some(ordered)
    }

    fn find_selectable_by_ip(&self, ip: IpAddr, now: Instant) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.endpoint.ip == ip && entry.is_selectable(now))
    }

    fn dispatch_candidates(
        &mut self,
        strategy: DispatchStrategy,
        now: Instant,
    ) -> Vec<LocalEndpoint> {
        let mut selectable_indices = Vec::with_capacity(self.entries.len());
        let mut fallback_indices = Vec::new();

        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.is_selectable(now) {
                selectable_indices.push(idx);
            } else {
                fallback_indices.push(idx);
            }
        }

        let (active_indices, rest_indices) = if selectable_indices.is_empty() {
            // If all endpoints are paused/quarantined, fall back to non-paused first, then all.
            let unpaused: Vec<usize> = self
                .entries
                .iter()
                .enumerate()
                .filter_map(|(i, e)| (!e.paused).then_some(i))
                .collect();
            if !unpaused.is_empty() {
                let paused: Vec<usize> = self
                    .entries
                    .iter()
                    .enumerate()
                    .filter_map(|(i, e)| e.paused.then_some(i))
                    .collect();
                (unpaused, paused)
            } else {
                ((0..self.entries.len()).collect(), Vec::new())
            }
        } else {
            (selectable_indices, fallback_indices)
        };

        let chosen_pos = if active_indices.len() == 1 {
            0
        } else {
            match strategy {
                DispatchStrategy::SmoothWrr | DispatchStrategy::Adaptive => {
                    self.pick_smooth_wrr(&active_indices, strategy)
                }
                DispatchStrategy::Wrr => self.pick_classic_wrr(&active_indices),
                DispatchStrategy::LeastConn => self.pick_least_conn(&active_indices),
            }
        };

        let mut ordered = Vec::with_capacity(self.entries.len());
        for offset in 0..active_indices.len() {
            let idx = active_indices[(chosen_pos + offset) % active_indices.len()];
            ordered.push(self.entries[idx].endpoint.clone());
        }
        for idx in rest_indices {
            ordered.push(self.entries[idx].endpoint.clone());
        }

        ordered
    }

    fn pick_smooth_wrr(&mut self, active_indices: &[usize], strategy: DispatchStrategy) -> usize {
        let mut total_weight: i128 = 0;
        let mut best_pos = 0;
        let mut best_weight = i128::MIN;

        for (pos, &idx) in active_indices.iter().enumerate() {
            let entry = &mut self.entries[idx];
            let weight = entry.active_weight(strategy) as i128;
            entry.current_weight += weight;
            total_weight += weight;
            if entry.current_weight > best_weight {
                best_weight = entry.current_weight;
                best_pos = pos;
            }
        }

        let chosen_idx = active_indices[best_pos];
        self.entries[chosen_idx].current_weight -= total_weight;
        best_pos
    }

    fn pick_classic_wrr(&mut self, active_indices: &[usize]) -> usize {
        if self.rr_idx >= active_indices.len() {
            self.rr_idx = 0;
            self.rr_count = 0;
        }

        let chosen_pos = self.rr_idx;
        let chosen_weight = self.entries[active_indices[chosen_pos]].weight;

        self.rr_count += 1;
        if self.rr_count >= chosen_weight {
            self.rr_count = 0;
            self.rr_idx = (self.rr_idx + 1) % active_indices.len();
        }

        chosen_pos
    }

    fn pick_least_conn(&self, active_indices: &[usize]) -> usize {
        let mut best_pos = 0;
        let first = &self.entries[active_indices[0]];
        let mut best_active = first.stats.as_ref().map_or(0u128, |s| s.active() as u128);
        let mut best_weight = first.weight as u128;

        for (pos, &idx) in active_indices.iter().enumerate().skip(1) {
            let entry = &self.entries[idx];
            let active = entry.stats.as_ref().map_or(0u128, |s| s.active() as u128);
            let weight = entry.weight as u128;
            if (active + 1) * best_weight < (best_active + 1) * weight {
                best_pos = pos;
                best_active = active;
                best_weight = weight;
            }
        }

        best_pos
    }

    fn update_adaptive_weights(&mut self, now: Instant) {
        if self.entries.is_empty() {
            return;
        }

        let mut raw_scores = Vec::with_capacity(self.entries.len());
        let mut max_throughput = 0.0f64;

        for entry in &mut self.entries {
            let total_bytes = entry.stats.as_ref().map_or(0, |s| {
                let snap = s.snapshot();
                snap.bytes_rx.saturating_add(snap.bytes_tx)
            });
            let elapsed = now.duration_since(entry.last_sample_at).as_secs_f64();
            if elapsed >= 0.25 {
                let delta_bytes = total_bytes.saturating_sub(entry.last_sample_bytes);
                let sample_bps = delta_bytes as f64 / elapsed;
                entry.ewma_throughput_bps = 0.65 * entry.ewma_throughput_bps + 0.35 * sample_bps;
                entry.last_sample_bytes = total_bytes;
                entry.last_sample_at = now;
            }
            if entry.ewma_throughput_bps > max_throughput {
                max_throughput = entry.ewma_throughput_bps;
            }
        }

        for entry in &self.entries {
            let latency_ms = entry.ewma_connect_ms.unwrap_or(50.0);
            let latency_factor = 1.0 / (1.0 + (latency_ms / 150.0));
            let throughput_factor = if max_throughput > 1024.0 {
                // Keep a 15% exploration floor so slower/idle links still get sampled.
                0.15 + 0.85 * (entry.ewma_throughput_bps / max_throughput)
            } else {
                1.0
            };
            let base = entry.weight.max(1) as f64;
            raw_scores.push(base * throughput_factor * latency_factor);
        }

        let sum_scores: f64 = raw_scores.iter().sum();
        if sum_scores <= f64::EPSILON {
            for entry in &mut self.entries {
                entry.effective_weight = entry.weight.max(1);
            }
            return;
        }

        for (entry, score) in self.entries.iter_mut().zip(raw_scores) {
            let scaled = ((score / sum_scores) * 100.0).round() as usize;
            entry.effective_weight = scaled.clamp(1, 100);
        }
    }

    fn report_connect_latency(&mut self, ip: IpAddr, latency: Duration) {
        let sample_ms = latency.as_secs_f64() * 1000.0;
        for entry in &mut self.entries {
            if entry.endpoint.ip == ip {
                entry.ewma_connect_ms = Some(match entry.ewma_connect_ms {
                    Some(prev) => 0.7 * prev + 0.3 * sample_ms,
                    None => sample_ms,
                });
            }
        }
    }

    fn report_success(&mut self, ip: IpAddr) {
        for entry in &mut self.entries {
            if entry.endpoint.ip == ip {
                if entry.unhealthy_until.is_some() {
                    tracing::info!(
                        "Interface {} ({}) recovered and returned to active pool",
                        entry.endpoint.label,
                        ip
                    );
                }
                entry.consecutive_failures = 0;
                entry.unhealthy_until = None;
            }
        }
    }

    fn report_failure(&mut self, ip: IpAddr, immediate_quarantine: bool, now: Instant) {
        for entry in &mut self.entries {
            if entry.endpoint.ip == ip {
                if let Some(stats) = &entry.stats {
                    stats.record_failure();
                }
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                let was_quarantined = entry.unhealthy_until.is_some_and(|until| now < until);
                if immediate_quarantine || entry.consecutive_failures >= FAILURE_THRESHOLD {
                    entry.unhealthy_until = Some(now + QUARANTINE_DURATION);
                    if !was_quarantined {
                        tracing::warn!(
                            "Temporarily quarantining interface {} ({}) for {:?} after {} failure(s)",
                            entry.endpoint.label,
                            ip,
                            QUARANTINE_DURATION,
                            entry.consecutive_failures
                        );
                    }
                }
            }
        }
    }

    fn set_paused(&mut self, ip: IpAddr, paused: bool) -> bool {
        let mut updated = false;
        for entry in &mut self.entries {
            if entry.endpoint.ip == ip {
                entry.paused = paused;
                updated = true;
            }
        }
        updated
    }

    fn set_weight(&mut self, ip: IpAddr, weight: NonZeroUsize) -> bool {
        let mut updated = false;
        for entry in &mut self.entries {
            if entry.endpoint.ip == ip {
                entry.weight = weight.get();
                entry.effective_weight = weight.get();
                updated = true;
            }
        }
        updated
    }

    fn extend_quarantine(&mut self, ip: IpAddr, now: Instant) {
        for entry in &mut self.entries {
            if entry.endpoint.ip == ip && entry.unhealthy_until.is_some() {
                entry.unhealthy_until = Some(now + QUARANTINE_DURATION);
            }
        }
    }

    fn quarantined_endpoints(&self) -> Vec<LocalEndpoint> {
        self.entries
            .iter()
            .filter(|entry| entry.unhealthy_until.is_some())
            .map(|entry| entry.endpoint.clone())
            .collect()
    }

    fn replace_endpoints(
        &mut self,
        new_endpoints: Vec<(LocalEndpoint, NonZeroUsize)>,
        stats: &StatsRegistry,
    ) -> Vec<String> {
        let mut changes = Vec::new();
        let mut remaining_old: HashMap<IpAddr, EndpointEntry> =
            self.entries.drain(..).map(|e| (e.endpoint.ip, e)).collect();

        let now = Instant::now();
        let mut next_entries = Vec::with_capacity(new_endpoints.len());

        for (endpoint, weight) in new_endpoints {
            if let Some(mut existing) = remaining_old.remove(&endpoint.ip) {
                if existing.endpoint.if_index != endpoint.if_index {
                    changes.push(format!(
                        "{} ({}): if_index {:?} -> {:?}",
                        endpoint.label, endpoint.ip, existing.endpoint.if_index, endpoint.if_index
                    ));
                }
                existing.endpoint = endpoint;
                next_entries.push(existing);
            } else {
                changes.push(format!(
                    "added {} ({}/{})",
                    endpoint.label, endpoint.ip, weight
                ));
                let entry_stats = stats.ensure_registered(&endpoint.label, endpoint.ip);
                next_entries.push(EndpointEntry {
                    endpoint,
                    weight: weight.get(),
                    effective_weight: weight.get(),
                    current_weight: 0,
                    paused: false,
                    ewma_connect_ms: None,
                    ewma_throughput_bps: 0.0,
                    last_sample_bytes: 0,
                    last_sample_at: now,
                    consecutive_failures: 0,
                    unhealthy_until: None,
                    stats: Some(entry_stats),
                });
            }
        }

        for (_, removed) in remaining_old {
            changes.push(format!(
                "removed {} ({})",
                removed.endpoint.label, removed.endpoint.ip
            ));
        }

        self.entries = next_entries;
        if self.rr_idx >= self.entries.len() {
            self.rr_idx = 0;
            self.rr_count = 0;
        }
        changes
    }

    fn reset_rate_baselines(&mut self, now: Instant) {
        for entry in &mut self.entries {
            entry.last_sample_bytes = 0;
            entry.last_sample_at = now;
            entry.ewma_throughput_bps = 0.0;
        }
    }
}

#[derive(Debug)]
struct LoadBalancerInner {
    strategy: DispatchStrategy,
    raw_specs: Vec<RawWeightedAddress>,
    routing: RoutingRules,
    ipv4_only: bool,
    ipv4: PoolState,
    ipv6: PoolState,
    last_refresh: Instant,
    sticky_map: HashMap<(String, bool), (IpAddr, Instant)>,
}

#[derive(Clone, Debug)]
pub struct LoadBalancer {
    inner: Arc<Mutex<LoadBalancerInner>>,
    stats: StatsRegistry,
}

impl LoadBalancer {
    pub fn new_with_config(
        raw_specs: Vec<RawWeightedAddress>,
        addresses: Vec<WeightedAddress>,
        strategy: DispatchStrategy,
        ipv4_only: bool,
        routing: RoutingRules,
    ) -> Self {
        let mut endpoints = Vec::new();
        for addr in addresses {
            endpoints.extend(addr.to_endpoints());
        }
        let lb = Self::from_endpoints(endpoints, strategy);
        {
            let mut inner = lb.inner.lock().expect("load balancer mutex poisoned");
            inner.raw_specs = raw_specs;
            inner.routing = routing;
            inner.ipv4_only = ipv4_only;
        }
        lb
    }

    pub fn new_empty(strategy: DispatchStrategy, ipv4_only: bool, routing: RoutingRules) -> Self {
        Self::new_with_config(Vec::new(), Vec::new(), strategy, ipv4_only, routing)
    }

    pub fn from_endpoints(
        endpoints: Vec<(LocalEndpoint, NonZeroUsize)>,
        strategy: DispatchStrategy,
    ) -> Self {
        let stat_keys: Vec<(String, IpAddr)> = endpoints
            .iter()
            .map(|(ep, _)| (ep.label.clone(), ep.ip))
            .collect();
        let stats = StatsRegistry::new(&stat_keys);
        let now = Instant::now();

        let mut ipv4_entries = Vec::new();
        let mut ipv6_entries = Vec::new();

        for (endpoint, weight) in endpoints {
            let entry_stats = stats.get(endpoint.ip);
            let entry = EndpointEntry {
                weight: weight.get(),
                effective_weight: weight.get(),
                current_weight: 0,
                paused: false,
                ewma_connect_ms: None,
                ewma_throughput_bps: 0.0,
                last_sample_bytes: 0,
                last_sample_at: now,
                consecutive_failures: 0,
                unhealthy_until: None,
                stats: entry_stats,
                endpoint,
            };
            match entry.endpoint.ip {
                IpAddr::V4(_) => ipv4_entries.push(entry),
                IpAddr::V6(_) => ipv6_entries.push(entry),
            }
        }

        Self {
            inner: Arc::new(Mutex::new(LoadBalancerInner {
                strategy,
                raw_specs: Vec::new(),
                routing: RoutingRules::default(),
                ipv4_only: false,
                ipv4: PoolState::new(ipv4_entries),
                ipv6: PoolState::new(ipv6_entries),
                last_refresh: now,
                sticky_map: HashMap::new(),
            })),
            stats,
        }
    }

    #[cfg(test)]
    pub fn with_routing(self, routing: RoutingRules) -> Self {
        self.inner
            .lock()
            .expect("load balancer mutex poisoned")
            .routing = routing;
        self
    }

    pub fn is_configured(&self) -> bool {
        let inner = self.inner.lock().expect("load balancer mutex poisoned");
        !inner.ipv4.entries.is_empty() || !inner.ipv6.entries.is_empty()
    }

    pub fn has_missing_interfaces(&self) -> bool {
        let inner = self.inner.lock().expect("load balancer mutex poisoned");
        if inner.raw_specs.is_empty() {
            return false;
        }
        let mut active_labels = std::collections::HashSet::new();
        for entry in inner.ipv4.entries.iter().chain(inner.ipv6.entries.iter()) {
            active_labels.insert(entry.endpoint.label.to_ascii_lowercase());
        }
        active_labels.len() < inner.raw_specs.len()
    }

    pub fn configured_interface_count(&self) -> usize {
        let inner = self.inner.lock().expect("load balancer mutex poisoned");
        if !inner.raw_specs.is_empty() {
            return inner.raw_specs.len();
        }
        let mut labels = std::collections::HashSet::new();
        for entry in inner.ipv4.entries.iter().chain(inner.ipv6.entries.iter()) {
            labels.insert(entry.endpoint.label.to_ascii_lowercase());
        }
        labels.len()
    }

    pub fn reconfigure(
        &self,
        raw_specs: Vec<RawWeightedAddress>,
        addresses: Vec<WeightedAddress>,
        strategy: DispatchStrategy,
        ipv4_only: bool,
        routing: RoutingRules,
    ) -> Vec<String> {
        let mut new_v4 = Vec::new();
        let mut new_v6 = Vec::new();
        for addr in addresses {
            for (ep, weight) in addr.to_endpoints() {
                match ep.ip {
                    IpAddr::V4(_) => new_v4.push((ep, weight)),
                    IpAddr::V6(_) => new_v6.push((ep, weight)),
                }
            }
        }

        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        inner.raw_specs = raw_specs;
        inner.strategy = strategy;
        inner.ipv4_only = ipv4_only;
        inner.routing = routing;
        inner.sticky_map.clear();
        inner.last_refresh = Instant::now();

        let mut changes = Vec::new();
        changes.extend(inner.ipv4.replace_endpoints(new_v4, &self.stats));
        changes.extend(inner.ipv6.replace_endpoints(new_v6, &self.stats));
        changes
    }

    pub fn stats(&self) -> &StatsRegistry {
        &self.stats
    }

    pub fn reset_stats(&self) {
        self.stats.reset_counters();
        let now = Instant::now();
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        inner.ipv4.reset_rate_baselines(now);
        inner.ipv6.reset_rate_baselines(now);
    }

    pub fn set_routing(&self, routing: RoutingRules) {
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        inner.routing = routing;
        inner.sticky_map.clear();
    }

    pub fn process_rule_status(&self, process_name: &str) -> (&'static str, Option<String>) {
        let inner = self.inner.lock().expect("load balancer mutex poisoned");
        for rule in &inner.routing.process_routes {
            if crate::routing::process_matches(&rule.process, process_name) {
                return ("pin", Some(rule.target.clone()));
            }
        }
        for pat in &inner.routing.sticky_processes {
            if crate::routing::process_matches(pat, process_name) {
                return ("sticky", None);
            }
        }
        ("balanced", None)
    }

    pub fn strategy(&self) -> DispatchStrategy {
        self.inner
            .lock()
            .expect("load balancer mutex poisoned")
            .strategy
    }

    pub fn set_strategy(&self, strategy: DispatchStrategy) {
        self.inner
            .lock()
            .expect("load balancer mutex poisoned")
            .strategy = strategy;
    }

    pub fn set_paused(&self, ip: IpAddr, paused: bool) -> bool {
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        match ip {
            IpAddr::V4(_) => inner.ipv4.set_paused(ip, paused),
            IpAddr::V6(_) => inner.ipv6.set_paused(ip, paused),
        }
    }

    pub fn set_weight(&self, ip: IpAddr, weight: NonZeroUsize) -> bool {
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        match ip {
            IpAddr::V4(_) => inner.ipv4.set_weight(ip, weight),
            IpAddr::V6(_) => inner.ipv6.set_weight(ip, weight),
        }
    }

    pub fn set_weight_pair(
        &self,
        ip: IpAddr,
        weight: NonZeroUsize,
        peer_ip: IpAddr,
        peer_weight: NonZeroUsize,
    ) -> bool {
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        let has_first = match ip {
            IpAddr::V4(_) => inner.ipv4.entries.iter().any(|e| e.endpoint.ip == ip),
            IpAddr::V6(_) => inner.ipv6.entries.iter().any(|e| e.endpoint.ip == ip),
        };
        let has_peer = match peer_ip {
            IpAddr::V4(_) => inner.ipv4.entries.iter().any(|e| e.endpoint.ip == peer_ip),
            IpAddr::V6(_) => inner.ipv6.entries.iter().any(|e| e.endpoint.ip == peer_ip),
        };
        if !has_first || !has_peer {
            return false;
        }
        match ip {
            IpAddr::V4(_) => inner.ipv4.set_weight(ip, weight),
            IpAddr::V6(_) => inner.ipv6.set_weight(ip, weight),
        };
        match peer_ip {
            IpAddr::V4(_) => inner.ipv4.set_weight(peer_ip, peer_weight),
            IpAddr::V6(_) => inner.ipv6.set_weight(peer_ip, peer_weight),
        };
        true
    }

    pub fn report_connect_latency(&self, ip: IpAddr, latency: Duration) {
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        match ip {
            IpAddr::V4(_) => inner.ipv4.report_connect_latency(ip, latency),
            IpAddr::V6(_) => inner.ipv6.report_connect_latency(ip, latency),
        }
    }

    pub fn update_adaptive_weights(&self) {
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        if inner.strategy != DispatchStrategy::Adaptive {
            return;
        }
        let now = Instant::now();
        inner.ipv4.update_adaptive_weights(now);
        inner.ipv6.update_adaptive_weights(now);
    }

    pub fn endpoint_snapshots(&self) -> Vec<EndpointControlSnapshot> {
        let inner = self.inner.lock().expect("load balancer mutex poisoned");
        let now = Instant::now();
        inner
            .ipv4
            .entries
            .iter()
            .chain(inner.ipv6.entries.iter())
            .map(|e| e.control_snapshot(now))
            .collect()
    }

    pub fn ipv4_count(&self) -> usize {
        self.inner
            .lock()
            .expect("load balancer mutex poisoned")
            .ipv4
            .entries
            .len()
    }

    pub fn ipv6_count(&self) -> usize {
        self.inner
            .lock()
            .expect("load balancer mutex poisoned")
            .ipv6
            .entries
            .len()
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn is_ipv4_only(&self) -> bool {
        self.inner
            .lock()
            .expect("load balancer mutex poisoned")
            .ipv4_only
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn all_active_endpoints(&self) -> Vec<LocalEndpoint> {
        let inner = self.inner.lock().expect("load balancer mutex poisoned");
        let now = Instant::now();
        inner
            .ipv4
            .entries
            .iter()
            .chain(inner.ipv6.entries.iter())
            .filter(|e| e.is_selectable(now))
            .map(|e| e.endpoint.clone())
            .collect()
    }

    pub fn quarantined_endpoints(&self) -> Vec<LocalEndpoint> {
        let inner = self.inner.lock().expect("load balancer mutex poisoned");
        let mut out = inner.ipv4.quarantined_endpoints();
        out.extend(inner.ipv6.quarantined_endpoints());
        out
    }

    pub fn extend_quarantine(&self, ip: IpAddr) {
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        let now = Instant::now();
        match ip {
            IpAddr::V4(_) => inner.ipv4.extend_quarantine(ip, now),
            IpAddr::V6(_) => inner.ipv6.extend_quarantine(ip, now),
        }
    }

    pub fn refresh_interfaces(&self) -> Result<Vec<String>> {
        let (specs, ipv4_only) = {
            let inner = self.inner.lock().expect("load balancer mutex poisoned");
            if inner.raw_specs.is_empty() {
                return Ok(Vec::new());
            }
            (inner.raw_specs.clone(), inner.ipv4_only)
        };

        let interfaces = NetworkInterface::show()?;
        let outcome =
            WeightedAddress::resolve_with_interfaces(&specs, &interfaces, ipv4_only, false)?;

        let mut new_v4 = Vec::new();
        let mut new_v6 = Vec::new();
        for addr in outcome.resolved {
            for (ep, weight) in addr.to_endpoints() {
                match ep.ip {
                    IpAddr::V4(_) => new_v4.push((ep, weight)),
                    IpAddr::V6(_) => new_v6.push((ep, weight)),
                }
            }
        }

        if new_v4.is_empty() && new_v6.is_empty() {
            return Ok(Vec::new());
        }

        Ok(self.apply_refreshed_endpoints(new_v4, new_v6))
    }

    pub fn refresh_if_stale(&self) {
        let should_refresh = {
            let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
            if !inner.raw_specs.is_empty() && inner.last_refresh.elapsed() >= REFRESH_DEBOUNCE {
                inner.last_refresh = Instant::now();
                true
            } else {
                false
            }
        };
        if should_refresh {
            match self.refresh_interfaces() {
                Ok(changes) => {
                    for change in changes {
                        tracing::info!("Interface refresh: {}", change);
                    }
                }
                Err(err) => {
                    tracing::debug!("Hot interface refresh failed: {}", err);
                }
            }
        }
    }

    fn apply_refreshed_endpoints(
        &self,
        new_v4: Vec<(LocalEndpoint, NonZeroUsize)>,
        new_v6: Vec<(LocalEndpoint, NonZeroUsize)>,
    ) -> Vec<String> {
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        inner.last_refresh = Instant::now();
        let mut changes = Vec::new();
        changes.extend(inner.ipv4.replace_endpoints(new_v4, &self.stats));
        changes.extend(inner.ipv6.replace_endpoints(new_v6, &self.stats));
        changes
    }

    #[cfg(test)]
    pub fn dispatch_candidates(&self, remote_ip: IpAddr) -> Result<Vec<LocalEndpoint>> {
        self.dispatch_candidates_for(remote_ip, None, None)
    }

    #[cfg(test)]
    pub fn dispatch_candidates_for_host(
        &self,
        remote_ip: IpAddr,
        host: Option<&str>,
    ) -> Result<Vec<LocalEndpoint>> {
        self.dispatch_candidates_for(remote_ip, host, None)
    }

    pub fn dispatch_candidates_for(
        &self,
        remote_ip: IpAddr,
        host: Option<&str>,
        process: Option<&str>,
    ) -> Result<Vec<LocalEndpoint>> {
        let now = Instant::now();
        let is_v6 = remote_ip.is_ipv6();
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        let decision = inner.routing.decide(host, process);
        let strategy = inner.strategy;

        if inner.ipv4.entries.is_empty() && inner.ipv6.entries.is_empty() {
            return Err(eyre::eyre!(
                "No network interfaces are configured yet. Complete setup in the Web UI or pass addresses on the command line."
            ));
        }

        let pool_empty = match remote_ip {
            IpAddr::V4(_) => inner.ipv4.entries.is_empty(),
            IpAddr::V6(_) => inner.ipv6.entries.is_empty(),
        };

        if pool_empty {
            return Err(eyre::eyre!(
                "Address type mismatch: no configured local address or interface can connect to \
                remote address `{}` ({}) because the address types are incompatible",
                remote_ip,
                addr_type(remote_ip)
            )
            .suggestion(format!(
                "Please ensure that the local addresses or network interfaces you have \
                configured support {}",
                addr_type(remote_ip)
            ))
            .suggestion(
                "As a last resort, you can try to disable IPv6 support in the settings of your main \
                network interface to force your OS to use IPv4 everywhere",
            ));
        }

        match decision {
            RouteDecision::Pinned(target) => {
                let pool = if is_v6 {
                    &mut inner.ipv6
                } else {
                    &mut inner.ipv4
                };
                if let Some(pinned) = pool.dispatch_pinned(&target, now) {
                    return Ok(pinned);
                }
                Ok(pool.dispatch_candidates(strategy, now))
            }
            RouteDecision::Sticky(key) => {
                let map_key = (key, is_v6);
                let cached_ip = inner
                    .sticky_map
                    .get(&map_key)
                    .and_then(|(ip, ts)| (ts.elapsed() < STICKY_TTL).then_some(*ip));

                if let Some(ip) = cached_ip {
                    let pool = if is_v6 { &inner.ipv6 } else { &inner.ipv4 };
                    if let Some(idx) = pool.find_selectable_by_ip(ip, now) {
                        return Ok(pool.ordered_with_preferred(idx, now));
                    }
                }

                let ordered = {
                    let pool = if is_v6 {
                        &mut inner.ipv6
                    } else {
                        &mut inner.ipv4
                    };
                    pool.dispatch_candidates(strategy, now)
                };

                if let Some(chosen) = ordered.first() {
                    if inner.sticky_map.len() >= MAX_STICKY_ENTRIES {
                        inner
                            .sticky_map
                            .retain(|_, (_, ts)| ts.elapsed() < STICKY_TTL);
                    }
                    inner.sticky_map.insert(map_key, (chosen.ip, now));
                }

                Ok(ordered)
            }
            RouteDecision::Balanced => {
                let pool = if is_v6 {
                    &mut inner.ipv6
                } else {
                    &mut inner.ipv4
                };
                Ok(pool.dispatch_candidates(strategy, now))
            }
        }
    }

    pub fn report_success(&self, ip: IpAddr) {
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        match ip {
            IpAddr::V4(_) => inner.ipv4.report_success(ip),
            IpAddr::V6(_) => inner.ipv6.report_success(ip),
        }
    }

    pub fn report_failure(&self, ip: IpAddr, immediate_quarantine: bool) {
        let mut inner = self.inner.lock().expect("load balancer mutex poisoned");
        let now = Instant::now();
        match ip {
            IpAddr::V4(_) => inner.ipv4.report_failure(ip, immediate_quarantine, now),
            IpAddr::V6(_) => inner.ipv6.report_failure(ip, immediate_quarantine, now),
        }
    }
}

fn addr_type(addr: IpAddr) -> &'static str {
    match addr {
        IpAddr::V4(_) => "IPv4",
        IpAddr::V6(_) => "IPv6",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(ip: &str, label: &str) -> LocalEndpoint {
        LocalEndpoint {
            ip: ip.parse().unwrap(),
            if_index: None,
            label: label.to_string(),
        }
    }

    #[test]
    fn raw_weighted_address_parsing() {
        let simple: RawWeightedAddress = "192.168.1.10".parse().unwrap();
        assert_eq!(simple.interface.as_str(), "192.168.1.10");
        assert_eq!(simple.weight.get(), 1);

        let weighted: RawWeightedAddress = "192.168.1.10/7".parse().unwrap();
        assert_eq!(weighted.interface.as_str(), "192.168.1.10");
        assert_eq!(weighted.weight.get(), 7);

        assert!("".parse::<RawWeightedAddress>().is_err());
        assert!("192.168.1.10/0".parse::<RawWeightedAddress>().is_err());
        assert!("192.168.1.10/5/extra"
            .parse::<RawWeightedAddress>()
            .is_err());
    }

    #[test]
    fn smooth_wrr_interleaves_7_and_3() {
        let lb = LoadBalancer::from_endpoints(
            vec![
                (ep("10.0.0.1", "phone"), NonZeroUsize::new(7).unwrap()),
                (ep("192.168.1.10", "eth"), NonZeroUsize::new(3).unwrap()),
            ],
            DispatchStrategy::SmoothWrr,
        );

        let remote: IpAddr = "1.1.1.1".parse().unwrap();
        let picks: Vec<String> = (0..10)
            .map(|_| lb.dispatch_candidates(remote).unwrap()[0].label.clone())
            .collect();

        let phone_count = picks.iter().filter(|l| *l == "phone").count();
        let eth_count = picks.iter().filter(|l| *l == "eth").count();
        assert_eq!(phone_count, 7);
        assert_eq!(eth_count, 3);
        assert!(
            picks[..3].iter().any(|l| l == "eth"),
            "expected eth to appear within the first 3 picks, got {:?}",
            picks
        );
    }

    #[test]
    fn classic_wrr_bursts_7_then_3() {
        let lb = LoadBalancer::from_endpoints(
            vec![
                (ep("10.0.0.1", "phone"), NonZeroUsize::new(7).unwrap()),
                (ep("192.168.1.10", "eth"), NonZeroUsize::new(3).unwrap()),
            ],
            DispatchStrategy::Wrr,
        );

        let remote: IpAddr = "1.1.1.1".parse().unwrap();
        let picks: Vec<String> = (0..10)
            .map(|_| lb.dispatch_candidates(remote).unwrap()[0].label.clone())
            .collect();

        assert!(picks[..7].iter().all(|l| l == "phone"));
        assert!(picks[7..].iter().all(|l| l == "eth"));
    }

    #[test]
    fn weighted_least_conn_balances_by_active_ratio() {
        let phone_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let eth_ip: IpAddr = "192.168.1.10".parse().unwrap();
        let lb = LoadBalancer::from_endpoints(
            vec![
                (ep("10.0.0.1", "phone"), NonZeroUsize::new(7).unwrap()),
                (ep("192.168.1.10", "eth"), NonZeroUsize::new(3).unwrap()),
            ],
            DispatchStrategy::LeastConn,
        );

        let phone_stats = lb.stats().get(phone_ip).unwrap();
        let eth_stats = lb.stats().get(eth_ip).unwrap();
        let remote: IpAddr = "1.1.1.1".parse().unwrap();

        assert_eq!(lb.dispatch_candidates(remote).unwrap()[0].label, "phone");

        let _g1 = phone_stats.track_connection();
        let _g2 = phone_stats.track_connection();
        assert_eq!(lb.dispatch_candidates(remote).unwrap()[0].label, "eth");

        let _g3 = eth_stats.track_connection();
        assert_eq!(lb.dispatch_candidates(remote).unwrap()[0].label, "phone");
    }

    #[test]
    fn adaptive_strategy_favors_faster_lower_latency_endpoint() {
        let phone_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let eth_ip: IpAddr = "192.168.1.10".parse().unwrap();
        let lb = LoadBalancer::from_endpoints(
            vec![
                (ep("10.0.0.1", "phone"), NonZeroUsize::new(5).unwrap()),
                (ep("192.168.1.10", "eth"), NonZeroUsize::new(5).unwrap()),
            ],
            DispatchStrategy::Adaptive,
        );

        lb.report_connect_latency(phone_ip, Duration::from_millis(20));
        lb.report_connect_latency(eth_ip, Duration::from_millis(300));
        lb.stats().get(phone_ip).unwrap().add_rx(10 * 1024 * 1024);
        lb.stats().get(eth_ip).unwrap().add_rx(512 * 1024);

        std::thread::sleep(Duration::from_millis(260));
        lb.update_adaptive_weights();

        let snaps = lb.endpoint_snapshots();
        let phone_snap = snaps.iter().find(|s| s.ip == phone_ip).unwrap();
        let eth_snap = snaps.iter().find(|s| s.ip == eth_ip).unwrap();
        assert!(
            phone_snap.effective_weight > eth_snap.effective_weight,
            "expected phone ({}) > eth ({})",
            phone_snap.effective_weight,
            eth_snap.effective_weight
        );
    }

    #[test]
    fn live_pause_weight_and_strategy_updates() {
        let phone_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let lb = LoadBalancer::from_endpoints(
            vec![
                (ep("10.0.0.1", "phone"), NonZeroUsize::new(7).unwrap()),
                (ep("192.168.1.10", "eth"), NonZeroUsize::new(3).unwrap()),
            ],
            DispatchStrategy::SmoothWrr,
        );

        let remote: IpAddr = "1.1.1.1".parse().unwrap();
        assert!(lb.set_paused(phone_ip, true));
        for _ in 0..5 {
            assert_eq!(lb.dispatch_candidates(remote).unwrap()[0].label, "eth");
        }

        assert!(lb.set_paused(phone_ip, false));
        assert!(lb.set_weight(phone_ip, NonZeroUsize::new(9).unwrap()));
        lb.set_strategy(DispatchStrategy::Adaptive);
        assert_eq!(lb.strategy(), DispatchStrategy::Adaptive);

        let phone_snap = lb
            .endpoint_snapshots()
            .into_iter()
            .find(|s| s.ip == phone_ip)
            .unwrap();
        assert_eq!(phone_snap.weight, 9);
        assert!(!phone_snap.paused);
    }

    #[test]
    fn quarantine_and_recovery_failover() {
        let phone_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let lb = LoadBalancer::from_endpoints(
            vec![
                (ep("10.0.0.1", "phone"), NonZeroUsize::new(7).unwrap()),
                (ep("192.168.1.10", "eth"), NonZeroUsize::new(3).unwrap()),
            ],
            DispatchStrategy::SmoothWrr,
        );

        let remote: IpAddr = "1.1.1.1".parse().unwrap();
        lb.report_failure(phone_ip, true);

        let quarantined = lb.quarantined_endpoints();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(quarantined[0].ip, phone_ip);

        let failed_before = lb.stats().get(phone_ip).unwrap().snapshot().failed;
        lb.extend_quarantine(phone_ip);
        assert_eq!(lb.quarantined_endpoints().len(), 1);
        assert_eq!(
            lb.stats().get(phone_ip).unwrap().snapshot().failed,
            failed_before
        );

        for _ in 0..5 {
            let candidates = lb.dispatch_candidates(remote).unwrap();
            assert_eq!(candidates[0].label, "eth");
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[1].label, "phone");
        }

        lb.report_success(phone_ip);
        assert!(lb.quarantined_endpoints().is_empty());
        let first_picks: Vec<String> = (0..3)
            .map(|_| lb.dispatch_candidates(remote).unwrap()[0].label.clone())
            .collect();
        assert!(first_picks.iter().any(|l| l == "phone"));
    }

    #[test]
    fn pinned_and_sticky_routing_rules() {
        let rules = RoutingRules {
            sticky_all: false,
            sticky_domains: vec!["*.bank.example".parse().unwrap()],
            pin_rules: vec!["*.local-only.example=eth".parse().unwrap()],
            process_routes: vec!["Discord.exe=eth".parse().unwrap()],
            sticky_processes: vec!["msedge.exe".into()],
        };

        let lb = LoadBalancer::from_endpoints(
            vec![
                (ep("10.0.0.1", "phone"), NonZeroUsize::new(5).unwrap()),
                (ep("192.168.1.10", "eth"), NonZeroUsize::new(5).unwrap()),
            ],
            DispatchStrategy::SmoothWrr,
        )
        .with_routing(rules);

        let remote: IpAddr = "1.1.1.1".parse().unwrap();

        for _ in 0..5 {
            let cands = lb
                .dispatch_candidates_for_host(remote, Some("dl.local-only.example"))
                .unwrap();
            assert_eq!(cands[0].label, "eth");
        }

        for _ in 0..5 {
            let cands = lb
                .dispatch_candidates_for(remote, Some("gateway.discord.gg"), Some("Discord.exe"))
                .unwrap();
            assert_eq!(cands[0].label, "eth");
        }

        let first = lb
            .dispatch_candidates_for_host(remote, Some("app.bank.example"))
            .unwrap()[0]
            .ip;
        for _ in 0..5 {
            let next = lb
                .dispatch_candidates_for_host(remote, Some("app.bank.example"))
                .unwrap()[0]
                .ip;
            assert_eq!(next, first);
        }

        let proc_first = lb
            .dispatch_candidates_for(remote, Some("docs.rs"), Some("msedge.exe"))
            .unwrap()[0]
            .ip;
        for _ in 0..5 {
            let next = lb
                .dispatch_candidates_for(remote, Some("docs.rs"), Some("msedge.exe"))
                .unwrap()[0]
                .ip;
            assert_eq!(next, proc_first);
        }

        lb.report_failure(first, true);
        let failover = lb
            .dispatch_candidates_for_host(remote, Some("app.bank.example"))
            .unwrap()[0]
            .ip;
        assert_ne!(failover, first);
    }

    #[test]
    fn case_insensitive_interface_lookup_and_hot_refresh() {
        let fake_iface = NetworkInterface {
            name: "Ethernet 2".into(),
            mac_addr: None,
            addr: vec![],
            index: 12,
        };
        let list = vec![fake_iface];
        let map: HashMap<&str, &NetworkInterface> =
            list.iter().map(|i| (i.name.as_str(), i)).collect();
        assert!(find_named_interface("ethernet 2", &map, &list).is_some());
        assert!(find_named_interface("ETHERNET 2", &map, &list).is_some());
        assert!(find_named_interface("wifi", &map, &list).is_none());

        let lb = LoadBalancer::from_endpoints(
            vec![(ep("10.0.0.1", "phone"), NonZeroUsize::new(7).unwrap())],
            DispatchStrategy::SmoothWrr,
        );
        let changes = lb.apply_refreshed_endpoints(
            vec![(ep("10.0.0.2", "phone"), NonZeroUsize::new(7).unwrap())],
            vec![],
        );
        assert!(changes
            .iter()
            .any(|c| c.contains("added") && c.contains("10.0.0.2")));
        assert!(changes
            .iter()
            .any(|c| c.contains("removed") && c.contains("10.0.0.1")));
        assert!(lb.stats().get("10.0.0.2".parse().unwrap()).is_some());
    }

    #[test]
    fn reconfigure_from_empty_enables_dispatching_live() {
        let lb =
            LoadBalancer::new_empty(DispatchStrategy::SmoothWrr, false, RoutingRules::default());
        assert!(!lb.is_configured());
        assert!(lb.dispatch_candidates("1.1.1.1".parse().unwrap()).is_err());

        let addr = WeightedAddress {
            interface: Interface::Ip {
                ip: "127.0.0.1".parse().unwrap(),
                if_index: None,
            },
            weight: NonZeroUsize::new(5).unwrap(),
        };
        let spec: RawWeightedAddress = "127.0.0.1/5".parse().unwrap();
        let changes = lb.reconfigure(
            vec![spec],
            vec![addr],
            DispatchStrategy::Adaptive,
            true,
            RoutingRules::default(),
        );
        assert!(!changes.is_empty());
        assert!(lb.is_configured());
        assert_eq!(lb.strategy(), DispatchStrategy::Adaptive);
        assert_eq!(
            lb.dispatch_candidates("1.1.1.1".parse().unwrap()).unwrap()[0].ip,
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn reset_stats_and_process_routing_live() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let lb = LoadBalancer::from_endpoints(
            vec![(ep("127.0.0.1", "Ethernet"), NonZeroUsize::new(3).unwrap())],
            DispatchStrategy::Adaptive,
        );
        let iface = lb.stats().get(ip).unwrap();
        iface.add_rx(5000);
        iface.add_tx(2500);
        iface.record_failure();

        lb.reset_stats();
        let snap = iface.snapshot();
        assert_eq!(snap.bytes_rx, 0);
        assert_eq!(snap.bytes_tx, 0);
        assert_eq!(snap.failed, 0);

        assert_eq!(lb.process_rule_status("steam.exe"), ("balanced", None));

        lb.set_routing(RoutingRules {
            sticky_processes: vec!["steam.exe".into()],
            ..Default::default()
        });
        assert_eq!(lb.process_rule_status("Steam.exe"), ("sticky", None));

        lb.set_routing(RoutingRules {
            process_routes: vec!["steam.exe=Ethernet".parse().unwrap()],
            ..Default::default()
        });
        assert_eq!(
            lb.process_rule_status("steam"),
            ("pin", Some("Ethernet".into()))
        );
    }
}
