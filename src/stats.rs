use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, RwLock,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

const MAX_DISPLAYED_SOURCES: usize = 8;
const SOURCE_IDLE_HIDE_AFTER: Duration = Duration::from_secs(30);
const MAX_TRACKED_SOURCES: usize = 512;
const SOURCE_EVICT_AFTER: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug)]
pub struct ActivityTracker {
    started_at: Instant,
    last_activity_ms: Arc<AtomicU64>,
}

impl ActivityTracker {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            last_activity_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn touch(&self) {
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        self.last_activity_ms.store(elapsed_ms, Ordering::Relaxed);
    }

    pub fn idle_duration(&self) -> Duration {
        let last_ms = self.last_activity_ms.load(Ordering::Relaxed);
        self.started_at
            .elapsed()
            .saturating_sub(Duration::from_millis(last_ms))
    }
}

#[derive(Debug)]
pub struct InterfaceStats {
    label: String,
    ip: IpAddr,
    pub active_connections: AtomicUsize,
    total_connections: AtomicU64,
    failed_connections: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
}

impl InterfaceStats {
    pub fn new(label: String, ip: IpAddr) -> Self {
        Self {
            label,
            ip,
            active_connections: AtomicUsize::new(0),
            total_connections: AtomicU64::new(0),
            failed_connections: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn active(&self) -> usize {
        self.active_connections.load(Ordering::Relaxed)
    }

    pub fn record_failure(&self) {
        self.failed_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_tx(&self, bytes: u64) {
        self.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_rx(&self, bytes: u64) {
        self.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn track_connection(self: &Arc<Self>) -> ConnectionGuard {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        ConnectionGuard {
            stats: Arc::clone(self),
        }
    }

    pub fn snapshot(&self) -> InterfaceSnapshot {
        InterfaceSnapshot {
            label: self.label.clone(),
            ip: self.ip,
            active: self.active_connections.load(Ordering::Relaxed),
            total: self.total_connections.load(Ordering::Relaxed),
            failed: self.failed_connections.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
        }
    }

    pub fn reset_counters(&self) {
        self.total_connections.store(0, Ordering::Relaxed);
        self.failed_connections.store(0, Ordering::Relaxed);
        self.bytes_tx.store(0, Ordering::Relaxed);
        self.bytes_rx.store(0, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub struct ConnectionGuard {
    stats: Arc<InterfaceStats>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.stats
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceSnapshot {
    pub label: String,
    pub ip: IpAddr,
    pub active: usize,
    pub total: u64,
    pub failed: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Debug)]
pub struct SourceStats {
    name: String,
    active_connections: AtomicUsize,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    last_host: RwLock<String>,
    last_seen: RwLock<Instant>,
}

impl SourceStats {
    pub fn new(name: String) -> Self {
        Self {
            name,
            active_connections: AtomicUsize::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            last_host: RwLock::new(String::new()),
            last_seen: RwLock::new(Instant::now()),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn track_connection(self: &Arc<Self>) -> SourceGuard {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.touch();
        SourceGuard {
            stats: Arc::clone(self),
        }
    }

    pub fn add_tx(&self, bytes: u64) {
        self.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
        self.touch();
    }

    pub fn add_rx(&self, bytes: u64) {
        self.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
        self.touch();
    }

    pub fn set_last_host(&self, host: &str) {
        let mut guard = self.last_host.write().expect("source last_host poisoned");
        guard.clear();
        guard.push_str(host);
        drop(guard);
        self.touch();
    }

    fn touch(&self) {
        if let Ok(mut guard) = self.last_seen.write() {
            *guard = Instant::now();
        }
    }

    fn last_seen_elapsed(&self) -> Duration {
        self.last_seen
            .read()
            .map(|ts| ts.elapsed())
            .unwrap_or(Duration::ZERO)
    }

    pub fn snapshot(&self) -> SourceSnapshot {
        let last_host = self
            .last_host
            .read()
            .expect("source last_host poisoned")
            .clone();
        let last_seen = *self.last_seen.read().expect("source last_seen poisoned");
        SourceSnapshot {
            name: self.name.clone(),
            active: self.active_connections.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            last_host,
            last_seen,
        }
    }

    pub fn reset_counters(&self) {
        self.bytes_tx.store(0, Ordering::Relaxed);
        self.bytes_rx.store(0, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub struct SourceGuard {
    stats: Arc<SourceStats>,
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        self.stats
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Debug)]
pub struct SourceSnapshot {
    pub name: String,
    pub active: usize,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub last_host: String,
    pub last_seen: Instant,
}

#[derive(Debug, Default)]
struct StatsInner {
    entries: Vec<Arc<InterfaceStats>>,
    by_ip: HashMap<IpAddr, Arc<InterfaceStats>>,
    sources: HashMap<String, Arc<SourceStats>>,
}

#[derive(Clone, Debug, Default)]
pub struct StatsRegistry {
    inner: Arc<RwLock<StatsInner>>,
}

impl StatsRegistry {
    pub fn new(endpoints: &[(String, IpAddr)]) -> Self {
        let registry = Self::default();
        for (label, ip) in endpoints {
            registry.ensure_registered(label, *ip);
        }
        registry
    }

    pub fn ensure_registered(&self, label: &str, ip: IpAddr) -> Arc<InterfaceStats> {
        {
            let guard = self.inner.read().expect("stats registry lock poisoned");
            if let Some(existing) = guard.by_ip.get(&ip) {
                return Arc::clone(existing);
            }
        }

        let mut guard = self.inner.write().expect("stats registry lock poisoned");
        if let Some(existing) = guard.by_ip.get(&ip) {
            return Arc::clone(existing);
        }

        let stats = Arc::new(InterfaceStats::new(label.to_string(), ip));
        guard.by_ip.insert(ip, Arc::clone(&stats));
        guard.entries.push(Arc::clone(&stats));
        stats
    }

    pub fn get(&self, ip: IpAddr) -> Option<Arc<InterfaceStats>> {
        let guard = self.inner.read().expect("stats registry lock poisoned");
        guard.by_ip.get(&ip).cloned()
    }

    pub fn get_or_create_source(&self, name: &str) -> Arc<SourceStats> {
        {
            let guard = self.inner.read().expect("stats registry lock poisoned");
            if let Some(existing) = guard.sources.get(name) {
                return Arc::clone(existing);
            }
        }

        let mut guard = self.inner.write().expect("stats registry lock poisoned");
        if let Some(existing) = guard.sources.get(name) {
            return Arc::clone(existing);
        }

        if guard.sources.len() >= MAX_TRACKED_SOURCES {
            guard.sources.retain(|_, s| {
                s.active_connections.load(Ordering::Relaxed) > 0
                    || s.last_seen_elapsed() < SOURCE_EVICT_AFTER
            });
            if guard.sources.len() >= MAX_TRACKED_SOURCES {
                let oldest_inactive = guard
                    .sources
                    .iter()
                    .filter(|(_, s)| s.active_connections.load(Ordering::Relaxed) == 0)
                    .max_by_key(|(_, s)| s.last_seen_elapsed())
                    .map(|(k, _)| k.clone());
                if let Some(key) = oldest_inactive {
                    guard.sources.remove(&key);
                }
            }
        }

        let source = Arc::new(SourceStats::new(name.to_string()));
        guard.sources.insert(name.to_string(), Arc::clone(&source));
        source
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        let guard = self.inner.read().expect("stats registry lock poisoned");
        guard.entries.len()
    }

    pub fn snapshot(&self) -> Vec<InterfaceSnapshot> {
        let guard = self.inner.read().expect("stats registry lock poisoned");
        guard.entries.iter().map(|entry| entry.snapshot()).collect()
    }

    pub fn source_snapshots(&self) -> Vec<SourceSnapshot> {
        let guard = self.inner.read().expect("stats registry lock poisoned");
        guard.sources.values().map(|s| s.snapshot()).collect()
    }

    pub fn reset_counters(&self) {
        let mut guard = self.inner.write().expect("stats registry lock poisoned");
        for entry in &guard.entries {
            entry.reset_counters();
        }
        guard
            .sources
            .retain(|_, s| s.active_connections.load(Ordering::Relaxed) > 0);
        for source in guard.sources.values() {
            source.reset_counters();
        }
    }
}

pub struct MeteredStream {
    inner: TcpStream,
    stats: Option<Arc<InterfaceStats>>,
    source: Option<Arc<SourceStats>>,
    activity: Option<ActivityTracker>,
    _guard: Option<ConnectionGuard>,
    _source_guard: Option<SourceGuard>,
}

impl MeteredStream {
    pub fn with_tracking(
        inner: TcpStream,
        stats: Option<Arc<InterfaceStats>>,
        source: Option<Arc<SourceStats>>,
        activity: Option<ActivityTracker>,
    ) -> Self {
        let guard = stats.as_ref().map(|s| s.track_connection());
        let source_guard = source.as_ref().map(|s| s.track_connection());
        Self {
            inner,
            stats,
            source,
            activity,
            _guard: guard,
            _source_guard: source_guard,
        }
    }
}

impl AsyncRead for MeteredStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let read = buf.filled().len().saturating_sub(before);
            if read > 0 {
                if let Some(stats) = &self.stats {
                    stats.add_rx(read as u64);
                }
                if let Some(source) = &self.source {
                    source.add_rx(read as u64);
                }
                if let Some(activity) = &self.activity {
                    activity.touch();
                }
            }
        }
        poll
    }
}

impl AsyncWrite for MeteredStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &poll {
            if *written > 0 {
                if let Some(stats) = &self.stats {
                    stats.add_tx(*written as u64);
                }
                if let Some(source) = &self.source {
                    source.add_tx(*written as u64);
                }
                if let Some(activity) = &self.activity {
                    activity.touch();
                }
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn truncate_display(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

pub fn format_stats_with_sources(
    curr: &[InterfaceSnapshot],
    prev: &HashMap<IpAddr, InterfaceSnapshot>,
    curr_sources: &[SourceSnapshot],
    prev_sources: &HashMap<String, SourceSnapshot>,
    elapsed_secs: f64,
) -> Option<String> {
    let elapsed = elapsed_secs.max(0.001);
    let mut any_activity = false;
    let mut lines =
        Vec::with_capacity(curr.len() + curr_sources.len().min(MAX_DISPLAYED_SOURCES) + 4);

    let mut total_active = 0usize;
    let mut total_rx_delta = 0u64;
    let mut total_tx_delta = 0u64;
    let mut total_rx = 0u64;
    let mut total_tx = 0u64;
    let mut total_conns = 0u64;
    let mut total_failed = 0u64;

    lines.push("[stats]".to_string());

    for c in curr {
        let (prev_rx, prev_tx) = prev.get(&c.ip).map_or((0, 0), |p| (p.bytes_rx, p.bytes_tx));
        let rx_delta = c.bytes_rx.saturating_sub(prev_rx);
        let tx_delta = c.bytes_tx.saturating_sub(prev_tx);

        if c.active > 0 || rx_delta > 0 || tx_delta > 0 {
            any_activity = true;
        }

        total_active += c.active;
        total_rx_delta = total_rx_delta.saturating_add(rx_delta);
        total_tx_delta = total_tx_delta.saturating_add(tx_delta);
        total_rx = total_rx.saturating_add(c.bytes_rx);
        total_tx = total_tx.saturating_add(c.bytes_tx);
        total_conns = total_conns.saturating_add(c.total);
        total_failed = total_failed.saturating_add(c.failed);

        lines.push(format!(
            "  {:<15} | active {:>3} | DL {:>10} ({:>9}) | UL {:>10} ({:>9}) | total {:>5} | err {:>3}",
            truncate_display(&c.label, 15),
            c.active,
            format_rate(rx_delta as f64 / elapsed),
            format_bytes(c.bytes_rx),
            format_rate(tx_delta as f64 / elapsed),
            format_bytes(c.bytes_tx),
            c.total,
            c.failed,
        ));
    }

    if !any_activity {
        return None;
    }

    if curr.len() >= 2 {
        lines.push(format!("  {}", "-".repeat(95)));
        lines.push(format!(
            "  {:<15} | active {:>3} | DL {:>10} ({:>9}) | UL {:>10} ({:>9}) | total {:>5} | err {:>3}",
            "TOTAL",
            total_active,
            format_rate(total_rx_delta as f64 / elapsed),
            format_bytes(total_rx),
            format_rate(total_tx_delta as f64 / elapsed),
            format_bytes(total_tx),
            total_conns,
            total_failed,
        ));
    }

    let mut ranked_sources: Vec<(u64, u64, &SourceSnapshot)> = curr_sources
        .iter()
        .filter_map(|s| {
            let (prev_rx, prev_tx) = prev_sources
                .get(&s.name)
                .map_or((0, 0), |p| (p.bytes_rx, p.bytes_tx));
            let rx_delta = s.bytes_rx.saturating_sub(prev_rx);
            let tx_delta = s.bytes_tx.saturating_sub(prev_tx);
            let visible = s.active > 0
                || rx_delta > 0
                || tx_delta > 0
                || s.last_seen.elapsed() < SOURCE_IDLE_HIDE_AFTER;
            visible.then_some((rx_delta, tx_delta, s))
        })
        .collect();

    if !ranked_sources.is_empty() {
        ranked_sources.sort_by(|a, b| {
            let a_rate = a.0.saturating_add(a.1);
            let b_rate = b.0.saturating_add(b.1);
            b_rate
                .cmp(&a_rate)
                .then_with(|| b.2.active.cmp(&a.2.active))
                .then_with(|| {
                    b.2.bytes_rx
                        .saturating_add(b.2.bytes_tx)
                        .cmp(&a.2.bytes_rx.saturating_add(a.2.bytes_tx))
                })
        });
        ranked_sources.truncate(MAX_DISPLAYED_SOURCES);

        lines.push("[sources]".to_string());
        for (rx_delta, tx_delta, s) in ranked_sources {
            lines.push(format!(
                "  {:<22} | active {:>3} | DL {:>10} ({:>9}) | UL {:>10} | {}",
                truncate_display(&s.name, 22),
                s.active,
                format_rate(rx_delta as f64 / elapsed),
                format_bytes(s.bytes_rx),
                format_rate(tx_delta as f64 / elapsed),
                truncate_display(&s.last_host, 34),
            ));
        }
    }

    Some(lines.join("\n"))
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;

    let value = bytes as f64;
    if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.2} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_rate(bytes_per_sec: f64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;

    let value = bytes_per_sec.max(0.0);
    if value >= GIB {
        format!("{:.2} GB/s", value / GIB)
    } else if value >= MIB {
        format!("{:.2} MB/s", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KB/s", value / KIB)
    } else {
        format!("{:.0} B/s", value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn activity_tracker_resets_idle_on_touch() {
        let tracker = ActivityTracker::new();
        std::thread::sleep(Duration::from_millis(30));
        assert!(tracker.idle_duration() >= Duration::from_millis(20));
        tracker.touch();
        assert!(tracker.idle_duration() < Duration::from_millis(20));
    }

    #[test]
    fn connection_guard_tracks_active_and_total() {
        let stats = Arc::new(InterfaceStats::new(
            "eth0".into(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        ));

        {
            let _g1 = stats.track_connection();
            let _g2 = stats.track_connection();
            assert_eq!(stats.active(), 2);
            let snap = stats.snapshot();
            assert_eq!(snap.active, 2);
            assert_eq!(snap.total, 2);
        }

        assert_eq!(stats.active(), 0);
        let snap = stats.snapshot();
        assert_eq!(snap.active, 0);
        assert_eq!(snap.total, 2);
    }

    #[test]
    fn format_bytes_and_rate_units() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GiB");

        assert_eq!(format_rate(500.0), "500 B/s");
        assert_eq!(format_rate(2048.0), "2.0 KB/s");
        assert_eq!(format_rate(12.5 * 1024.0 * 1024.0), "12.50 MB/s");
    }

    #[test]
    fn registry_deduplicates_by_ip() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let registry = StatsRegistry::new(&[("eth0".into(), ip), ("dup".into(), ip)]);
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.get(ip).unwrap().label(), "eth0");
    }

    #[test]
    fn format_stats_includes_total_and_sorted_sources() {
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "192.168.1.10".parse().unwrap();

        let idle = vec![
            InterfaceSnapshot {
                label: "phone".into(),
                ip: ip1,
                active: 0,
                total: 0,
                failed: 0,
                bytes_tx: 0,
                bytes_rx: 0,
            },
            InterfaceSnapshot {
                label: "eth".into(),
                ip: ip2,
                active: 0,
                total: 0,
                failed: 0,
                bytes_tx: 0,
                bytes_rx: 0,
            },
        ];
        assert!(
            format_stats_with_sources(&idle, &HashMap::new(), &[], &HashMap::new(), 1.0).is_none()
        );

        let curr = vec![
            InterfaceSnapshot {
                label: "phone".into(),
                ip: ip1,
                active: 2,
                total: 5,
                failed: 0,
                bytes_tx: 1024,
                bytes_rx: 7 * 1024 * 1024,
            },
            InterfaceSnapshot {
                label: "eth".into(),
                ip: ip2,
                active: 1,
                total: 3,
                failed: 1,
                bytes_tx: 2048,
                bytes_rx: 3 * 1024 * 1024,
            },
        ];
        let sources = vec![
            SourceSnapshot {
                name: "msedge.exe".into(),
                active: 1,
                bytes_tx: 100,
                bytes_rx: 512 * 1024,
                last_host: "www.google.com:443".into(),
                last_seen: Instant::now(),
            },
            SourceSnapshot {
                name: "steam.exe".into(),
                active: 2,
                bytes_tx: 500,
                bytes_rx: 8 * 1024 * 1024,
                last_host: "cdn.steamstatic.com:443".into(),
                last_seen: Instant::now(),
            },
        ];

        let block =
            format_stats_with_sources(&curr, &HashMap::new(), &sources, &HashMap::new(), 1.0)
                .unwrap();
        assert!(block.contains("TOTAL"));
        assert!(block.contains("10.00 MB/s"));
        assert!(block.contains("[sources]"));
        let steam_pos = block.find("steam.exe").unwrap();
        let edge_pos = block.find("msedge.exe").unwrap();
        assert!(steam_pos < edge_pos, "expected higher-rate source first");
        assert!(block.contains("cdn.steamstatic.com:443"));
    }

    #[test]
    fn truncate_display_handles_long_names() {
        assert_eq!(truncate_display("steam.exe", 22), "steam.exe");
        assert_eq!(
            truncate_display("very-long-application-name.exe", 15),
            "very-long-ap..."
        );
    }

    #[test]
    fn sources_registry_evicts_inactive_when_full() {
        let registry = StatsRegistry::default();
        let active = registry.get_or_create_source("active.exe");
        let _active_guard = active.track_connection();

        for i in 0..MAX_TRACKED_SOURCES {
            registry.get_or_create_source(&format!("old-{i}.exe"));
        }

        let snaps = registry.source_snapshots();
        assert!(snaps.len() <= MAX_TRACKED_SOURCES);
        assert!(
            snaps.iter().any(|s| s.name == "active.exe"),
            "active source must never be evicted"
        );
    }

    #[test]
    fn reset_counters_clears_totals_and_inactive_sources_while_preserving_active() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let registry = StatsRegistry::new(&[("eth".into(), ip)]);
        let iface = registry.get(ip).unwrap();
        let active_if_guard = iface.track_connection();
        iface.record_failure();
        iface.add_rx(4096);
        iface.add_tx(2048);

        let active_src = registry.get_or_create_source("active.exe");
        let active_src_guard = active_src.track_connection();
        active_src.add_rx(1024);
        active_src.add_tx(512);

        let idle_src = registry.get_or_create_source("idle.exe");
        idle_src.add_rx(999);

        registry.reset_counters();

        let snap = iface.snapshot();
        assert_eq!(snap.active, 1);
        assert_eq!(snap.total, 0);
        assert_eq!(snap.failed, 0);
        assert_eq!(snap.bytes_rx, 0);
        assert_eq!(snap.bytes_tx, 0);

        let sources = registry.source_snapshots();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].name, "active.exe");
        assert_eq!(sources[0].active, 1);
        assert_eq!(sources[0].bytes_rx, 0);
        assert_eq!(sources[0].bytes_tx, 0);

        drop(active_if_guard);
        drop(active_src_guard);
        assert_eq!(iface.snapshot().active, 0);
        assert_eq!(active_src.snapshot().active, 0);
    }
}
