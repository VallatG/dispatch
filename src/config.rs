use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
};

use eyre::{eyre, Context, Result};

use crate::dispatcher::DispatchStrategy;

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct FileConfig {
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub strategy: Option<DispatchStrategy>,
    pub connect_timeout: Option<u64>,
    pub ipv4_only: Option<bool>,
    pub stats_interval: Option<u64>,
    pub refresh_interval: Option<u64>,
    pub system_proxy: Option<bool>,
    pub winhttp: Option<bool>,
    pub proxy_bypass: Option<String>,
    pub tun: Option<bool>,
    pub tun_address: Option<String>,
    pub tun_mtu: Option<u16>,
    pub wintun_dll: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub no_log_file: Option<bool>,
    pub max_connections: Option<usize>,
    pub idle_timeout: Option<u64>,
    pub health_check_target: Option<String>,
    pub sticky_hosts: Option<bool>,
    pub sticky_domains: Option<Vec<String>>,
    pub routes: Option<Vec<String>>,
    pub process_routes: Option<Vec<String>>,
    pub sticky_processes: Option<Vec<String>>,
    pub web_ui: Option<SocketAddr>,
    pub tray: Option<bool>,
    pub addresses: Option<Vec<String>>,
}

pub fn default_app_dir() -> Result<PathBuf> {
    let base_dirs = directories::BaseDirs::new()
        .ok_or_else(|| eyre!("Couldn't find the user's local application data directory"))?;
    Ok(base_dirs.data_local_dir().join("Dispatch"))
}

pub fn default_config_path() -> Result<PathBuf> {
    Ok(default_app_dir()?.join("dispatch.toml"))
}

pub fn default_logs_dir() -> Result<PathBuf> {
    Ok(default_app_dir()?.join("logs"))
}

pub fn legacy_config_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(base_dirs) = directories::BaseDirs::new() {
        paths.push(
            base_dirs
                .data_local_dir()
                .join("dispatch-proxy")
                .join("dispatch.toml"),
        );
    }
    if let Some(dirs) = directories::ProjectDirs::from("", "", "dispatch-proxy") {
        paths.push(dirs.config_dir().join("dispatch.toml"));
    }
    paths
}

pub fn load_config(path: &Path) -> Result<FileConfig> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read config file `{}`", path.display()))?;
    parse_toml_config(&content)
        .with_context(|| format!("Failed to parse config file `{}`", path.display()))
}

pub fn save_config(path: &Path, cfg: &FileConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create config directory `{}`", parent.display()))?;
    }
    let content = serialize_toml_config(cfg);
    std::fs::write(path, content)
        .with_context(|| format!("Failed to write config file `{}`", path.display()))
}

fn escape_toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn push_string_array(out: &mut String, key: &str, values: &[String]) {
    if values.is_empty() {
        out.push_str(&format!("{key} = []\n"));
        return;
    }
    out.push_str(&format!("{key} = [\n"));
    for v in values {
        out.push_str(&format!("  \"{}\",\n", escape_toml_string(v)));
    }
    out.push_str("]\n");
}

pub fn serialize_toml_config(cfg: &FileConfig) -> String {
    let mut out = String::new();
    out.push_str("# Dispatch configuration\n");

    if let Some(ip) = cfg.ip {
        out.push_str(&format!("ip = \"{ip}\"\n"));
    }
    if let Some(port) = cfg.port {
        out.push_str(&format!("port = {port}\n"));
    }
    if let Some(strategy) = cfg.strategy {
        out.push_str(&format!("strategy = \"{strategy}\"\n"));
    }
    if let Some(timeout) = cfg.connect_timeout {
        out.push_str(&format!("connect_timeout = {timeout}\n"));
    }
    if let Some(ipv4_only) = cfg.ipv4_only {
        out.push_str(&format!("ipv4_only = {ipv4_only}\n"));
    }
    if let Some(stats_interval) = cfg.stats_interval {
        out.push_str(&format!("stats_interval = {stats_interval}\n"));
    }
    if let Some(refresh_interval) = cfg.refresh_interval {
        out.push_str(&format!("refresh_interval = {refresh_interval}\n"));
    }
    if let Some(max_connections) = cfg.max_connections {
        out.push_str(&format!("max_connections = {max_connections}\n"));
    }
    if let Some(idle_timeout) = cfg.idle_timeout {
        out.push_str(&format!("idle_timeout = {idle_timeout}\n"));
    }
    if let Some(ref target) = cfg.health_check_target {
        out.push_str(&format!(
            "health_check_target = \"{}\"\n",
            escape_toml_string(target)
        ));
    }
    if let Some(system_proxy) = cfg.system_proxy {
        out.push_str(&format!("system_proxy = {system_proxy}\n"));
    }
    if let Some(winhttp) = cfg.winhttp {
        out.push_str(&format!("winhttp = {winhttp}\n"));
    }
    if let Some(ref bypass) = cfg.proxy_bypass {
        out.push_str(&format!(
            "proxy_bypass = \"{}\"\n",
            escape_toml_string(bypass)
        ));
    }
    if let Some(tun) = cfg.tun {
        out.push_str(&format!("tun = {tun}\n"));
    }
    if let Some(ref tun_address) = cfg.tun_address {
        out.push_str(&format!(
            "tun_address = \"{}\"\n",
            escape_toml_string(tun_address)
        ));
    }
    if let Some(tun_mtu) = cfg.tun_mtu {
        out.push_str(&format!("tun_mtu = {tun_mtu}\n"));
    }
    if let Some(ref wintun_dll) = cfg.wintun_dll {
        out.push_str(&format!(
            "wintun_dll = \"{}\"\n",
            escape_toml_string(wintun_dll)
        ));
    }
    if let Some(ref web_ui) = cfg.web_ui {
        out.push_str(&format!("web_ui = \"{web_ui}\"\n"));
    }
    if let Some(tray) = cfg.tray {
        out.push_str(&format!("tray = {tray}\n"));
    }
    if let Some(no_log_file) = cfg.no_log_file {
        out.push_str(&format!("no_log_file = {no_log_file}\n"));
    }
    if let Some(ref username) = cfg.username {
        out.push_str(&format!(
            "username = \"{}\"\n",
            escape_toml_string(username)
        ));
    }
    if let Some(ref password) = cfg.password {
        out.push_str(&format!(
            "password = \"{}\"\n",
            escape_toml_string(password)
        ));
    }
    if let Some(sticky_hosts) = cfg.sticky_hosts {
        out.push_str(&format!("sticky_hosts = {sticky_hosts}\n"));
    }
    if let Some(ref sticky_domains) = cfg.sticky_domains {
        push_string_array(&mut out, "sticky_domains", sticky_domains);
    }
    if let Some(ref routes) = cfg.routes {
        push_string_array(&mut out, "routes", routes);
    }
    if let Some(ref process_routes) = cfg.process_routes {
        push_string_array(&mut out, "process_routes", process_routes);
    }
    if let Some(ref sticky_processes) = cfg.sticky_processes {
        push_string_array(&mut out, "sticky_processes", sticky_processes);
    }
    if let Some(ref addresses) = cfg.addresses {
        push_string_array(&mut out, "addresses", addresses);
    }

    out
}

pub fn parse_toml_config(input: &str) -> Result<FileConfig> {
    let mut cfg = FileConfig::default();
    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0;

    while idx < lines.len() {
        let line_no = idx + 1;
        let stripped = strip_comment(lines[idx]).trim();
        idx += 1;

        if stripped.is_empty() {
            continue;
        }

        let Some((raw_key, raw_val)) = stripped.split_once('=') else {
            return Err(eyre!(
                "Line {}: expected `key = value`, got `{}`",
                line_no,
                stripped
            ));
        };

        let key = raw_key.trim();
        let val = raw_val.trim();

        let full_val = if val.starts_with('[') && !array_closed(val) {
            let mut acc = String::from(val);
            let mut closed = false;
            while idx < lines.len() {
                let next_stripped = strip_comment(lines[idx]).trim();
                idx += 1;
                if next_stripped.is_empty() {
                    continue;
                }
                acc.push(' ');
                acc.push_str(next_stripped);
                if array_closed(&acc) {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err(eyre!("Line {}: unclosed array for key `{}`", line_no, key));
            }
            acc
        } else {
            val.to_string()
        };

        match key {
            "ip" => {
                let s = parse_string(&full_val, line_no)?;
                cfg.ip =
                    Some(s.parse::<IpAddr>().with_context(|| {
                        format!("Line {}: invalid IP address `{}`", line_no, s)
                    })?);
            }
            "port" => {
                cfg.port =
                    Some(parse_u64(&full_val, line_no)?.try_into().map_err(|_| {
                        eyre!("Line {}: port must be between 0 and 65535", line_no)
                    })?);
            }
            "strategy" => {
                let s = parse_string(&full_val, line_no)?;
                cfg.strategy = Some(match s.as_str() {
                    "smooth-wrr" => DispatchStrategy::SmoothWrr,
                    "wrr" => DispatchStrategy::Wrr,
                    "least-conn" => DispatchStrategy::LeastConn,
                    "adaptive" => DispatchStrategy::Adaptive,
                    other => {
                        return Err(eyre!(
                            "Line {}: invalid strategy `{}` (expected smooth-wrr, wrr, least-conn, or adaptive)",
                            line_no,
                            other
                        ));
                    }
                });
            }
            "connect_timeout" => {
                let v = parse_u64(&full_val, line_no)?;
                if v == 0 {
                    return Err(eyre!("Line {}: connect_timeout must be >= 1", line_no));
                }
                cfg.connect_timeout = Some(v);
            }
            "ipv4_only" => cfg.ipv4_only = Some(parse_bool(&full_val, line_no)?),
            "stats_interval" => cfg.stats_interval = Some(parse_u64(&full_val, line_no)?),
            "refresh_interval" => cfg.refresh_interval = Some(parse_u64(&full_val, line_no)?),
            "system_proxy" => cfg.system_proxy = Some(parse_bool(&full_val, line_no)?),
            "winhttp" => cfg.winhttp = Some(parse_bool(&full_val, line_no)?),
            "proxy_bypass" => cfg.proxy_bypass = Some(parse_string(&full_val, line_no)?),
            "tun" => cfg.tun = Some(parse_bool(&full_val, line_no)?),
            "tun_address" => {
                let s = parse_string(&full_val, line_no)?;
                crate::tun::parse_ipv4_cidr(&s)
                    .with_context(|| format!("Line {}: invalid tun_address `{}`", line_no, s))?;
                cfg.tun_address = Some(s);
            }
            "tun_mtu" => {
                let v = parse_u64(&full_val, line_no)?;
                if !(576..=9000).contains(&v) {
                    return Err(eyre!(
                        "Line {}: tun_mtu must be between 576 and 9000",
                        line_no
                    ));
                }
                cfg.tun_mtu = Some(v as u16);
            }
            "wintun_dll" => cfg.wintun_dll = Some(parse_string(&full_val, line_no)?),
            "username" => cfg.username = Some(parse_string(&full_val, line_no)?),
            "password" => cfg.password = Some(parse_string(&full_val, line_no)?),
            "no_log_file" => cfg.no_log_file = Some(parse_bool(&full_val, line_no)?),
            "max_connections" => {
                cfg.max_connections = Some(
                    parse_u64(&full_val, line_no)?
                        .try_into()
                        .map_err(|_| eyre!("Line {}: max_connections out of range", line_no))?,
                );
            }
            "idle_timeout" => cfg.idle_timeout = Some(parse_u64(&full_val, line_no)?),
            "health_check_target" => {
                cfg.health_check_target = Some(parse_string(&full_val, line_no)?);
            }
            "sticky_hosts" => cfg.sticky_hosts = Some(parse_bool(&full_val, line_no)?),
            "sticky_domains" => cfg.sticky_domains = Some(parse_string_array(&full_val, line_no)?),
            "routes" => cfg.routes = Some(parse_string_array(&full_val, line_no)?),
            "process_routes" => cfg.process_routes = Some(parse_string_array(&full_val, line_no)?),
            "sticky_processes" => {
                cfg.sticky_processes = Some(parse_string_array(&full_val, line_no)?)
            }
            "web_ui" => {
                let s = parse_string(&full_val, line_no)?;
                let addr = s
                    .parse::<SocketAddr>()
                    .with_context(|| format!("Line {}: invalid web_ui address `{}`", line_no, s))?;
                if !addr.ip().is_loopback() {
                    return Err(eyre!(
                        "Line {}: web_ui address `{}` must be a loopback address (e.g. 127.0.0.1:9090 or [::1]:9090)",
                        line_no,
                        addr
                    ));
                }
                cfg.web_ui = Some(addr);
            }
            "tray" => cfg.tray = Some(parse_bool(&full_val, line_no)?),
            "addresses" => cfg.addresses = Some(parse_string_array(&full_val, line_no)?),
            other => {
                return Err(eyre!(
                    "Line {}: unknown configuration key `{}`",
                    line_no,
                    other
                ));
            }
        }
    }

    Ok(cfg)
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn array_closed(s: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth = 0isize;

    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '[' if !in_double && !in_single => depth += 1,
            ']' if !in_double && !in_single => {
                depth -= 1;
                if depth == 0 {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn parse_string(val: &str, line_no: usize) -> Result<String> {
    let val = val.trim();
    if let Some(inner) = val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(inner.to_string());
    }
    if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        return Err(eyre!(
                            "Line {}: unsupported escape sequence `\\{}`",
                            line_no,
                            other
                        ));
                    }
                    None => {
                        return Err(eyre!("Line {}: trailing backslash in string", line_no));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    Err(eyre!(
        "Line {}: expected quoted string, got `{}`",
        line_no,
        val
    ))
}

fn parse_bool(val: &str, line_no: usize) -> Result<bool> {
    match val.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(eyre!(
            "Line {}: expected `true` or `false`, got `{}`",
            line_no,
            other
        )),
    }
}

fn parse_u64(val: &str, line_no: usize) -> Result<u64> {
    u64::from_str(val.trim())
        .with_context(|| format!("Line {}: expected unsigned integer, got `{}`", line_no, val))
}

fn parse_string_array(val: &str, line_no: usize) -> Result<Vec<String>> {
    let val = val.trim();
    let inner = val
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| eyre!("Line {}: expected array `[...]`, got `{}`", line_no, val))?
        .trim();

    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut start = 0;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            ',' if !in_double && !in_single => {
                let token = inner[start..idx].trim();
                if !token.is_empty() {
                    items.push(parse_string(token, line_no)?);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }

    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(parse_string(tail, line_no)?);
    }

    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_toml_config_with_multiline_array() {
        let input = r#"
# Example dispatch config
ip = "127.0.0.1"
port = 1080
strategy = "least-conn"
connect_timeout = 15
ipv4_only = true
stats_interval = 2
refresh_interval = 10
system_proxy = true
winhttp = false
proxy_bypass = 'localhost;127.0.0.1;192.168.*;10.*;<local>' # inline comment
username = "user"
password = "p\"a\\ss"
no_log_file = true
max_connections = 512
idle_timeout = 180
health_check_target = "1.1.1.1:443"
sticky_hosts = true
sticky_domains = ["*.bank.example"]
routes = ["*.local.example=Ethernet"]
process_routes = ["Discord.exe=Ethernet"]
sticky_processes = ["msedge.exe"]
web_ui = "127.0.0.1:9090"
tray = true
addresses = [
  "Ethernet 2/7", # phone tethering
  "Ethernet/3",
]
"#;

        let cfg = parse_toml_config(input).unwrap();
        assert_eq!(cfg.ip, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(cfg.port, Some(1080));
        assert_eq!(cfg.strategy, Some(DispatchStrategy::LeastConn));
        assert_eq!(cfg.connect_timeout, Some(15));
        assert_eq!(cfg.ipv4_only, Some(true));
        assert_eq!(cfg.stats_interval, Some(2));
        assert_eq!(cfg.refresh_interval, Some(10));
        assert_eq!(cfg.system_proxy, Some(true));
        assert_eq!(cfg.winhttp, Some(false));
        assert_eq!(
            cfg.proxy_bypass.as_deref(),
            Some("localhost;127.0.0.1;192.168.*;10.*;<local>")
        );
        assert_eq!(cfg.username.as_deref(), Some("user"));
        assert_eq!(cfg.password.as_deref(), Some("p\"a\\ss"));
        assert_eq!(cfg.no_log_file, Some(true));
        assert_eq!(cfg.max_connections, Some(512));
        assert_eq!(cfg.idle_timeout, Some(180));
        assert_eq!(cfg.health_check_target.as_deref(), Some("1.1.1.1:443"));
        assert_eq!(cfg.sticky_hosts, Some(true));
        assert_eq!(cfg.sticky_domains, Some(vec!["*.bank.example".into()]));
        assert_eq!(cfg.routes, Some(vec!["*.local.example=Ethernet".into()]));
        assert_eq!(
            cfg.process_routes,
            Some(vec!["Discord.exe=Ethernet".into()])
        );
        assert_eq!(cfg.sticky_processes, Some(vec!["msedge.exe".into()]));
        assert_eq!(cfg.web_ui, Some("127.0.0.1:9090".parse().unwrap()));
        assert_eq!(cfg.tray, Some(true));
        assert_eq!(
            cfg.addresses,
            Some(vec!["Ethernet 2/7".into(), "Ethernet/3".into()])
        );
    }

    #[test]
    fn round_trip_serialize_and_parse_config() {
        let cfg = FileConfig {
            ip: Some("127.0.0.1".parse().unwrap()),
            port: Some(1080),
            strategy: Some(DispatchStrategy::Adaptive),
            connect_timeout: Some(10),
            ipv4_only: Some(true),
            stats_interval: Some(2),
            refresh_interval: Some(15),
            system_proxy: Some(true),
            winhttp: Some(false),
            proxy_bypass: Some("localhost;127.0.0.1;<local>".into()),
            tun: Some(false),
            tun_address: Some("198.18.0.1/24".into()),
            tun_mtu: Some(1500),
            wintun_dll: Some("C:\\Dispatch\\wintun.dll".into()),
            username: Some("alice".into()),
            password: Some("p\"a\\ss".into()),
            no_log_file: Some(true),
            max_connections: Some(1024),
            idle_timeout: Some(300),
            health_check_target: Some("1.1.1.1:443".into()),
            sticky_hosts: Some(false),
            sticky_domains: Some(vec!["*.cloudflare.com".into()]),
            routes: Some(vec!["*.example.com=Ethernet".into()]),
            process_routes: Some(vec!["Discord.exe=Ethernet".into()]),
            sticky_processes: Some(vec!["msedge.exe".into()]),
            web_ui: Some("127.0.0.1:9090".parse().unwrap()),
            tray: Some(true),
            addresses: Some(vec!["Ethernet 2/7".into(), "Ethernet/3".into()]),
        };

        let serialized = serialize_toml_config(&cfg);
        let parsed = parse_toml_config(&serialized).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn rejects_unknown_key_and_invalid_values() {
        assert!(parse_toml_config("unknown = 1").is_err());
        assert!(parse_toml_config("port = 99999").is_err());
        assert!(parse_toml_config("strategy = \"random\"").is_err());
        assert!(parse_toml_config("connect_timeout = 0").is_err());
        assert!(parse_toml_config("addresses = [\"10.0.0.1\"").is_err());
        assert!(parse_toml_config("web_ui = \"0.0.0.0:9090\"").is_err());
    }

    #[test]
    fn unified_paths_share_app_dir() {
        let app_dir = default_app_dir().unwrap();
        assert_eq!(
            app_dir.file_name().and_then(|s| s.to_str()),
            Some("Dispatch")
        );
        assert_eq!(
            default_config_path().unwrap(),
            app_dir.join("dispatch.toml")
        );
        assert_eq!(default_logs_dir().unwrap(), app_dir.join("logs"));
    }
}
