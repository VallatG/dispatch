use std::str::FromStr;

use eyre::{eyre, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainPattern {
    Any,
    WildcardSuffix(String),
    Exact(String),
}

impl DomainPattern {
    pub fn parse(raw: &str) -> Result<Self> {
        let norm = normalize_host(raw);
        if norm.is_empty() {
            return Err(eyre!("Empty domain pattern `{}`", raw));
        }
        if norm == "*" {
            return Ok(DomainPattern::Any);
        }
        if let Some(suffix) = norm.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return Err(eyre!("Invalid wildcard domain pattern `{}`", raw));
            }
            return Ok(DomainPattern::WildcardSuffix(suffix.to_string()));
        }
        if norm.contains('*') {
            return Err(eyre!(
                "Unsupported wildcard pattern `{}` (use `*` or `*.example.com`)",
                raw
            ));
        }
        Ok(DomainPattern::Exact(norm))
    }

    pub fn matches(&self, normalized_host: &str) -> bool {
        match self {
            DomainPattern::Any => !normalized_host.is_empty(),
            DomainPattern::Exact(exact) => normalized_host == exact,
            DomainPattern::WildcardSuffix(suffix) => {
                if normalized_host == suffix {
                    return true;
                }
                normalized_host.len() > suffix.len()
                    && normalized_host.ends_with(suffix)
                    && normalized_host.as_bytes()[normalized_host.len() - suffix.len() - 1] == b'.'
            }
        }
    }
}

impl FromStr for DomainPattern {
    type Err = eyre::Report;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinRule {
    pub pattern: DomainPattern,
    pub target: String,
}

impl FromStr for PinRule {
    type Err = eyre::Report;

    fn from_str(src: &str) -> Result<Self> {
        let (raw_pattern, raw_target) = src.split_once('=').ok_or_else(|| {
            eyre!(
                "Invalid route rule `{}`: expected `<pattern>=<interface_or_ip>`",
                src
            )
        })?;
        let pattern = DomainPattern::parse(raw_pattern)?;
        let target = raw_target.trim();
        if target.is_empty() {
            return Err(eyre!(
                "Invalid route rule `{}`: target interface or IP cannot be empty",
                src
            ));
        }
        Ok(PinRule {
            pattern,
            target: target.to_string(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessRule {
    pub process: String,
    pub target: String,
}

impl FromStr for ProcessRule {
    type Err = eyre::Report;

    fn from_str(src: &str) -> Result<Self> {
        let (raw_proc, raw_target) = src.split_once('=').ok_or_else(|| {
            eyre!(
                "Invalid process route rule `{}`: expected `<process.exe>=<interface_or_ip>`",
                src
            )
        })?;
        let process = normalize_process(raw_proc);
        if process.is_empty() {
            return Err(eyre!(
                "Invalid process route rule `{}`: process name cannot be empty",
                src
            ));
        }
        let target = raw_target.trim();
        if target.is_empty() {
            return Err(eyre!(
                "Invalid process route rule `{}`: target interface or IP cannot be empty",
                src
            ));
        }
        Ok(ProcessRule {
            process,
            target: target.to_string(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteDecision {
    Pinned(String),
    Sticky(String),
    Balanced,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutingRules {
    pub sticky_all: bool,
    pub sticky_domains: Vec<DomainPattern>,
    pub pin_rules: Vec<PinRule>,
    pub process_routes: Vec<ProcessRule>,
    pub sticky_processes: Vec<String>,
}

impl RoutingRules {
    pub fn decide(&self, host: Option<&str>, process: Option<&str>) -> RouteDecision {
        let norm_host = host.map(normalize_host).filter(|h| !h.is_empty());
        let norm_proc = process.map(normalize_process).filter(|p| !p.is_empty());

        if let Some(ref h) = norm_host {
            for rule in &self.pin_rules {
                if rule.pattern.matches(h) {
                    return RouteDecision::Pinned(rule.target.clone());
                }
            }
        }

        if let Some(ref p) = norm_proc {
            for rule in &self.process_routes {
                if process_matches(&rule.process, p) {
                    return RouteDecision::Pinned(rule.target.clone());
                }
            }
        }

        let domain_sticky = norm_host.as_ref().is_some_and(|h| {
            self.sticky_all || self.sticky_domains.iter().any(|pat| pat.matches(h))
        });
        let proc_sticky = norm_proc.as_ref().is_some_and(|p| {
            self.sticky_processes
                .iter()
                .any(|pat| process_matches(pat, p))
        });

        if domain_sticky || proc_sticky {
            let key = match (norm_host, norm_proc) {
                (Some(h), _) => h,
                (None, Some(p)) => format!("proc:{p}"),
                (None, None) => return RouteDecision::Balanced,
            };
            return RouteDecision::Sticky(key);
        }

        RouteDecision::Balanced
    }

    pub fn is_empty(&self) -> bool {
        !self.sticky_all
            && self.sticky_domains.is_empty()
            && self.pin_rules.is_empty()
            && self.process_routes.is_empty()
            && self.sticky_processes.is_empty()
    }
}

pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn normalize_process(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

pub fn process_matches(pattern: &str, actual: &str) -> bool {
    let p = normalize_process(pattern);
    let a = normalize_process(actual);
    if p.is_empty() || a.is_empty() {
        return false;
    }
    let p_base = p.strip_suffix(".exe").unwrap_or(&p);
    let a_base = a.strip_suffix(".exe").unwrap_or(&a);
    p == a || p_base == a_base
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_pattern_matching() {
        let exact = DomainPattern::parse("Example.COM.").unwrap();
        assert!(exact.matches("example.com"));
        assert!(!exact.matches("sub.example.com"));

        let wild = DomainPattern::parse("*.cloudflare.com").unwrap();
        assert!(wild.matches("cloudflare.com"));
        assert!(wild.matches("api.cloudflare.com"));
        assert!(wild.matches("a.b.cloudflare.com"));
        assert!(!wild.matches("notcloudflare.com"));

        let any = DomainPattern::parse("*").unwrap();
        assert!(any.matches("anything.test"));
        assert!(!any.matches(""));

        assert!(DomainPattern::parse("").is_err());
        assert!(DomainPattern::parse("*foo.com").is_err());
    }

    #[test]
    fn routing_priority_domain_pin_then_process_pin_then_sticky() {
        let rules = RoutingRules {
            sticky_all: false,
            sticky_domains: vec!["*.bank.example".parse().unwrap()],
            pin_rules: vec!["login.bank.example=Ethernet".parse().unwrap()],
            process_routes: vec!["Discord.exe=Ethernet".parse().unwrap()],
            sticky_processes: vec!["msedge".into()],
        };

        assert_eq!(
            rules.decide(Some("login.bank.example"), Some("discord.exe")),
            RouteDecision::Pinned("Ethernet".into())
        );
        assert_eq!(
            rules.decide(Some("voice.discord.gg"), Some("Discord.exe")),
            RouteDecision::Pinned("Ethernet".into())
        );
        assert_eq!(
            rules.decide(Some("API.bank.example."), Some("steam.exe")),
            RouteDecision::Sticky("api.bank.example".into())
        );
        assert_eq!(
            rules.decide(Some("example.org"), Some("msedge.exe")),
            RouteDecision::Sticky("example.org".into())
        );
        assert_eq!(
            rules.decide(None, Some("msedge.exe")),
            RouteDecision::Sticky("proc:msedge.exe".into())
        );
        assert_eq!(
            rules.decide(Some("cdn.game.example"), Some("steam.exe")),
            RouteDecision::Balanced
        );
    }

    #[test]
    fn pin_and_process_rule_parsing_validation() {
        let rule: PinRule = "*.youtube.com=Ethernet 2".parse().unwrap();
        assert_eq!(rule.target, "Ethernet 2");
        assert!(rule.pattern.matches("www.youtube.com"));

        let pr: ProcessRule = "Discord.exe=Ethernet".parse().unwrap();
        assert_eq!(pr.process, "discord.exe");
        assert_eq!(pr.target, "Ethernet");
        assert!(process_matches(&pr.process, "Discord.exe"));
        assert!(process_matches("discord", "Discord.exe"));
        assert!(!process_matches("steam", "Discord.exe"));

        assert!("no-equals".parse::<PinRule>().is_err());
        assert!("*.test=".parse::<PinRule>().is_err());
        assert!("=eth0".parse::<ProcessRule>().is_err());
    }
}
