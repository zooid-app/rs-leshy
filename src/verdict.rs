//! spec: openspec/changes/bootstrap-leshy/specs/detection-response/spec.md
//! spec: openspec/changes/bootstrap-leshy/specs/response-actions/spec.md
//! spec: openspec/changes/bootstrap-leshy/specs/decoys/spec.md

use std::net::IpAddr;

use crate::config::{Aggressiveness, Config, DecoyWhen, Mode};
use crate::flags::{ActorClass, is_private_or_loopback};
use crate::routes::RouteStatus;
use crate::trap::{Trap, under};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Forward,
    Shadow,
    Local(Trap),
    Block,
    ShadowWrite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub decoy_on_not_found: Option<Trap>,
    pub breadcrumbs: bool,
}

pub struct Context<'a> {
    pub config: &'a Config,
    pub client_ip: IpAddr,
    pub method: &'a str,
    pub path: &'a str,
    pub sec_fetch_site: Option<&'a str>,
    pub flagged: bool,
    pub flagged_class: Option<ActorClass>,
    pub allowed: bool,
    pub trap: Option<Trap>,
    pub route_status: RouteStatus,
    pub decoy_host: bool,
}

pub fn is_unsafe_method(method: &str) -> bool {
    !matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS" | "TRACE"
    )
}

pub fn normalized_signal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '+' {
            out.push(' ');
        } else if ch == '%' {
            let mut lookahead = chars.clone();
            let hi = lookahead.next().and_then(|c| c.to_digit(16));
            let lo = lookahead.next().and_then(|c| c.to_digit(16));
            let value = hi
                .and_then(|h| h.checked_mul(16))
                .and_then(|h| lo.and_then(|l| h.checked_add(l)))
                .and_then(|v| u8::try_from(v).ok());
            if let Some(byte) = value {
                let _ = chars.next();
                let _ = chars.next();
                out.push(char::from(byte).to_ascii_lowercase());
            } else {
                out.push('%');
            }
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

const INJECTION_PATTERNS: [&str; 6] = [
    "union select",
    "or 1=1",
    "sleep(",
    "benchmark(",
    "' or '",
    "1' or",
];

const METADATA_PATTERNS: [&str; 10] = [
    "169.254.169.254",
    "metadata.google.internal",
    "169.254.170.2",
    "fd00:ec2::254",
    "/latest/meta-data",
    "metadata/instance",
    "cluster.local",
    "kubernetes.default",
    "svc.cluster.local",
    "instance-data",
];

fn needs_normalisation(input: &str) -> bool {
    input
        .bytes()
        .any(|byte| matches!(byte, b'%' | b'+' | b'A'..=b'Z'))
}

fn contains_any(input: &str, patterns: &[&str]) -> bool {
    if needs_normalisation(input) {
        let lower = normalized_signal_text(input);
        patterns.iter().any(|pattern| lower.contains(pattern))
    } else {
        patterns.iter().any(|pattern| input.contains(pattern))
    }
}

pub fn is_injection(input: &str) -> bool {
    contains_any(input, &INJECTION_PATTERNS)
}

pub fn is_traversal(input: &str) -> bool {
    input.contains("..") || (input.contains('%') && normalized_signal_text(input).contains(".."))
}

pub fn is_metadata_target(input: &str) -> bool {
    contains_any(input, &METADATA_PATTERNS)
}

pub fn path_matches(list: &[String], path: &str) -> bool {
    list.iter().any(|allowed| {
        path == allowed
            || allowed == "/"
            || path
                .strip_prefix(allowed)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

pub fn is_allowed(config: &Config, client_ip: IpAddr, path: &str, token_present: bool) -> bool {
    token_present
        || config
            .allow_cidrs
            .iter()
            .any(|cidr| cidr.contains(client_ip))
        || path_matches(&config.allow_paths, path)
}

pub fn can_flag(config: &Config, client_ip: IpAddr, sec_fetch_site: Option<&str>) -> bool {
    if config.mode == Mode::Report {
        return false;
    }
    if is_private_or_loopback(client_ip) {
        return false;
    }
    if let Some(site) = sec_fetch_site
        && site.trim().eq_ignore_ascii_case("cross-site")
    {
        return false;
    }
    true
}

pub fn is_decoy_host(config: &Config, host: Option<&str>) -> bool {
    if config.decoy_hosts.is_empty() {
        return false;
    }
    let Some(host) = host else {
        return false;
    };
    let trimmed = host.trim();
    let lowered;
    let host = if trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        lowered = trimmed.to_ascii_lowercase();
        lowered.as_str()
    } else {
        trimmed
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']').map(|(inner, _)| inner))
        .unwrap_or_else(|| host.split(':').next().unwrap_or(host));
    config
        .decoy_hosts
        .iter()
        .any(|decoy| decoy == host || decoy == bare)
}

pub fn trap_enabled(config: &Config, trap: Option<Trap>) -> Option<Trap> {
    trap.filter(|matched| !config.disabled_traps.contains(matched))
}

pub fn match_trap(config: &Config, path: &str) -> Option<Trap> {
    trap_enabled(config, Trap::for_path_with_prefix(path, &config.prefix))
}

pub fn match_trap_for_aggressiveness(config: &Config, path: &str) -> Option<Trap> {
    match config.aggressiveness {
        Aggressiveness::Safe => {
            if under(path, &config.prefix) {
                match_trap(config, path)
            } else {
                trap_enabled(config, Trap::safe_probe(path))
            }
        }
        Aggressiveness::Balanced | Aggressiveness::Aggressive => match_trap(config, path),
    }
}

pub fn decide(ctx: &Context<'_>) -> Decision {
    let forward = Decision {
        action: Action::Forward,
        decoy_on_not_found: None,
        breadcrumbs: false,
    };
    if ctx.config.mode == Mode::Report || ctx.allowed {
        return forward;
    }
    if ctx
        .config
        .block_cidrs
        .iter()
        .any(|cidr| cidr.contains(ctx.client_ip))
    {
        return Decision {
            action: Action::Block,
            decoy_on_not_found: None,
            breadcrumbs: false,
        };
    }
    if ctx.decoy_host {
        let trap = ctx.trap.unwrap_or_else(|| {
            if under(ctx.path, &ctx.config.prefix) {
                Trap::Maze
            } else {
                Trap::Fallback
            }
        });
        return Decision {
            action: Action::Local(trap),
            decoy_on_not_found: None,
            breadcrumbs: false,
        };
    }
    if ctx.flagged && ctx.config.mode == Mode::Block {
        return Decision {
            action: Action::Block,
            decoy_on_not_found: None,
            breadcrumbs: false,
        };
    }
    if ctx.flagged && ctx.config.shadow_upstream.is_some() {
        if ctx.route_status != RouteStatus::Owned
            && under(ctx.path, &ctx.config.prefix)
            && let Some(trap) = ctx.trap
        {
            return Decision {
                action: Action::Local(trap),
                decoy_on_not_found: None,
                breadcrumbs: false,
            };
        }
        return Decision {
            action: Action::Shadow,
            decoy_on_not_found: None,
            breadcrumbs: false,
        };
    }
    if ctx.config.mode == Mode::Decoy
        && ctx.flagged
        && ctx.config.actions.isolate
        && ctx.flagged_class.is_some_and(ActorClass::is_agent)
    {
        let trap = ctx.trap.unwrap_or(Trap::Fallback);
        return Decision {
            action: Action::Local(trap),
            decoy_on_not_found: None,
            breadcrumbs: false,
        };
    }
    if ctx.config.mode == Mode::Decoy
        && ctx.flagged
        && ctx.config.actions.shadow_writes
        && is_unsafe_method(ctx.method)
    {
        return Decision {
            action: Action::ShadowWrite,
            decoy_on_not_found: None,
            breadcrumbs: false,
        };
    }
    Decision {
        action: Action::Forward,
        decoy_on_not_found: decoy_trap(ctx),
        breadcrumbs: ctx.config.switches.breadcrumbs,
    }
}

fn decoy_trap(ctx: &Context<'_>) -> Option<Trap> {
    if ctx.route_status == RouteStatus::Owned {
        return None;
    }
    if ctx.config.aggressiveness == Aggressiveness::Safe {
        if under(ctx.path, &ctx.config.prefix) {
            return if matching_trap_disabled(ctx) {
                None
            } else {
                ctx.trap
            };
        }
        if ctx.trap.is_some() {
            return None;
        }
        return if ctx.config.decoy_when == DecoyWhen::Always {
            fallback_trap(ctx.config)
        } else {
            None
        };
    }
    match ctx.route_status {
        RouteStatus::Owned => None,
        RouteStatus::Missing => {
            if matching_trap_disabled(ctx) {
                None
            } else {
                ctx.trap.or_else(|| fallback_trap(ctx.config))
            }
        }
        RouteStatus::Untracked => {
            if let Some(trap) = ctx.trap {
                Some(trap)
            } else if ctx.config.decoy_when == DecoyWhen::Always
                || ctx.config.aggressiveness == Aggressiveness::Aggressive
                || (ctx.flagged && ctx.config.mode == Mode::Decoy)
            {
                fallback_trap(ctx.config)
            } else {
                None
            }
        }
    }
}

fn fallback_trap(config: &Config) -> Option<Trap> {
    (!config.disabled_traps.contains(&Trap::Fallback)).then_some(Trap::Fallback)
}

fn matching_trap_disabled(ctx: &Context<'_>) -> bool {
    Trap::for_path_with_prefix(ctx.path, &ctx.config.prefix)
        .is_some_and(|trap| ctx.config.disabled_traps.contains(&trap))
}

pub fn can_inject_into_upstream(ctx: &Context<'_>) -> bool {
    ctx.config.mode != Mode::Report
        && ctx.flagged
        && ctx.config.switches.inject_links
        && ctx.flagged_class.is_some_and(ActorClass::is_agent)
}

pub fn actor_was_agent_trap(trap: Option<Trap>) -> bool {
    matches!(
        trap,
        Some(
            Trap::Discovery
                | Trap::AgentConfig
                | Trap::Mcp
                | Trap::GraphQl
                | Trap::Auth
                | Trap::Gate
                | Trap::CloudApi
                | Trap::HookAdmin
                | Trap::HookRegistry
                | Trap::HookGit
                | Trap::HookCloud
                | Trap::HookCluster
                | Trap::HookToken
                | Trap::Canary
        )
    )
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{
        Action, Context, decide, is_allowed, is_injection, is_traversal, normalized_signal_text,
    };
    use crate::config::{Config, ConfigError, Mode};
    use crate::flags::ActorClass;
    use crate::routes::RouteStatus;
    use crate::trap::Trap;

    fn config(extra: &[(&str, &str)]) -> Config {
        let base = [
            ("LESHY_UPSTREAM", "http://app:3000"),
            ("LESHY_AGGRESSIVENESS", "balanced"),
        ];
        Config::from_vars(
            base.iter()
                .chain(extra)
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )
        .unwrap()
    }

    fn public_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))
    }

    fn ctx(config: &Config, trap: Option<Trap>) -> Context<'_> {
        Context {
            config,
            client_ip: public_ip(),
            method: "GET",
            path: "/",
            sec_fetch_site: None,
            flagged: false,
            flagged_class: None,
            allowed: false,
            trap,
            route_status: RouteStatus::Untracked,
            decoy_host: false,
        }
    }

    #[test]
    fn report_mode_changes_nothing() {
        let config = config(&[("LESHY_MODE", "report"), ("LESHY_BREADCRUMBS", "true")]);
        let context = ctx(&config, Some(Trap::DotEnv));
        let decision = decide(&context);
        assert_eq!(decision.action, Action::Forward);
        assert_eq!(decision.decoy_on_not_found, None);
        assert!(!decision.breadcrumbs);
    }

    #[test]
    fn trap_swaps_not_found_by_default() {
        let config = config(&[]);
        let decision = decide(&ctx(&config, Some(Trap::DotEnv)));
        assert_eq!(decision.action, Action::Forward);
        assert_eq!(decision.decoy_on_not_found, Some(Trap::DotEnv));
    }

    #[test]
    fn decoy_when_always_waits_for_upstream() {
        let config = config(&[("LESHY_DECOY_WHEN", "always")]);
        let decision = decide(&ctx(&config, Some(Trap::DotEnv)));
        assert_eq!(decision.action, Action::Forward);
        assert_eq!(decision.decoy_on_not_found, Some(Trap::DotEnv));
        let mut unknown = ctx(&config, None);
        unknown.path = "/unknown";
        let decision = decide(&unknown);
        assert_eq!(decision.action, Action::Forward);
        assert_eq!(decision.decoy_on_not_found, Some(Trap::Fallback));
    }

    #[test]
    fn prefix_traps_wait_for_upstream() {
        let config = config(&[]);
        let mut maze = ctx(&config, Some(Trap::Maze));
        maze.path = "/_internal/x";
        let decision = decide(&maze);
        assert_eq!(decision.action, Action::Forward);
        assert_eq!(decision.decoy_on_not_found, Some(Trap::Maze));
        let mut mcp = ctx(&config, Some(Trap::Mcp));
        mcp.path = "/_internal/mcp";
        let decision = decide(&mcp);
        assert_eq!(decision.action, Action::Forward);
        assert_eq!(decision.decoy_on_not_found, Some(Trap::Mcp));
    }

    #[test]
    fn owned_routes_never_swap_not_found() {
        let config = config(&[]);
        let mut context = ctx(&config, Some(Trap::DotEnv));
        context.route_status = RouteStatus::Owned;
        context.flagged = true;
        let decision = decide(&context);
        assert_eq!(decision.action, Action::Forward);
        assert_eq!(decision.decoy_on_not_found, None);
    }

    #[test]
    fn missing_routes_use_catalog_or_fallback_decoy() {
        let config = config(&[]);
        let mut context = ctx(&config, Some(Trap::DotEnv));
        context.route_status = RouteStatus::Missing;
        assert_eq!(decide(&context).decoy_on_not_found, Some(Trap::DotEnv));
        let mut unknown = ctx(&config, None);
        unknown.route_status = RouteStatus::Missing;
        assert_eq!(decide(&unknown).decoy_on_not_found, Some(Trap::Fallback));
    }

    #[test]
    fn disabled_trap_suppresses_missing_route_decoy() {
        let config = config(&[("LESHY_DISABLED_TRAPS", "dotenv")]);
        let mut context = ctx(&config, None);
        context.path = "/.env";
        context.route_status = RouteStatus::Missing;
        assert_eq!(decide(&context).decoy_on_not_found, None);
    }

    #[test]
    fn block_mode_blocks_flagged_clients() {
        let config = config(&[("LESHY_MODE", "block")]);
        let mut context = ctx(&config, None);
        context.flagged = true;
        assert_eq!(decide(&context).action, Action::Block);
    }

    #[test]
    fn flagged_clients_get_fallback_decoys_on_not_found() {
        let config = config(&[]);
        let mut context = ctx(&config, None);
        context.flagged = true;
        let decision = decide(&context);
        assert_eq!(decision.action, Action::Forward);
        assert_eq!(decision.decoy_on_not_found, Some(Trap::Fallback));
    }

    #[test]
    fn isolation_answers_flagged_agents_locally() {
        let config = config(&[("LESHY_ISOLATE", "true")]);
        let mut context = ctx(&config, None);
        context.flagged = true;
        context.flagged_class = Some(ActorClass::AiAgent);
        assert_eq!(decide(&context).action, Action::Local(Trap::Fallback));
    }

    #[test]
    fn shadow_writes_answer_unsafe_methods() {
        let config = config(&[("LESHY_SHADOW_WRITES", "true")]);
        let mut context = ctx(&config, None);
        context.flagged = true;
        context.method = "POST";
        assert_eq!(decide(&context).action, Action::ShadowWrite);
        context.method = "GET";
        assert_eq!(decide(&context).action, Action::Forward);
    }

    #[test]
    fn allow_lists_win() {
        let config = config(&[
            ("LESHY_ALLOW_CIDRS", "203.0.113.0/24"),
            ("LESHY_ALLOW_PATHS", "/health"),
        ]);
        let other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        assert!(is_allowed(&config, public_ip(), "/anything", false));
        assert!(is_allowed(&config, other, "/health", false));
        assert!(is_allowed(&config, other, "/health/live", false));
        assert!(!is_allowed(&config, other, "/healthz", false));
        let mut context = ctx(&config, Some(Trap::DotEnv));
        context.allowed = true;
        assert_eq!(decide(&context).action, Action::Forward);
    }

    #[test]
    fn block_list_answers_403() {
        let config = config(&[("LESHY_BLOCK_CIDRS", "203.0.113.0/24")]);
        assert_eq!(decide(&ctx(&config, None)).action, Action::Block);
    }

    #[test]
    fn cross_site_and_private_peers_are_protected() {
        let cfg = config(&[]);
        assert!(!super::can_flag(&cfg, public_ip(), Some("cross-site")));
        assert!(!super::can_flag(
            &cfg,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            None
        ));
        let behind_proxy = config(&[("LESHY_TRUSTED_PROXY_HOPS", "1")]);
        assert!(!super::can_flag(
            &behind_proxy,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            None
        ));
        assert!(super::can_flag(&behind_proxy, public_ip(), None));
    }

    #[test]
    fn mode_parse_error_still_names_the_variable() {
        let result = Config::from_vars([
            ("LESHY_UPSTREAM".to_owned(), "http://app:1".to_owned()),
            ("LESHY_MODE".to_owned(), "nope".to_owned()),
        ]);
        assert!(matches!(result, Err(ConfigError::Invalid { .. })));
        assert_eq!(Mode::Report, Mode::Report);
    }

    #[test]
    fn encoded_probe_text_is_normalised_for_signals() {
        assert_eq!(
            normalized_signal_text("q=1+union%20select%20password"),
            "q=1 union select password"
        );
        assert_eq!(normalized_signal_text("path=%2e%2e%2fetc"), "path=../etc");
        assert_eq!(normalized_signal_text("keep%zzthis"), "keep%zzthis");
        assert!(is_injection("id=1%27%20or%20true"));
        assert!(is_traversal("path=%2e%2e%2fetc"));
        assert!(!is_injection("page=2"));
    }
    #[test]
    fn safe_mode_returns_404_without_fake_file_decoy() {
        let config = config(&[("LESHY_AGGRESSIVENESS", "safe")]);
        let mut context = ctx(&config, Some(Trap::DotEnv));
        context.path = "/.env";
        let decision = decide(&context);
        assert_eq!(decision.action, Action::Forward);
        assert_eq!(decision.decoy_on_not_found, None);
        let mut unknown = ctx(&config, None);
        unknown.path = "/missing";
        unknown.flagged = true;
        assert_eq!(decide(&unknown).decoy_on_not_found, None);
    }

    #[test]
    fn safe_mode_keeps_prefix_honeypot_and_always_widening() {
        let config = config(&[("LESHY_AGGRESSIVENESS", "safe")]);
        let mut login = ctx(&config, Some(Trap::Honeypot));
        login.path = "/_internal/login";
        assert_eq!(decide(&login).decoy_on_not_found, Some(Trap::Honeypot));
        let widened = config_with(&config, &[("LESHY_DECOY_WHEN", "always")]);
        let mut unknown = ctx(&widened, None);
        unknown.path = "/missing";
        assert_eq!(decide(&unknown).decoy_on_not_found, Some(Trap::Fallback));
    }

    #[test]
    fn aggressive_mode_widens_untracked_404s() {
        let config = config(&[("LESHY_AGGRESSIVENESS", "aggressive")]);
        let mut context = ctx(&config, None);
        context.path = "/missing";
        assert_eq!(decide(&context).decoy_on_not_found, Some(Trap::Fallback));
    }

    fn config_with(_base: &Config, extra: &[(&str, &str)]) -> Config {
        let mut values: Vec<(String, String)> = vec![
            ("LESHY_UPSTREAM".to_owned(), "http://app:3000".to_owned()),
            ("LESHY_AGGRESSIVENESS".to_owned(), "safe".to_owned()),
        ];
        for (name, value) in extra {
            values.push(((*name).to_owned(), (*value).to_owned()));
        }
        Config::from_vars(values).unwrap()
    }

    #[test]
    fn safe_probe_matching_is_curated() {
        let config = config(&[("LESHY_AGGRESSIVENESS", "safe")]);
        assert_eq!(
            super::match_trap_for_aggressiveness(&config, "/.env"),
            Some(Trap::DotEnv)
        );
        assert_eq!(
            super::match_trap_for_aggressiveness(&config, "/.service-account"),
            Some(Trap::CloudConfig)
        );
        assert_eq!(
            super::match_trap_for_aggressiveness(&config, "/openapi.json"),
            None
        );
        assert_eq!(
            super::match_trap_for_aggressiveness(&config, "/_internal/login"),
            Some(Trap::Honeypot)
        );
    }
}
