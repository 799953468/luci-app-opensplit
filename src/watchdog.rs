use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime};

use crate::config::{
    GatewayConfig, GwStatus, IpFamily, OpenSplitConfig, read_gw_status, resolve_effective_gateway,
    write_gw_status,
};
use crate::core;
use crate::dnsmasq;
use crate::env::{AppEnv, atomic_write, ensure_dir};
use crate::error::Result;
use crate::log;
use crate::net::{is_ipv6_link_local_str, is_valid_ipv4, is_valid_ipv6};
use crate::nft;
use crate::nss;
use crate::platform;
use crate::route;
use crate::state;
use crate::types::{NssSummary, TelemetryReport, WatchdogState};

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogMode {
    Run,
    Once,
    Init,
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CycleMode {
    Once,
    Init,
    Tick,
}

#[derive(Debug, Clone, Copy)]
struct ProbeOutcome {
    ok: bool,
    latency_ms: Option<f64>,
}

struct ParsedTarget {
    host: String,
    scoped: String,
    port: u16,
}

fn round_ms(ms: f64) -> f64 {
    if !ms.is_finite() || ms < 0.0 {
        return 0.0;
    }
    if ms < 0.1 {
        0.1
    } else if ms < 10.0 {
        (ms * 10.0).round() / 10.0
    } else {
        ms.round()
    }
}

fn extract_ping_ms(output: &str) -> Option<f64> {
    let pos = output.find("time=")?;
    let rest = &output[pos + 5..];
    let num_str: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let val = num_str.parse::<f64>().ok()?;
    Some(round_ms(val))
}

fn default_target(ctype: &str, fam: IpFamily, gw_ip: &str, v4_hint: &str) -> String {
    match ctype {
        "none" => String::new(),
        "icmp" | "dns" => gw_ip.to_string(),
        "tcp" => {
            let mut tcp_port: u16 = 7890;
            if fam == IpFamily::V6 && !v4_hint.is_empty()
                && let Some((_, p_str)) = v4_hint.rsplit_once(':')
                && let Ok(p) = p_str.parse::<u16>()
                && p >= 1
            {
                tcp_port = p;
            }
            match fam {
                IpFamily::V6 => format!("[{gw_ip}]:{tcp_port}"),
                IpFamily::V4 => format!("{gw_ip}:{tcp_port}"),
            }
        }
        "http" => "http://cp.cloudflare.com/generate_204".to_string(),
        _ => gw_ip.to_string(),
    }
}

fn parse_host_port(raw: &str, fam: IpFamily, def_port: u16, dev: &str) -> ParsedTarget {
    let raw_t = raw.trim();
    let mut host = raw_t.to_string();
    let mut port = def_port;

    if let Some(inner) = raw_t.strip_prefix('[') {
        if let Some((h, p_str)) = inner.split_once("]:") {
            host = h.to_string();
            if let Ok(p) = p_str.parse::<u16>()
                && p >= 1
            {
                port = p;
            }
        } else if let Some(h) = inner.strip_suffix(']') {
            host = h.to_string();
        }
    } else if fam == IpFamily::V4
        && let Some((h, p_str)) = raw_t.split_once(':')
    {
        host = h.to_string();
        if let Ok(p) = p_str.parse::<u16>()
            && p >= 1
        {
            port = p;
        }
    }

    let mut scoped = host.clone();
    if fam == IpFamily::V6 {
        let host_copy = host.clone();
        if let Some((bare, _zone)) = host_copy.split_once('%') {
            scoped = host_copy.clone();
            host = bare.to_string();
        } else if is_ipv6_link_local_str(&host) && !dev.is_empty() {
            scoped = format!("{host}%{dev}");
        }
    }

    ParsedTarget { host, scoped, port }
}

fn extract_probe_ip_for_rule(
    ctype: &str,
    target: &str,
    fam: IpFamily,
    gw_ip: &str,
) -> Option<String> {
    if ctype == "none" {
        return None;
    }
    if target.is_empty() {
        return (ctype != "http").then(|| gw_ip.to_string());
    }
    let mut host = target;
    if ctype == "http" {
        host = host
            .strip_prefix("http://")
            .or_else(|| host.strip_prefix("https://"))
            .unwrap_or(host);
        if let Some((h, _)) = host.split_once('/') {
            host = h;
        }
    }
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((h, _)) = rest.split_once("]:") {
            host = h;
        } else if let Some(h) = rest.strip_suffix(']') {
            host = h;
        }
    } else if fam == IpFamily::V4
        && let Some((h, _)) = host.split_once(':')
    {
        host = h;
    }
    match fam {
        IpFamily::V4 => is_valid_ipv4(host).then(|| host.to_string()),
        IpFamily::V6 => is_valid_ipv6(host).then(|| host.to_string()),
    }
}

fn ensure_probe_route_for_stack(
    env: &AppEnv,
    gw: &GatewayConfig,
    fam: IpFamily,
    ctype: &str,
    target: &str,
    gw_ip: &str,
) {
    if env.dry_run || ctype == "none" || !platform::command_exists(env, "ip") {
        return;
    }
    let Some(probe_ip) = extract_probe_ip_for_rule(ctype, target, fam, gw_ip) else {
        return;
    };
    if probe_ip == gw_ip {
        return;
    }

    let ip_flag = match fam {
        IpFamily::V4 => "-4",
        IpFamily::V6 => "-6",
    };
    let pref = (800 + gw.slot.saturating_sub(1)).min(849);
    let pref_str = pref.to_string();
    let tab_str = gw.rt_table.to_string();

    if let Ok(out) = platform::run_command_output(env, "ip", &[ip_flag, "rule", "show"])
        && out.status.success()
    {
        let rules_txt = String::from_utf8_lossy(&out.stdout);
        let already = rules_txt.lines().any(|line| {
            line.starts_with(&format!("{pref}:"))
                && line.contains(&probe_ip)
                && line.contains(&format!("lookup {tab_str}"))
        });
        if already {
            return;
        }
    }

    let _ = platform::run_command_output(
        env,
        "ip",
        &[
            ip_flag,
            "rule",
            "del",
            "iif",
            "lo",
            "to",
            &probe_ip,
            "lookup",
            &tab_str,
        ],
    );
    let _ = platform::run_command_output(
        env,
        "ip",
        &[
            ip_flag,
            "rule",
            "add",
            "iif",
            "lo",
            "to",
            &probe_ip,
            "lookup",
            &tab_str,
            "pref",
            &pref_str,
        ],
    );
}

fn is_cli_flag_rejected(combined: &str) -> bool {
    let low = combined.to_ascii_lowercase();
    low.contains("unrecognized")
        || low.contains("invalid")
        || low.contains("illegal")
        || low.contains("usage:")
        || low.contains("not found")
}

fn probe_icmp(
    env: &AppEnv,
    fam: IpFamily,
    target: &str,
    timeout: u32,
    dev: &str,
    gw_ip: &str,
) -> (bool, Option<f64>) {
    let parsed = parse_host_port(target, fam, 0, dev);
    if parsed.host.is_empty() {
        return (false, None);
    }

    let use_iface = !dev.is_empty()
        && (parsed.host == gw_ip
            || (fam == IpFamily::V6 && is_ipv6_link_local_str(&parsed.host)));
    let timeout_str = timeout.to_string();

    let build_args = |flag: Option<&'static str>| -> Vec<&str> {
        let mut a = Vec::new();
        if let Some(f) = flag {
            a.push(f);
        }
        a.extend(["-c", "1", "-W", timeout_str.as_str()]);
        if use_iface {
            a.extend(["-I", dev]);
        }
        a.push(parsed.host.as_str());
        a
    };

    match fam {
        IpFamily::V4 => {
            if !platform::command_exists(env, "ping") {
                return (false, None);
            }
            let args4 = build_args(Some("-4"));
            if let Ok(out) = platform::run_command_output(env, "ping", &args4) {
                let text = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                if out.status.success() {
                    return (true, extract_ping_ms(&text));
                }
                if is_cli_flag_rejected(&text) {
                    let args_plain = build_args(None);
                    if let Ok(out2) = platform::run_command_output(env, "ping", &args_plain) {
                        let text2 = format!(
                            "{}\n{}",
                            String::from_utf8_lossy(&out2.stdout),
                            String::from_utf8_lossy(&out2.stderr)
                        );
                        if out2.status.success() {
                            return (true, extract_ping_ms(&text2));
                        }
                    }
                }
            }
            (false, None)
        }
        IpFamily::V6 => {
            if platform::command_exists(env, "ping") {
                let args6 = build_args(Some("-6"));
                if let Ok(out) = platform::run_command_output(env, "ping", &args6) {
                    let text = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    if out.status.success() {
                        return (true, extract_ping_ms(&text));
                    }
                    if !is_cli_flag_rejected(&text) {
                        return (false, None);
                    }
                }
            }
            if platform::command_exists(env, "ping6") {
                let args_p6 = build_args(None);
                if let Ok(out) = platform::run_command_output(env, "ping6", &args_p6) {
                    let text = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    if out.status.success() {
                        return (true, extract_ping_ms(&text));
                    }
                }
            }
            (false, None)
        }
    }
}

fn probe_tcp(
    env: &AppEnv,
    fam: IpFamily,
    target: &str,
    timeout: u32,
    dev: &str,
) -> (bool, Option<f64>) {
    let parsed = parse_host_port(target, fam, 7890, dev);
    if parsed.scoped.is_empty() || parsed.port == 0 {
        return (false, None);
    }
    let timeout_str = timeout.to_string();
    let port_str = parsed.port.to_string();

    if platform::command_exists(env, "nc")
        && let Ok(out) =
            platform::run_command_output(env, "nc", &["-z", "-w", &timeout_str, &parsed.scoped, &port_str])
    {
        if out.status.success() {
            return (true, None);
        }
        let err_txt = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !is_cli_flag_rejected(&err_txt) {
            return (false, None);
        }
    }

    if platform::command_exists(env, "curl") {
        let ff = match fam {
            IpFamily::V4 => "-4",
            IpFamily::V6 => "-6",
        };
        let url_host = match fam {
            IpFamily::V6 => format!("[{}]", parsed.scoped.replace('%', "%25")),
            IpFamily::V4 => parsed.scoped.clone(),
        };
        let url = format!("http://{url_host}:{}/", parsed.port);
        if let Ok(out) = platform::run_command_output(
            env,
            "curl",
            &[
                ff,
                "--connect-timeout",
                &timeout_str,
                "--max-time",
                &timeout_str,
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{time_connect}",
                &url,
            ],
        ) {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Ok(secs) = stdout.trim().parse::<f64>()
                && secs > 0.0
            {
                return (true, Some(round_ms(secs * 1000.0)));
            }
            if out.status.success() {
                return (true, None);
            }
            return (false, None);
        }
    }

    if platform::command_exists(env, "nc")
        && platform::command_exists(env, "timeout")
        && let Ok(out) =
            platform::run_command_output(env, "timeout", &[&timeout_str, "nc", &parsed.scoped, &port_str])
    {
        return (out.status.success(), None);
    }

    log::warn("No TCP probe tool available (need nc or curl)");
    (false, None)
}

fn probe_dns(env: &AppEnv, fam: IpFamily, target: &str, timeout: u32, dev: &str) -> bool {
    let parsed = parse_host_port(target, fam, 53, dev);
    if parsed.scoped.is_empty() {
        return false;
    }
    let query = "www.gstatic.com";
    let t_opt = format!("-timeout={timeout}");

    if platform::command_exists(env, "nslookup") {
        if let Ok(out) =
            platform::run_command_output(env, "nslookup", &[&t_opt, query, &parsed.scoped])
        {
            if out.status.success() {
                return true;
            }
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if is_cli_flag_rejected(&combined)
                && let Ok(out2) = platform::run_command_output(env, "nslookup", &[query, &parsed.scoped])
            {
                return out2.status.success();
            }
            return false;
        }
    }

    if platform::command_exists(env, "dig") {
        let time_arg = format!("+time={timeout}");
        let srv_arg = format!("@{}", parsed.scoped);
        if let Ok(out) =
            platform::run_command_output(env, "dig", &[&time_arg, "+tries=1", &srv_arg, query])
        {
            return out.status.success();
        }
    }

    if platform::command_exists(env, "drill") {
        let srv_arg = format!("@{}", parsed.scoped);
        if let Ok(out) = platform::run_command_output(env, "drill", &[&srv_arg, query]) {
            return out.status.success();
        }
    }

    log::warn("No DNS probe tool available (need nslookup, dig, or drill)");
    false
}

fn probe_http(env: &AppEnv, fam: IpFamily, target: &str, timeout: u32) -> (bool, Option<f64>) {
    if target.is_empty() {
        return (false, None);
    }
    let ff = match fam {
        IpFamily::V4 => "-4",
        IpFamily::V6 => "-6",
    };
    let timeout_str = timeout.to_string();

    if platform::command_exists(env, "curl") {
        if let Ok(out) = platform::run_command_output(
            env,
            "curl",
            &[
                ff,
                "-fsS",
                "-o",
                "/dev/null",
                "-w",
                "%{time_total}",
                "--connect-timeout",
                &timeout_str,
                "--max-time",
                &timeout_str,
                target,
            ],
        ) {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let ms = stdout
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|v| *v > 0.0)
                    .map(|s| round_ms(s * 1000.0));
                return (true, ms);
            }
            return (false, None);
        }
    }

    if platform::command_exists(env, "uclient-fetch")
        && let Ok(out) = platform::run_command_output(
            env,
            "uclient-fetch",
            &[ff, "-T", &timeout_str, "-q", "-O", "/dev/null", target],
        )
    {
        return (out.status.success(), None);
    }

    if platform::command_exists(env, "wget")
        && let Ok(out) =
            platform::run_command_output(env, "wget", &["-T", &timeout_str, "-q", "-O", "/dev/null", target])
    {
        return (out.status.success(), None);
    }

    log::warn("No HTTP probe tool available (need curl, uclient-fetch, or wget)");
    (false, None)
}

fn probe_stack(env: &AppEnv, gw: &GatewayConfig, fam: IpFamily) -> ProbeOutcome {
    let ctype = if gw.check_type.is_empty() {
        "tcp"
    } else {
        gw.check_type.as_str()
    };
    if ctype == "none" {
        return ProbeOutcome {
            ok: true,
            latency_ms: Some(0.0),
        };
    }

    let timeout = gw.check_timeout.max(1);
    let (gw_ip, raw_target) = match fam {
        IpFamily::V4 => (gw.ipv4.as_str(), gw.check_target_v4.as_str()),
        IpFamily::V6 => (gw.ipv6.as_str(), gw.check_target_v6.as_str()),
    };

    let target = if raw_target.is_empty() {
        default_target(ctype, fam, gw_ip, &gw.check_target_v4)
    } else {
        raw_target.to_string()
    };

    ensure_probe_route_for_stack(env, gw, fam, ctype, &target, gw_ip);

    let t0 = platform::now_millis();
    let (ok, measured_ms) = match ctype {
        "icmp" => probe_icmp(env, fam, &target, timeout, &gw.iface_dev, gw_ip),
        "tcp" => probe_tcp(env, fam, &target, timeout, &gw.iface_dev),
        "dns" => (probe_dns(env, fam, &target, timeout, &gw.iface_dev), None),
        "http" => probe_http(env, fam, &target, timeout),
        other => {
            log::warn(&format!(
                "Gateway {} has unknown check_type '{other}'; treating as tcp",
                gw.id
            ));
            probe_tcp(env, fam, &target, timeout, &gw.iface_dev)
        }
    };
    let t1 = platform::now_millis();

    if ok {
        let elapsed = (t1.saturating_sub(t0)) as f64;
        let lat = measured_ms.unwrap_or_else(|| elapsed.round());
        ProbeOutcome {
            ok: true,
            latency_ms: Some(lat),
        }
    } else {
        ProbeOutcome {
            ok: false,
            latency_ms: None,
        }
    }
}

pub struct WatchdogRunner {
    env: AppEnv,
    cfg: Option<OpenSplitConfig>,
    wd_state: WatchdogState,
    telemetry: TelemetryReport,
    state_loaded: bool,
    last_acct_ts: u64,
    next_due_ts: u64,
    last_cfg_ts: u64,
    last_nss_ts: u64,
    last_pd_ts: u64,
    cached_nss: Option<NssSummary>,
    cached_pds: Option<Vec<String>>,
    last_uci_mtime: Option<SystemTime>,
    last_rt_mtime: Option<SystemTime>,
}

impl WatchdogRunner {
    pub fn new(env: AppEnv) -> Self {
        Self {
            env,
            cfg: None,
            wd_state: WatchdogState::default(),
            telemetry: TelemetryReport::default(),
            state_loaded: false,
            last_acct_ts: 0,
            next_due_ts: 0,
            last_cfg_ts: 0,
            last_nss_ts: 0,
            last_pd_ts: 0,
            cached_nss: None,
            cached_pds: None,
            last_uci_mtime: None,
            last_rt_mtime: None,
        }
    }

    fn invalidate_caches(&mut self) {
        self.last_cfg_ts = 0;
        self.last_nss_ts = 0;
        self.last_pd_ts = 0;
        self.cached_nss = None;
        self.cached_pds = None;
        self.next_due_ts = 0;
    }

    fn file_mtime(path: &Path) -> Option<SystemTime> {
        fs::metadata(path).ok().and_then(|m| m.modified().ok())
    }

    fn cfg_changed(&self) -> bool {
        let cur_uci = Self::file_mtime(&self.env.uci_path("opensplit"));
        let cur_rt = Self::file_mtime(&self.env.state_path("runtime.json"));
        cur_uci != self.last_uci_mtime || cur_rt != self.last_rt_mtime
    }

    fn mark_cfg_synced(&mut self) {
        self.last_uci_mtime = Self::file_mtime(&self.env.uci_path("opensplit"));
        self.last_rt_mtime = Self::file_mtime(&self.env.state_path("runtime.json"));
    }

    fn load_persisted_state(&mut self) {
        if let Some(wd) = state::read_watchdog_state(&self.env) {
            self.wd_state = wd;
        } else {
            let started = state::read_started_at(&self.env).unwrap_or_else(platform::now_epoch);
            self.wd_state = WatchdogState {
                started_at: started,
                gateways: Default::default(),
            };
        }
        self.telemetry = state::read_telemetry(&self.env);
        self.state_loaded = true;
    }

    fn run_cycle(&mut self, mode: CycleMode) -> Result<()> {
        let now = platform::now_epoch();
        let mut cfg_dirty = false;

        if mode == CycleMode::Tick {
            if self.cfg.is_none() || !self.state_loaded {
                cfg_dirty = true;
            } else if self.cfg_changed() {
                cfg_dirty = true;
                self.invalidate_caches();
            }

            if !cfg_dirty && self.next_due_ts > 0 && now < self.next_due_ts {
                if now.saturating_sub(self.last_acct_ts) >= self.env.acct_poll_interval
                    && let Some(ref cfg) = self.cfg
                {
                    let _ = nft::poll_conntrack_acct(&self.env, cfg);
                    self.last_acct_ts = now;
                }
                return Ok(());
            }
        } else {
            cfg_dirty = true;
        }

        let need_cfg_load =
            cfg_dirty || now.saturating_sub(self.last_cfg_ts) >= self.env.cfg_refresh_interval;
        if need_cfg_load {
            let cfg = core::load_env_and_cfg(&mut self.env)?;
            self.cfg = Some(cfg);
            self.last_cfg_ts = now;
            self.mark_cfg_synced();
        }

        if mode != CycleMode::Tick || !self.state_loaded {
            self.load_persisted_state();
        }

        // Check whether any enabled gateway with ipv6='auto' is unresolved and due for probe
        let need_auto_v6_probe = if let Some(ref cfg) = self.cfg {
            cfg.enabled_gateways().into_iter().any(|gw| {
                if !gw.ipv6_auto || !gw.ipv6.is_empty() {
                    return false;
                }
                if mode != CycleMode::Tick {
                    return true;
                }
                let interval = gw.check_interval.max(2) as u64;
                let lc4 = self
                    .wd_state
                    .gateways
                    .get(&gw.id)
                    .and_then(|g| g.v4.as_ref())
                    .map(|s| s.last_check)
                    .unwrap_or(0);
                let lc6 = self
                    .wd_state
                    .gateways
                    .get(&gw.id)
                    .and_then(|g| g.v6.as_ref())
                    .map(|s| s.last_check)
                    .unwrap_or(0);
                let lc = lc4.max(lc6);
                lc == 0 || now.saturating_sub(lc) >= interval
            })
        } else {
            false
        };

        let mut auto_v6_updated = false;
        if need_auto_v6_probe || need_cfg_load {
            let mut updated_pds: Option<Vec<String>> = None;
            if let Some(ref mut cfg) = self.cfg {
                let changed = if need_auto_v6_probe {
                    route::route_verify_routes(&self.env, cfg)?
                } else {
                    false
                };
                if changed {
                    auto_v6_updated = true;
                    if nft::table_exists(&self.env) {
                        let pds = route::collect_lan_ipv6_pds(&self.env, cfg);
                        let _ = nft::apply_ruleset(&self.env, cfg, &pds);
                        updated_pds = Some(pds);
                    }
                    let _ = dnsmasq::update_dns_conf_only(&self.env, cfg, true);
                }
            }
            if auto_v6_updated {
                self.mark_cfg_synced();
                self.last_nss_ts = 0;
                if let Some(pds) = updated_pds {
                    self.cached_pds = Some(pds);
                    self.last_pd_ts = now;
                }
            }
        }

        let cfg = match self.cfg.as_ref() {
            Some(c) => c,
            None => return Ok(()),
        };

        let mut any_transition = false;
        let mut probed_any = false;
        let mut transitions: Vec<(String, IpFamily, String, String)> = Vec::new();
        let mut min_next_due: u64 = 0;

        for gw in cfg.enabled_gateways() {
            let interval = gw.check_interval.max(2) as u64;
            let fail_thr = gw.fail_threshold.max(1);
            let rec_thr = gw.recover_threshold.max(1);
            let indep = gw.ipv6_failover_independent;

            if mode == CycleMode::Tick {
                let lc4 = self
                    .wd_state
                    .gateways
                    .get(&gw.id)
                    .and_then(|g| g.v4.as_ref())
                    .map(|s| s.last_check)
                    .unwrap_or(0);
                let lc6 = self
                    .wd_state
                    .gateways
                    .get(&gw.id)
                    .and_then(|g| g.v6.as_ref())
                    .map(|s| s.last_check)
                    .unwrap_or(0);
                let lc = lc4.max(lc6);
                if lc > 0 && now.saturating_sub(lc) < interval {
                    let gw_next = lc + interval;
                    if min_next_due == 0 || gw_next < min_next_due {
                        min_next_due = gw_next;
                    }
                    continue;
                }
            }

            probed_any = true;
            let v4_cfg = !gw.ipv4.is_empty();
            let v6_cfg = !gw.ipv6.is_empty();

            let mut v4_old = String::new();
            let mut v6_old = String::new();
            let mut v4_want = String::new();
            let mut v6_want = String::new();

            for (configured, fam) in [(v4_cfg, IpFamily::V4), (v6_cfg, IpFamily::V6)] {
                if !configured {
                    continue;
                }

                let outcome = probe_stack(&self.env, gw, fam);

                let gw_entry = self.wd_state.gateways.entry(gw.id.clone()).or_default();
                let stack_state = match fam {
                    IpFamily::V4 => gw_entry.v4.get_or_insert_with(Default::default),
                    IpFamily::V6 => gw_entry.v6.get_or_insert_with(Default::default),
                };

                let is_first = stack_state.last_check == 0;
                if is_first {
                    stack_state.status = read_gw_status(&self.env, &gw.id, fam).as_str().to_string();
                    stack_state.last_change = now;
                }
                let cur_st = stack_state.status.clone();

                stack_state.last_check = now;
                stack_state.latency_ms = outcome.latency_ms;
                state::record_rtt_sample(
                    &mut self.telemetry,
                    now,
                    &gw.id,
                    fam,
                    outcome.ok,
                    outcome.latency_ms,
                );

                let mut want = cur_st.clone();
                if outcome.ok {
                    stack_state.consecutive_fails = 0;
                    stack_state.consecutive_ok = stack_state.consecutive_ok.saturating_add(1);
                    if cur_st == "down" && stack_state.consecutive_ok >= rec_thr {
                        want = "up".to_string();
                    }
                } else {
                    stack_state.consecutive_ok = 0;
                    stack_state.consecutive_fails = stack_state.consecutive_fails.saturating_add(1);
                    if mode == CycleMode::Init && is_first {
                        want = "down".to_string();
                    } else if cur_st == "up" && stack_state.consecutive_fails >= fail_thr {
                        want = "down".to_string();
                    }
                }

                match fam {
                    IpFamily::V4 => {
                        v4_old = cur_st;
                        v4_want = want;
                    }
                    IpFamily::V6 => {
                        v6_old = cur_st;
                        v6_want = want;
                    }
                }
            }

            let mut v4_new = v4_want.clone();
            let mut v6_new = v6_want.clone();

            if !indep && v4_cfg && v6_cfg {
                if v4_want == "down" || v6_want == "down" {
                    v4_new = "down".to_string();
                    v6_new = "down".to_string();
                } else if v4_old == "down" || v6_old == "down" {
                    let ok4 = self
                        .wd_state
                        .gateways
                        .get(&gw.id)
                        .and_then(|g| g.v4.as_ref())
                        .map(|s| s.consecutive_ok)
                        .unwrap_or(0);
                    let ok6 = self
                        .wd_state
                        .gateways
                        .get(&gw.id)
                        .and_then(|g| g.v6.as_ref())
                        .map(|s| s.consecutive_ok)
                        .unwrap_or(0);
                    if ok4 >= rec_thr && ok6 >= rec_thr {
                        v4_new = "up".to_string();
                        v6_new = "up".to_string();
                    } else {
                        v4_new = "down".to_string();
                        v6_new = "down".to_string();
                    }
                }
            }

            for (configured, fam, old_st, new_st) in [
                (v4_cfg, IpFamily::V4, v4_old, v4_new),
                (v6_cfg, IpFamily::V6, v6_old, v6_new),
            ] {
                if !configured {
                    continue;
                }
                let gw_entry = self.wd_state.gateways.entry(gw.id.clone()).or_default();
                let stack_state = match fam {
                    IpFamily::V4 => gw_entry.v4.get_or_insert_with(Default::default),
                    IpFamily::V6 => gw_entry.v6.get_or_insert_with(Default::default),
                };
                stack_state.status = new_st.clone();

                let status_file = self
                    .env
                    .state_path(&format!("gw_status.{}.{}", gw.id, fam.as_str()));
                if new_st != old_st || !status_file.exists() {
                    let st_enum = if new_st == "down" {
                        GwStatus::Down
                    } else {
                        GwStatus::Up
                    };
                    let _ = write_gw_status(&self.env, &gw.id, fam, st_enum);
                }

                if new_st != old_st {
                    stack_state.last_change = now;
                    if new_st == "down" {
                        stack_state.consecutive_ok = 0;
                        stack_state.failover_count = stack_state.failover_count.saturating_add(1);
                    }
                    any_transition = true;
                    transitions.push((gw.id.clone(), fam, old_st, new_st));
                }
            }

            let gw_next = now + interval;
            if min_next_due == 0 || gw_next < min_next_due {
                min_next_due = gw_next;
            }
        }

        self.next_due_ts = if min_next_due > 0 {
            min_next_due
        } else {
            now + 10
        };

        if mode == CycleMode::Tick && !probed_any {
            if now.saturating_sub(self.last_acct_ts) >= self.env.acct_poll_interval {
                let _ = nft::poll_conntrack_acct(&self.env, cfg);
                self.last_acct_ts = now;
            }
            return Ok(());
        }

        if any_transition {
            state::write_watchdog_state(&self.env, &self.wd_state)?;
        }

        if !transitions.is_empty() {
            self.last_nss_ts = 0;
            for (tgw, tfam, told, tnew) in &transitions {
                let eff = resolve_effective_gateway(&self.env, cfg, tgw, *tfam);
                state::record_failover_event(
                    &mut self.telemetry,
                    now,
                    tgw,
                    *tfam,
                    told,
                    tnew,
                    &eff,
                );
                if tnew == "down" {
                    log::warn(&format!(
                        "Gateway '{tgw}' ({}) transitioned UP -> DOWN; failing over to '{eff}'",
                        tfam.as_str()
                    ));
                } else {
                    log::info(&format!(
                        "Gateway '{tgw}' ({}) transitioned DOWN -> UP; recovered (effective target: '{eff}')",
                        tfam.as_str()
                    ));
                }
                if let Err(err) = core::apply_failover(
                    &mut self.env,
                    tgw,
                    tfam.as_str(),
                    tnew,
                    Some(&eff),
                ) {
                    log::warn(&format!("apply_failover failed for {tgw}.{}: {err}", tfam.as_str()));
                }
            }
        }

        // Re-evaluate effective targets for all enabled gateways
        let mut eff_changed = false;
        for gw in cfg.enabled_gateways() {
            for (configured, fam) in [(!gw.ipv4.is_empty(), IpFamily::V4), (!gw.ipv6.is_empty(), IpFamily::V6)] {
                if !configured {
                    continue;
                }
                let cur_eff = resolve_effective_gateway(&self.env, cfg, &gw.id, fam);
                let gw_entry = self.wd_state.gateways.entry(gw.id.clone()).or_default();
                let stack_state = match fam {
                    IpFamily::V4 => gw_entry.v4.get_or_insert_with(Default::default),
                    IpFamily::V6 => gw_entry.v6.get_or_insert_with(Default::default),
                };
                if !stack_state.effective_target.is_empty()
                    && stack_state.effective_target != cur_eff
                {
                    eff_changed = true;
                }
                stack_state.effective_target = cur_eff;
            }
        }

        if eff_changed && !any_transition {
            let _ = nft::apply_failover(&self.env, cfg);
        }

        state::write_watchdog_state(&self.env, &self.wd_state)?;
        state::write_telemetry(&self.env, &self.telemetry)?;

        let force_full = mode != CycleMode::Tick
            || any_transition
            || eff_changed
            || auto_v6_updated
            || self.cached_nss.is_none()
            || now.saturating_sub(self.last_nss_ts) >= self.env.nss_refresh_interval;

        if force_full || now.saturating_sub(self.last_pd_ts) >= self.env.cfg_refresh_interval {
            self.cached_pds = Some(route::collect_lan_ipv6_pds(&self.env, cfg));
            self.last_pd_ts = now;
        }
        if force_full {
            let rep = nss::check_nss(&self.env, cfg);
            self.cached_nss = Some(nss::nss_summary_from_report(&rep));
            self.last_nss_ts = now;
        }

        if force_full || now.saturating_sub(self.last_acct_ts) >= self.env.acct_poll_interval {
            let _ = nft::poll_conntrack_acct(&self.env, cfg);
            self.last_acct_ts = now;
        }

        let _ = state::build_and_write_state_json_with_options(
            &self.env,
            cfg,
            false,
            Some(true),
            Some(&self.wd_state),
            self.cached_nss.as_ref(),
            self.cached_pds.as_deref(),
        )?;

        Ok(())
    }
}

#[cfg(unix)]
extern "C" fn handle_term_sig(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
extern "C" fn handle_hup_sig(_sig: libc::c_int) {
    RELOAD_FLAG.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
fn install_signal_handlers() {
    unsafe {
        let mut sa_term: libc::sigaction = std::mem::zeroed();
        sa_term.sa_sigaction = handle_term_sig as *const () as usize;
        libc::sigemptyset(&mut sa_term.sa_mask);
        sa_term.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa_term, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa_term, std::ptr::null_mut());

        let mut sa_hup: libc::sigaction = std::mem::zeroed();
        sa_hup.sa_sigaction = handle_hup_sig as *const () as usize;
        libc::sigemptyset(&mut sa_hup.sa_mask);
        sa_hup.sa_flags = 0;
        libc::sigaction(libc::SIGHUP, &sa_hup, std::ptr::null_mut());
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

fn remove_pidfile_if_owned(pid_path: &Path, my_pid: u32) {
    if let Ok(raw) = fs::read_to_string(pid_path) {
        let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
        if let Ok(recorded) = digits.parse::<u32>()
            && recorded == my_pid
        {
            let _ = fs::remove_file(pid_path);
        }
    }
}

pub fn run_watchdog(env: &mut AppEnv, mode: WatchdogMode) -> Result<String> {
    match mode {
        WatchdogMode::Status => {
            let path = env.state_path(state::STATE_JSON_FILE);
            match fs::read_to_string(path) {
                Ok(s) if !s.trim().is_empty() => Ok(s),
                _ => Ok("{}\n".to_string()),
            }
        }
        WatchdogMode::Once => {
            let mut runner = WatchdogRunner::new(env.clone());
            runner.run_cycle(CycleMode::Once)?;
            Ok(String::new())
        }
        WatchdogMode::Init => {
            let mut runner = WatchdogRunner::new(env.clone());
            runner.run_cycle(CycleMode::Init)?;
            Ok(String::new())
        }
        WatchdogMode::Run => {
            ensure_dir(&env.state_dir)?;
            let _ = core::load_env_and_cfg(env);
            STOP_FLAG.store(false, Ordering::Relaxed);
            RELOAD_FLAG.store(false, Ordering::Relaxed);
            install_signal_handlers();

            let my_pid = std::process::id();
            let pid_path = env.state_path(state::WATCHDOG_PID_FILE);
            atomic_write(&pid_path, format!("{my_pid}\n").as_bytes())?;
            log::info(&format!("OpenSplit watchdog started (pid={my_pid})"));

            let mut runner = WatchdogRunner::new(env.clone());
            if let Err(err) = runner.run_cycle(CycleMode::Init) {
                log::warn(&format!("Watchdog initial cycle warning: {err}"));
            }

            while !STOP_FLAG.load(Ordering::Relaxed) {
                if RELOAD_FLAG.swap(false, Ordering::Relaxed) {
                    runner.invalidate_caches();
                    let _ = core::load_env_and_cfg(&mut runner.env);
                    log::info("Watchdog received SIGHUP; reloading gateway config");
                    if let Err(err) = runner.run_cycle(CycleMode::Once) {
                        log::warn(&format!("Watchdog reload cycle warning: {err}"));
                    }
                }

                thread::sleep(Duration::from_secs(1));
                if STOP_FLAG.load(Ordering::Relaxed) {
                    break;
                }

                if let Err(err) = runner.run_cycle(CycleMode::Tick) {
                    log::warn(&format!("Watchdog tick cycle warning: {err}"));
                }
            }

            remove_pidfile_if_owned(&pid_path, my_pid);
            state::remove_if_exists(&env.state_path(".wd_cfg_stamp"));
            log::info(&format!("OpenSplit watchdog stopped cleanly (pid={my_pid})"));
            Ok(String::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::types::StateJson;

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "opensplit_wd_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_mock(dir: &Path, name: &str, body: &str) {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        platform::set_file_mode(&p, 0o755).unwrap();
    }

    fn setup_wd_env(label: &str) -> (PathBuf, AppEnv, PathBuf) {
        let tmp = make_temp_dir(label);
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        let geo_dir = tmp.join("geo");
        let sys_root = tmp.join("sysroot");
        let dns_dir = tmp.join("dnsmasq");
        let mock_bin = tmp.join("bin");
        let probe_state = tmp.join("probe_state.txt");

        for d in [&uci_dir, &state_dir, &geo_dir, &sys_root, &dns_dir, &mock_bin] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(sys_root.join("proc/net")).unwrap();

        let fixture_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("uci");
        fs::copy(
            fixture_dir.join("opensplit_dedicated"),
            uci_dir.join("opensplit"),
        )
        .unwrap();
        fs::copy(
            fixture_dir.join("firewall_ppe_ok"),
            uci_dir.join("firewall"),
        )
        .unwrap();

        let ps_posix = probe_state.to_string_lossy().replace('\\', "/");
        write_mock(
            &mock_bin,
            "nc",
            &format!(
                "#!/bin/sh\nHOST=\"${{4%%\\%*}}\"; PORT=\"$5\"\nKEY=\"$HOST:$PORT\"\nVAL=$(awk -F= -v k=\"$KEY\" '$1 == k {{print $2; exit}}' \"{ps_posix}\")\nif [ -z \"$VAL\" ]; then VAL=$(awk -F= -v k=\"$HOST\" '$1 == k {{print $2; exit}}' \"{ps_posix}\"); fi\nif [ -z \"$VAL\" ]; then VAL=$(awk -F= '$1 == \"default\" {{print $2; exit}}' \"{ps_posix}\"); fi\n[ \"$VAL\" = \"down\" ] && exit 1\nexit 0\n"
            ),
        );
        write_mock(
            &mock_bin,
            "ping",
            &format!(
                "#!/bin/sh\nfor TARGET in \"$@\"; do :; done\nTARGET=\"${{TARGET%%\\%*}}\"\nVAL=$(awk -F= -v k=\"$TARGET\" '$1 == k {{print $2; exit}}' \"{ps_posix}\")\nif [ -z \"$VAL\" ]; then VAL=$(awk -F= '$1 == \"default\" {{print $2; exit}}' \"{ps_posix}\"); fi\n[ \"$VAL\" = \"down\" ] && exit 1\necho \"64 bytes from $TARGET: seq=0 ttl=64 time=1.2 ms\"\nexit 0\n"
            ),
        );
        write_mock(&mock_bin, "ip", "#!/bin/sh\nexit 0\n");
        write_mock(
            &mock_bin,
            "nft",
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"table\" ]; then echo \"table inet opensplit {}\"; fi\nexit 0\n",
        );
        write_mock(&mock_bin, "conntrack", "#!/bin/sh\nexit 0\n");
        write_mock(
            &mock_bin,
            "dnsmasq",
            "#!/bin/sh\necho 'Dnsmasq version 2.90'\necho 'Compile time options: IPv6 nftset'\n",
        );

        let mut map = BTreeMap::new();
        map.insert(
            "OPENSPLIT_UCI_CONF_DIR".to_string(),
            uci_dir.to_string_lossy().into_owned(),
        );
        map.insert(
            "OPENSPLIT_STATE_DIR".to_string(),
            state_dir.to_string_lossy().into_owned(),
        );
        map.insert(
            "OPENSPLIT_GEO_DIR".to_string(),
            geo_dir.to_string_lossy().into_owned(),
        );
        map.insert(
            "OPENSPLIT_SYS_ROOT".to_string(),
            sys_root.to_string_lossy().into_owned(),
        );
        map.insert(
            "OPENSPLIT_DNSMASQ_DIR".to_string(),
            dns_dir.to_string_lossy().into_owned(),
        );
        map.insert(
            "OPENSPLIT_BIN_PATH".to_string(),
            mock_bin.to_string_lossy().into_owned(),
        );
        map.insert("OPENSPLIT_NO_SYSLOG".to_string(), "1".to_string());
        let env = AppEnv::from_map(&map);
        (tmp, env, probe_state)
    }

    #[test]
    fn watchdog_hysteresis_failover_telemetry_and_recovery() {
        let (tmp, mut env, probe_state) = setup_wd_env("hyst");
        fs::write(&probe_state, "default=up\n").unwrap();
        core::start(&mut env).unwrap();

        // Cycle 0: healthy baseline
        run_watchdog(&mut env, WatchdogMode::Once).unwrap();
        let st0: StateJson = serde_json::from_str(&run_watchdog(&mut env, WatchdogMode::Status).unwrap()).unwrap();
        assert_eq!(st0.gateways["gw_main"].v4.status, "up");
        assert_eq!(st0.gateways["gw_main"].v6.status, "up");

        // Fail gw_main v6 only (fail_threshold = 3)
        fs::write(
            &probe_state,
            "10.10.10.2:7890=up\nfe80::2e0:4cff:fe68:1234:7890=down\n10.10.20.2:7890=up\nfd00:10:20::2:7890=up\n",
        )
        .unwrap();

        run_watchdog(&mut env, WatchdogMode::Once).unwrap();
        let st1 = state::read_state_json(&env).unwrap();
        assert_eq!(st1.gateways["gw_main"].v6.status, "up");
        assert_eq!(st1.gateways["gw_main"].v6.consecutive_fails, 1);

        run_watchdog(&mut env, WatchdogMode::Once).unwrap();
        let st2 = state::read_state_json(&env).unwrap();
        assert_eq!(st2.gateways["gw_main"].v6.status, "up");
        assert_eq!(st2.gateways["gw_main"].v6.consecutive_fails, 2);

        run_watchdog(&mut env, WatchdogMode::Once).unwrap();
        let st3 = state::read_state_json(&env).unwrap();
        assert_eq!(st3.gateways["gw_main"].v4.status, "up");
        assert_eq!(st3.gateways["gw_main"].v6.status, "down");
        assert_eq!(st3.gateways["gw_main"].status, "degraded");
        assert_eq!(st3.gateways["gw_main"].v6.failover_count, 1);
        assert_eq!(st3.gateways["gw_main"].effective_target_v6, "gw_backup");

        let tel = state::read_telemetry(&env);
        assert_eq!(tel.rtt_history["gw_main"].v6.len(), 4);
        assert_eq!(tel.events.len(), 1);
        assert_eq!(tel.events[0].gateway, "gw_main");
        assert_eq!(tel.events[0].family, "v6");
        assert_eq!(tel.events[0].from, "up");
        assert_eq!(tel.events[0].to, "down");
        assert_eq!(tel.events[0].effective, "gw_backup");

        // Recovery requires recover_threshold = 2
        fs::write(&probe_state, "default=up\n").unwrap();
        run_watchdog(&mut env, WatchdogMode::Once).unwrap();
        let st4 = state::read_state_json(&env).unwrap();
        assert_eq!(st4.gateways["gw_main"].v6.status, "down");
        assert_eq!(st4.gateways["gw_main"].v6.consecutive_ok, 1);

        run_watchdog(&mut env, WatchdogMode::Once).unwrap();
        let st5 = state::read_state_json(&env).unwrap();
        assert_eq!(st5.gateways["gw_main"].v6.status, "up");
        assert_eq!(st5.gateways["gw_main"].status, "up");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn watchdog_init_fails_immediately_and_pidfile_check_is_safe() {
        let (tmp, mut env, probe_state) = setup_wd_env("init");
        fs::write(&probe_state, "10.10.10.2:7890=down\ndefault=up\n").unwrap();
        run_watchdog(&mut env, WatchdogMode::Init).unwrap();
        let st = state::read_state_json(&env).unwrap();
        assert_eq!(st.gateways["gw_main"].v4.status, "down");

        // PID ownership check: must NOT unlink if pidfile holds another PID
        let pid_path = env.state_path(state::WATCHDOG_PID_FILE);
        fs::write(&pid_path, "999999\n").unwrap();
        remove_pidfile_if_owned(&pid_path, std::process::id());
        assert!(pid_path.exists());

        fs::write(&pid_path, format!("{}\n", std::process::id())).unwrap();
        remove_pidfile_if_owned(&pid_path, std::process::id());
        assert!(!pid_path.exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn watchdog_coupled_dual_stack_and_ping_ms_parser() {
        assert_eq!(extract_ping_ms("64 bytes from 1.1.1.1: time=0.04 ms"), Some(0.1));
        assert_eq!(extract_ping_ms("64 bytes from 1.1.1.1: time=1.23 ms"), Some(1.2));
        assert_eq!(extract_ping_ms("64 bytes from 1.1.1.1: time=23.7 ms"), Some(24.0));

        let (tmp, mut env, probe_state) = setup_wd_env("coupled");
        let uci_file = env.uci_path("opensplit");
        let txt = fs::read_to_string(&uci_file)
            .unwrap()
            .replace("\toption ipv6_failover_independent '1'\n", "\toption ipv6_failover_independent '0'\n");
        fs::write(&uci_file, txt).unwrap();

        fs::write(&probe_state, "default=up\n").unwrap();
        core::start(&mut env).unwrap();
        run_watchdog(&mut env, WatchdogMode::Once).unwrap();

        // Fail ONLY v6 -> in coupled mode, BOTH v4 and v6 go down together after 3 fails!
        fs::write(
            &probe_state,
            "10.10.10.2:7890=up\nfe80::2e0:4cff:fe68:1234:7890=down\ndefault=up\n",
        )
        .unwrap();
        for _ in 0..3 {
            run_watchdog(&mut env, WatchdogMode::Once).unwrap();
        }
        let st_down = state::read_state_json(&env).unwrap();
        assert_eq!(st_down.gateways["gw_main"].v4.status, "down");
        assert_eq!(st_down.gateways["gw_main"].v6.status, "down");
        assert_eq!(st_down.gateways["gw_main"].status, "down");

        // Recover both -> needs recover_threshold=2 on BOTH stacks
        fs::write(&probe_state, "default=up\n").unwrap();
        run_watchdog(&mut env, WatchdogMode::Once).unwrap();
        let st_mid = state::read_state_json(&env).unwrap();
        assert_eq!(st_mid.gateways["gw_main"].status, "down");

        run_watchdog(&mut env, WatchdogMode::Once).unwrap();
        let st_up = state::read_state_json(&env).unwrap();
        assert_eq!(st_up.gateways["gw_main"].v4.status, "up");
        assert_eq!(st_up.gateways["gw_main"].v6.status, "up");
        assert_eq!(st_up.gateways["gw_main"].status, "up");

        let _ = fs::remove_dir_all(&tmp);
    }
}
