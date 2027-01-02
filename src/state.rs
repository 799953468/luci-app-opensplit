use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::config::{
    GwStatus, IpFamily, OpenSplitConfig, read_gw_status, resolve_effective_gateway,
};
use crate::dnsmasq;
use crate::env::{AppEnv, atomic_write, ensure_dir};
use crate::error::Result;
use crate::geo;
use crate::log;
use crate::nss;
use crate::nft;
use crate::platform;
use crate::route;
use crate::types::{
    FailoverEvent, GatewayRttHistory, GatewayState, GeoUpdateStatus, NssSummary, RttSample,
    StackHealth, StateJson, TelemetryReport, WatchdogState,
};

pub const STATE_JSON_FILE: &str = "state.json";
pub const WATCHDOG_STATE_FILE: &str = "watchdog_state.json";
pub const TELEMETRY_JSON_FILE: &str = "telemetry.json";
pub const GEO_UPDATE_STATUS_FILE: &str = "geo_update_status.json";
pub const GEO_UPDATE_LOG_FILE: &str = "geo_update.log";
pub const WATCHDOG_PID_FILE: &str = "watchdog.pid";
pub const RUNNING_FILE: &str = "running";
pub const STARTED_AT_FILE: &str = "started_at";

pub const MAX_RTT_SAMPLES_PER_STACK: usize = 60;
pub const MAX_FAILOVER_EVENTS: usize = 30;

pub fn is_running(env: &AppEnv) -> bool {
    let running_path = env.state_path(RUNNING_FILE);
    if let Ok(raw) = fs::read_to_string(running_path)
        && raw.trim() == "1"
    {
        return true;
    }
    nft::table_exists(env)
}

pub fn write_running(env: &AppEnv, running: bool) -> Result<()> {
    ensure_dir(&env.state_dir)?;
    let val = if running { "1\n" } else { "0\n" };
    atomic_write(&env.state_path(RUNNING_FILE), val.as_bytes())
}

pub fn read_started_at(env: &AppEnv) -> Option<u64> {
    let raw = fs::read_to_string(env.state_path(STARTED_AT_FILE)).ok()?;
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

pub fn write_started_at(env: &AppEnv, ts: u64) -> Result<()> {
    ensure_dir(&env.state_dir)?;
    atomic_write(
        &env.state_path(STARTED_AT_FILE),
        format!("{ts}\n").as_bytes(),
    )
}

pub fn read_watchdog_pid(env: &AppEnv) -> u32 {
    let Ok(raw) = fs::read_to_string(env.state_path(WATCHDOG_PID_FILE)) else {
        return 0;
    };
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().unwrap_or(0)
}

pub fn read_state_json(env: &AppEnv) -> Option<StateJson> {
    let raw = fs::read_to_string(env.state_path(STATE_JSON_FILE)).ok()?;
    serde_json::from_str::<StateJson>(&raw).ok()
}

pub fn write_state_json(env: &AppEnv, state: &StateJson) -> Result<String> {
    ensure_dir(&env.state_dir)?;
    let json = serde_json::to_string(state)?;
    let mut payload = json.clone();
    payload.push('\n');
    atomic_write(&env.state_path(STATE_JSON_FILE), payload.as_bytes())?;
    Ok(json)
}

pub fn read_watchdog_state(env: &AppEnv) -> Option<WatchdogState> {
    let raw = fs::read_to_string(env.state_path(WATCHDOG_STATE_FILE)).ok()?;
    serde_json::from_str::<WatchdogState>(&raw).ok()
}

pub fn write_watchdog_state(env: &AppEnv, wd: &WatchdogState) -> Result<()> {
    ensure_dir(&env.state_dir)?;
    let mut json = serde_json::to_string_pretty(wd)?;
    json.push('\n');
    atomic_write(&env.state_path(WATCHDOG_STATE_FILE), json.as_bytes())
}

pub fn read_geo_update_status(env: &AppEnv) -> Option<GeoUpdateStatus> {
    let raw = fs::read_to_string(env.state_path(GEO_UPDATE_STATUS_FILE)).ok()?;
    serde_json::from_str::<GeoUpdateStatus>(&raw).ok()
}

pub fn write_geo_update_status(env: &AppEnv, status: &GeoUpdateStatus) -> Result<()> {
    ensure_dir(&env.state_dir)?;
    let mut json = serde_json::to_string(status)?;
    json.push('\n');
    atomic_write(&env.state_path(GEO_UPDATE_STATUS_FILE), json.as_bytes())
}

pub fn read_telemetry(env: &AppEnv) -> TelemetryReport {
    let tel_path = env.state_path(TELEMETRY_JSON_FILE);
    if let Ok(raw) = fs::read_to_string(&tel_path)
        && let Ok(mut parsed) = serde_json::from_str::<TelemetryReport>(&raw)
    {
        parsed.ok = true;
        trim_telemetry(&mut parsed);
        return parsed;
    }

    // Legacy TSV fallback when telemetry.json is absent
    let mut report = TelemetryReport::default();
    let hist_path = env.state_path("rtt_history.tsv");
    if let Ok(content) = fs::read_to_string(hist_path) {
        for line in content.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 5 {
                continue;
            }
            let ts = parts[0].trim().parse::<u64>().unwrap_or(0);
            let gw = parts[1].trim();
            let fam = parts[2].trim();
            if gw.is_empty() || (fam != "v4" && fam != "v6") {
                continue;
            }
            let ok = parts[3].trim() == "1";
            let lat_raw = parts[4].trim();
            let ms = if lat_raw.is_empty() || lat_raw == "null" {
                None
            } else {
                lat_raw
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && *v >= 0.0)
            };
            let hist = report.rtt_history.entry(gw.to_string()).or_default();
            let list = if fam == "v4" {
                &mut hist.v4
            } else {
                &mut hist.v6
            };
            list.push(RttSample { ts, ok, ms });
        }
    }

    let ev_path = env.state_path("failover_events.tsv");
    if let Ok(content) = fs::read_to_string(ev_path) {
        let mut rows = Vec::new();
        for line in content.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 6 {
                continue;
            }
            rows.push(FailoverEvent {
                ts: parts[0].trim().parse::<u64>().unwrap_or(0),
                gateway: parts[1].trim().to_string(),
                family: parts[2].trim().to_string(),
                from: parts[3].trim().to_string(),
                to: parts[4].trim().to_string(),
                effective: parts[5].trim().to_string(),
            });
        }
        rows.reverse();
        rows.truncate(MAX_FAILOVER_EVENTS);
        report.events = rows;
    }

    trim_telemetry(&mut report);
    report
}

pub fn write_telemetry(env: &AppEnv, telemetry: &TelemetryReport) -> Result<()> {
    ensure_dir(&env.state_dir)?;
    let mut trimmed = telemetry.clone();
    trimmed.ok = true;
    trim_telemetry(&mut trimmed);
    let mut json = serde_json::to_string(&trimmed)?;
    json.push('\n');
    atomic_write(&env.state_path(TELEMETRY_JSON_FILE), json.as_bytes())
}

pub fn record_rtt_sample(
    telemetry: &mut TelemetryReport,
    ts: u64,
    gw_id: &str,
    fam: IpFamily,
    ok: bool,
    ms: Option<f64>,
) {
    let entry = telemetry
        .rtt_history
        .entry(gw_id.to_string())
        .or_insert_with(GatewayRttHistory::default);
    let samples = match fam {
        IpFamily::V4 => &mut entry.v4,
        IpFamily::V6 => &mut entry.v6,
    };
    samples.push(RttSample { ts, ok, ms });
    if samples.len() > MAX_RTT_SAMPLES_PER_STACK {
        let drop_n = samples.len() - MAX_RTT_SAMPLES_PER_STACK;
        samples.drain(0..drop_n);
    }
}

pub fn record_failover_event(
    telemetry: &mut TelemetryReport,
    ts: u64,
    gw_id: &str,
    fam: IpFamily,
    from: &str,
    to: &str,
    effective: &str,
) {
    telemetry.events.insert(
        0,
        FailoverEvent {
            ts,
            gateway: gw_id.to_string(),
            family: fam.as_str().to_string(),
            from: from.to_string(),
            to: to.to_string(),
            effective: effective.to_string(),
        },
    );
    if telemetry.events.len() > MAX_FAILOVER_EVENTS {
        telemetry.events.truncate(MAX_FAILOVER_EVENTS);
    }
}

fn trim_telemetry(telemetry: &mut TelemetryReport) {
    for hist in telemetry.rtt_history.values_mut() {
        if hist.v4.len() > MAX_RTT_SAMPLES_PER_STACK {
            let drop_n = hist.v4.len() - MAX_RTT_SAMPLES_PER_STACK;
            hist.v4.drain(0..drop_n);
        }
        if hist.v6.len() > MAX_RTT_SAMPLES_PER_STACK {
            let drop_n = hist.v6.len() - MAX_RTT_SAMPLES_PER_STACK;
            hist.v6.drain(0..drop_n);
        }
    }
    if telemetry.events.len() > MAX_FAILOVER_EVENTS {
        telemetry.events.truncate(MAX_FAILOVER_EVENTS);
    }
}

/// Update `watchdog_state.json` (if present) when an external failover/failback occurs.
pub fn sync_watchdog_state_on_failover(
    env: &AppEnv,
    gw_id: &str,
    fam: IpFamily,
    new_status: GwStatus,
    effective_target: &str,
    now: u64,
) {
    let Some(mut wd) = read_watchdog_state(env) else {
        return;
    };
    let gw_entry = wd.gateways.entry(gw_id.to_string()).or_default();
    let stack = match fam {
        IpFamily::V4 => gw_entry.v4.get_or_insert_with(Default::default),
        IpFamily::V6 => gw_entry.v6.get_or_insert_with(Default::default),
    };
    let prev = stack.status.clone();
    let next = new_status.as_str().to_string();
    stack.status = next.clone();
    if prev != next {
        stack.last_change = now;
        if new_status == GwStatus::Down {
            stack.consecutive_ok = 0;
            stack.failover_count = stack.failover_count.saturating_add(1);
        } else {
            stack.consecutive_fails = 0;
        }
    }
    stack.effective_target = effective_target.to_string();
    if let Err(err) = write_watchdog_state(env, &wd) {
        log::warn(&format!("Failed to sync watchdog_state.json: {err}"));
    }
}

fn read_gw_status_file_explicit(env: &AppEnv, gw_id: &str, fam: IpFamily) -> Option<String> {
    let path = env.state_path(&format!("gw_status.{gw_id}.{}", fam.as_str()));
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) if err.kind() == ErrorKind::NotFound => return None,
        Err(_) => return None,
    };
    match raw.trim() {
        "up" => Some("up".to_string()),
        "down" => Some("down".to_string()),
        _ => None,
    }
}

fn build_stack_health(
    env: &AppEnv,
    gw_id: &str,
    gw_enabled: bool,
    configured: bool,
    fam: IpFamily,
    wd_stack: Option<&crate::types::WatchdogStackState>,
    now: u64,
    started_at: u64,
) -> StackHealth {
    if !gw_enabled || !configured {
        return StackHealth {
            configured,
            status: "disabled".to_string(),
            latency_ms: None,
            consecutive_fails: 0,
            consecutive_ok: 0,
            last_check: 0,
            last_change: 0,
            failover_count: 0,
        };
    }

    // `gw_status.<gw_id>.<fam>` is authoritative over `watchdog_state.json`.
    let status = if let Some(auth_st) = read_gw_status_file_explicit(env, gw_id, fam) {
        auth_st
    } else if let Some(wd) = wd_stack
        && (wd.status == "up" || wd.status == "down")
    {
        wd.status.clone()
    } else {
        read_gw_status(env, gw_id, fam).as_str().to_string()
    };

    if let Some(wd) = wd_stack {
        StackHealth {
            configured: true,
            status,
            latency_ms: wd.latency_ms,
            consecutive_fails: wd.consecutive_fails,
            consecutive_ok: wd.consecutive_ok,
            last_check: if wd.last_check > 0 { wd.last_check } else { now },
            last_change: if wd.last_change > 0 {
                wd.last_change
            } else {
                started_at
            },
            failover_count: wd.failover_count,
        }
    } else {
        StackHealth {
            configured: true,
            status,
            latency_ms: None,
            consecutive_fails: 0,
            consecutive_ok: 0,
            last_check: now,
            last_change: started_at,
            failover_count: 0,
        }
    }
}

pub fn aggregate_gateway_status(
    enabled: bool,
    v4_cfg: bool,
    v4_status: &str,
    v6_cfg: bool,
    v6_status: &str,
) -> String {
    if !enabled {
        return "disabled".to_string();
    }
    if v4_cfg && v6_cfg {
        if v4_status == "up" && v6_status == "up" {
            "up".to_string()
        } else if v4_status == "down" && v6_status == "down" {
            "down".to_string()
        } else {
            "degraded".to_string()
        }
    } else if v4_cfg {
        v4_status.to_string()
    } else if v6_cfg {
        v6_status.to_string()
    } else {
        "disabled".to_string()
    }
}

/// Build and atomically write `${STATE_DIR}/state.json`.
pub fn build_and_write_state_json(env: &AppEnv, cfg: &OpenSplitConfig, include_nss_full: bool) -> Result<StateJson> {
    build_and_write_state_json_with_options(env, cfg, include_nss_full, None, None, None, None)
}

pub fn build_and_write_state_json_with_options(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    include_nss_full: bool,
    running_override: Option<bool>,
    wd_state_override: Option<&WatchdogState>,
    cached_nss: Option<&NssSummary>,
    cached_pds: Option<&[String]>,
) -> Result<StateJson> {
    let now = platform::now_epoch();
    let wd_loaded = if wd_state_override.is_none() {
        read_watchdog_state(env)
    } else {
        None
    };
    let wd_ref = wd_state_override.or(wd_loaded.as_ref());

    let started_at = read_started_at(env)
        .or_else(|| wd_ref.map(|w| w.started_at).filter(|&s| s > 0))
        .unwrap_or(now);

    let running = running_override.unwrap_or_else(|| is_running(env));
    let pid = read_watchdog_pid(env);

    let active_default_policy = if cfg.global.default_policy == "direct" {
        "direct".to_string()
    } else {
        let eff4 = resolve_effective_gateway(env, cfg, &cfg.global.default_policy, IpFamily::V4);
        if eff4 != "direct" {
            eff4
        } else {
            let eff6 =
                resolve_effective_gateway(env, cfg, &cfg.global.default_policy, IpFamily::V6);
            if eff6 != "direct" {
                eff6
            } else {
                "direct".to_string()
            }
        }
    };

    let nss_summary = if include_nss_full || cached_nss.is_none() {
        let rep = nss::check_nss(env, cfg);
        nss::nss_summary_from_report(&rep)
    } else {
        let mut s = cached_nss.cloned().unwrap_or_default();
        s.hw_offload_flows = nss::get_hw_offload_flows(env, &s.detected_stack);
        s
    };

    let geo_status = geo::geo_status_summary(env, cfg);
    let dns_state = dnsmasq::dns_status_summary(env, cfg);
    let lan_ipv6_prefixes = match cached_pds {
        Some(pds) => pds.to_vec(),
        None => route::collect_lan_ipv6_pds(env, cfg),
    };

    let mut gateways = BTreeMap::new();
    for gw in &cfg.gateways {
        let wd_gw = wd_ref.and_then(|w| w.gateways.get(&gw.id));
        let v4_cfg = !gw.ipv4.is_empty();
        let v6_cfg = !gw.ipv6.is_empty();

        let v4_health = build_stack_health(
            env,
            &gw.id,
            gw.enabled,
            v4_cfg,
            IpFamily::V4,
            wd_gw.and_then(|g| g.v4.as_ref()),
            now,
            started_at,
        );
        let v6_health = build_stack_health(
            env,
            &gw.id,
            gw.enabled,
            v6_cfg,
            IpFamily::V6,
            wd_gw.and_then(|g| g.v6.as_ref()),
            now,
            started_at,
        );

        let eff_v4 = if gw.enabled && v4_cfg {
            resolve_effective_gateway(env, cfg, &gw.id, IpFamily::V4)
        } else {
            "direct".to_string()
        };
        let eff_v6 = if gw.enabled && v6_cfg {
            resolve_effective_gateway(env, cfg, &gw.id, IpFamily::V6)
        } else {
            "direct".to_string()
        };

        let agg = aggregate_gateway_status(
            gw.enabled,
            v4_cfg,
            &v4_health.status,
            v6_cfg,
            &v6_health.status,
        );

        let iface = if gw.iface_dev.is_empty() {
            gw.iface.clone()
        } else {
            gw.iface_dev.clone()
        };

        gateways.insert(
            gw.id.clone(),
            GatewayState {
                name: gw.name.clone(),
                enabled: gw.enabled,
                iface,
                topology: gw.topology.clone(),
                ipv4: gw.ipv4.clone(),
                ipv6: gw.ipv6.clone(),
                ipv6_auto: gw.ipv6_auto,
                mac: gw.mac.clone(),
                dns_server: gw.dns_server.clone(),
                rt_table: gw.rt_table,
                fwmark: gw.fwmark_hex.clone(),
                priority: gw.priority,
                fallback_gateway: gw.fallback_gateway.clone(),
                effective_target_v4: eff_v4,
                effective_target_v6: eff_v6,
                status: agg,
                v4: v4_health,
                v6: v6_health,
            },
        );
    }

    let stats = nft::read_traffic_stats(env, cfg);

    let state = StateJson {
        schema_version: 1,
        running,
        enabled: cfg.global.enabled,
        pid,
        started_at,
        updated_at: now,
        default_policy: cfg.global.default_policy.clone(),
        active_default_policy,
        mark_mask: cfg.global.mark_mask_hex.clone(),
        direct_mark: cfg.global.direct_mark_hex.clone(),
        nss: nss_summary,
        geo: geo_status,
        dns: dns_state,
        lan_ipv6_prefixes,
        gateways,
        stats,
    };

    write_state_json(env, &state)?;
    Ok(state)
}

/// Remove a file if it exists, ignoring `NotFound`.
pub fn remove_if_exists(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => log::warn(&format!("Failed to remove {}: {err}", path.display())),
    }
}

/// Parse legacy `watchdog.state` if needed (none required when `watchdog_state.json` exists).
pub fn legacy_rtt_map_from_tsv(path: &Path) -> HashMap<String, Vec<RttSample>> {
    let mut map: HashMap<String, Vec<RttSample>> = HashMap::new();
    let Ok(content) = fs::read_to_string(path) else {
        return map;
    };
    for line in content.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 5 {
            continue;
        }
        let ts = parts[0].trim().parse::<u64>().unwrap_or(0);
        let key = format!("{}:{}", parts[1].trim(), parts[2].trim());
        let ok = parts[3].trim() == "1";
        let ms = parts[4].trim().parse::<f64>().ok();
        map.entry(key).or_default().push(RttSample { ts, ok, ms });
    }
    map
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::config::write_gw_status;
    use crate::types::{WatchdogGatewayState, WatchdogStackState};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "opensplit_state_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup_env(label: &str) -> (PathBuf, AppEnv, OpenSplitConfig) {
        let tmp = make_temp_dir(label);
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        let geo_dir = tmp.join("geo");
        let sys_root = tmp.join("sysroot");
        fs::create_dir_all(&uci_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&geo_dir).unwrap();
        fs::create_dir_all(&sys_root).unwrap();

        let fixture_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("uci");
        fs::copy(
            fixture_dir.join("opensplit_dedicated"),
            uci_dir.join("opensplit"),
        )
        .unwrap();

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
        let env = AppEnv::from_map(&map);
        let cfg = OpenSplitConfig::load(&env).unwrap();
        (tmp, env, cfg)
    }

    #[test]
    fn gw_status_overrides_watchdog_state_in_state_json() {
        let (tmp, env, cfg) = setup_env("auth");
        write_running(&env, true).unwrap();
        write_started_at(&env, 1700000000).unwrap();

        let mut wd = WatchdogState {
            started_at: 1700000000,
            gateways: BTreeMap::new(),
        };
        wd.gateways.insert(
            "gw_main".to_string(),
            WatchdogGatewayState {
                v4: Some(WatchdogStackState {
                    status: "up".to_string(),
                    latency_ms: Some(1.5),
                    ..Default::default()
                }),
                v6: Some(WatchdogStackState {
                    status: "up".to_string(),
                    latency_ms: Some(2.0),
                    ..Default::default()
                }),
            },
        );
        write_watchdog_state(&env, &wd).unwrap();

        // Explicit gw_status.gw_main.v6 = down MUST override watchdog_state.json
        write_gw_status(&env, "gw_main", IpFamily::V6, GwStatus::Down).unwrap();

        let st = build_and_write_state_json(&env, &cfg, true).unwrap();
        assert!(st.running);
        assert_eq!(st.gateways["gw_main"].v4.status, "up");
        assert_eq!(st.gateways["gw_main"].v6.status, "down");
        assert_eq!(st.gateways["gw_main"].status, "degraded");
        assert_eq!(st.gateways["gw_main"].effective_target_v6, "gw_backup");
        assert!(env.state_path(STATE_JSON_FILE).is_file());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn telemetry_json_and_legacy_tsv_fallback_trim_correctly() {
        let (tmp, env, _) = setup_env("tel");

        // 1. Legacy TSV fallback
        let mut hist = String::new();
        for i in 0..75u64 {
            hist.push_str(&format!("{}\tgw_main\tv4\t1\t{}.5\n", 1700000000 + i, i));
        }
        fs::write(env.state_path("rtt_history.tsv"), hist).unwrap();

        let mut evs = String::new();
        for i in 0..40u64 {
            evs.push_str(&format!(
                "{}\tgw_main\tv4\tup\tdown\tgw_backup\n",
                1700000000 + i
            ));
        }
        fs::write(env.state_path("failover_events.tsv"), evs).unwrap();

        let legacy = read_telemetry(&env);
        assert_eq!(legacy.rtt_history["gw_main"].v4.len(), 60);
        assert_eq!(legacy.rtt_history["gw_main"].v4[0].ts, 1700000015);
        assert_eq!(legacy.events.len(), 30);
        assert_eq!(legacy.events[0].ts, 1700000039); // newest first

        // 2. JSON supersedes legacy TSV
        let mut tel = TelemetryReport::default();
        for i in 0..65u64 {
            record_rtt_sample(&mut tel, 100 + i, "gw_main", IpFamily::V6, true, Some(3.0));
        }
        for i in 0..35u64 {
            record_failover_event(&mut tel, 200 + i, "gw_main", IpFamily::V6, "up", "down", "direct");
        }
        write_telemetry(&env, &tel).unwrap();

        let loaded = read_telemetry(&env);
        assert_eq!(loaded.rtt_history["gw_main"].v6.len(), 60);
        assert_eq!(loaded.rtt_history["gw_main"].v6[0].ts, 105);
        assert_eq!(loaded.events.len(), 30);
        assert_eq!(loaded.events[0].ts, 234);

        let _ = fs::remove_dir_all(&tmp);
    }
}
