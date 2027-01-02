use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::config::OpenSplitConfig;
use crate::core;
use crate::dnsmasq;
use crate::env::{AppEnv, ensure_dir};
use crate::error::Result;
use crate::flows;
use crate::geo;
use crate::lock;
use crate::log;
use crate::net::{is_valid_domain, is_valid_gw_id, is_valid_iface, is_valid_ipv4, is_valid_ipv6, is_valid_mac};
use crate::nss;
use crate::platform;
use crate::route;
use crate::state;
use crate::test_route;
use crate::types::{ActionReport, GeoUpdateStatus, LogsReport, StateJson, TrafficStats};

pub fn list_schema_json() -> String {
    json!({
        "status": {},
        "nss_check": {},
        "update_geo": {
            "force": false,
            "async": true
        },
        "test_route": {
            "target": "string",
            "src_ip": "string",
            "src_mac": "string",
            "port": 0,
            "proto": "string"
        },
        "resolve_gateway_v6": {
            "ipv4": "string",
            "iface": "string",
            "mac": "string"
        },
        "list_neighbors": {},
        "logs": {
            "lines": 150,
            "source": "string"
        },
        "telemetry": {},
        "flows": {
            "src_ip": "string",
            "bucket": "string",
            "offload": "string",
            "limit": 80
        },
        "reload": {}
    })
    .to_string()
}

pub fn run_rpcd(env: &mut AppEnv, action: &str, method: Option<&str>) -> Result<(String, i32)> {
    // Ensure pure single-line JSON on stdout with zero stderr noise from library logs
    log::set_stderr(false);

    match action {
        "list" => Ok((list_schema_json(), 0)),
        "call" => {
            let mut input = String::new();
            let _ = io::stdin().read_to_string(&mut input);
            let m = method.unwrap_or("");
            call_method(env, m, &input)
        }
        _ => Ok((
            json!({"error": "Usage: opensplit rpcd {list|call <method>}"}).to_string(),
            1,
        )),
    }
}

pub fn call_method(env: &mut AppEnv, method: &str, stdin_json: &str) -> Result<(String, i32)> {
    log::set_stderr(false);
    let parsed_input = parse_input_json(stdin_json);

    let out = match method {
        "status" => method_status(env),
        "nss_check" => method_nss_check(env),
        "update_geo" => method_update_geo(env, &parsed_input),
        "test_route" => method_test_route(env, &parsed_input),
        "resolve_gateway_v6" => method_resolve_gateway_v6(env, &parsed_input),
        "list_neighbors" => method_list_neighbors(env),
        "logs" => method_logs(env, &parsed_input),
        "telemetry" => method_telemetry(env),
        "flows" => method_flows(env, &parsed_input),
        "reload" => method_reload(env),
        other => {
            return Ok((
                json!({"error": format!("Unknown method: {other}")}).to_string(),
                1,
            ));
        }
    };
    Ok((out, 0))
}

fn parse_input_json(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Value::Object(Default::default());
    }
    serde_json::from_str::<Value>(trimmed).unwrap_or_else(|_| Value::Object(Default::default()))
}

fn get_str_field(val: &Value, key: &str) -> String {
    match val.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn get_bool_field(val: &Value, key: &str, default: bool) -> bool {
    match val.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        _ => default,
    }
}

fn parse_uint_field(val: &Value, key: &str, default: u64, min: u64, max: u64) -> std::result::Result<u64, String> {
    let Some(raw) = val.get(key) else {
        return Ok(default);
    };
    if raw.is_null() {
        return Ok(default);
    }
    let parsed = match raw {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Ok(default);
            }
            if t.bytes().all(|b| b.is_ascii_digit()) {
                t.parse::<u64>().ok()
            } else {
                None
            }
        }
        _ => None,
    };
    match parsed {
        Some(v) if v >= min && v <= max => Ok(v),
        _ => Err(format!("must be an integer between {min} and {max}")),
    }
}

fn err_json(msg: &str) -> String {
    serde_json::to_string(&ActionReport {
        ok: false,
        running: None,
        message: None,
        error: Some(msg.to_string()),
    })
    .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"JSON serialization error\"}".to_string())
}

fn method_status(env: &mut AppEnv) -> String {
    let state_file = env.state_path(state::STATE_JSON_FILE);
    let uci_file = env.uci_path("opensplit");

    let uci_newer = match (fs::metadata(&uci_file), fs::metadata(&state_file)) {
        (Ok(u_meta), Ok(s_meta)) => match (u_meta.modified(), s_meta.modified()) {
            (Ok(um), Ok(sm)) => um > sm,
            _ => false,
        },
        _ => false,
    };

    if !uci_newer
        && let Ok(raw) = fs::read_to_string(&state_file)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && val.is_object()
        && val.get("gateways").is_some()
        && val.get("stats").is_some()
    {
        let wd_pid = state::read_watchdog_pid(env);
        let wd_alive = wd_pid > 0 && platform::is_pid_alive(wd_pid);
        let max_age = if wd_alive { 30 } else { 10 };
        let updated_at = val.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0);
        let now = platform::now_epoch();
        let age = now.saturating_sub(updated_at);
        if updated_at > 0 && age <= max_age {
            return val.to_string();
        }
    }

    if let Ok(json_str) = core::status(env, true)
        && serde_json::from_str::<Value>(&json_str).is_ok_and(|v| v.is_object())
    {
        return json_str;
    }

    if let Ok(raw) = fs::read_to_string(&state_file)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && val.is_object()
    {
        return val.to_string();
    }

    fallback_status_json(env)
}

fn fallback_status_json(env: &AppEnv) -> String {
    let cfg = OpenSplitConfig::load(env).unwrap_or_else(|_| {
        let mut empty_env = AppEnv::from_lookup(|_| None);
        empty_env.uci_conf_dir = env.uci_conf_dir.clone();
        empty_env.state_dir = env.state_dir.clone();
        empty_env.geo_dir = env.geo_dir.clone();
        empty_env.sys_root = env.sys_root.clone();
        OpenSplitConfig::load(&empty_env).unwrap()
    });
    let wd_pid = state::read_watchdog_pid(env);
    let running = wd_pid > 0 && platform::is_pid_alive(wd_pid);
    let pid = if running { wd_pid } else { 0 };
    let now = platform::now_epoch();
    let stack = nss::detect_stack(env, &cfg);
    let geo_meta = geo::geo_status_summary(env, &cfg);

    let state = StateJson {
        schema_version: 1,
        running,
        enabled: cfg.global.enabled,
        pid,
        started_at: 0,
        updated_at: now,
        default_policy: cfg.global.default_policy.clone(),
        active_default_policy: cfg.global.default_policy.clone(),
        mark_mask: cfg.global.mark_mask_hex.clone(),
        direct_mark: cfg.global.direct_mark_hex.clone(),
        nss: crate::types::NssSummary {
            configured_mode: cfg.global.nss_mode.clone(),
            detected_stack: stack,
            status: "ok".to_string(),
            wifi_nss_active: false,
            hw_offload_flows: 0,
            warnings: Vec::new(),
            errors: Vec::new(),
        },
        geo: geo_meta,
        dns: dnsmasq::dns_status_summary(env, &cfg),
        lan_ipv6_prefixes: Vec::new(),
        gateways: Default::default(),
        stats: TrafficStats {
            rules_count: cfg.enabled_rules_count as u64,
            bypass_devices_count: cfg.enabled_bypass_devices_count as u64,
            ..Default::default()
        },
    };

    serde_json::to_string(&state).unwrap_or_else(|_| "{}".to_string())
}

fn method_nss_check(env: &mut AppEnv) -> String {
    match core::check_nss_report(env, true) {
        Ok((json_str, _)) => json_str,
        Err(err) => err_json(&err.to_string()),
    }
}

fn method_update_geo(env: &mut AppEnv, input: &Value) -> String {
    let force = get_bool_field(input, "force", false);
    let is_async = get_bool_field(input, "async", true);

    if lock::is_lock_held(env, "geo_update") {
        return json!({
            "ok": false,
            "running": true,
            "message": "GeoIP/GeoSite update is already running"
        })
        .to_string();
    }

    if env.dry_run {
        return json!({
            "ok": true,
            "running": false,
            "message": "GeoIP/GeoSite update skipped (dry-run)"
        })
        .to_string();
    }

    let _ = ensure_dir(&env.state_dir);
    let now = platform::now_epoch();
    let log_path = env.state_path(state::GEO_UPDATE_LOG_FILE);

    if !is_async {
        let _ = state::write_geo_update_status(
            env,
            &GeoUpdateStatus {
                running: true,
                ok: true,
                started_at: now,
                finished_at: 0,
                message: "Updating GeoIP/GeoSite lists...".to_string(),
                log_tail: None,
            },
        );
        match core::update_geo(env, force, None) {
            Ok(res) => {
                let msg = if res.updated_tags.is_empty() {
                    "GeoIP/GeoSite lists updated successfully".to_string()
                } else {
                    format!("Updated: {}", res.updated_tags.join(", "))
                };
                let _ = fs::write(&log_path, format!("{msg}\n").as_bytes());
                let _ = state::write_geo_update_status(
                    env,
                    &GeoUpdateStatus {
                        running: false,
                        ok: true,
                        started_at: now,
                        finished_at: platform::now_epoch(),
                        message: msg.clone(),
                        log_tail: None,
                    },
                );
                return json!({
                    "ok": true,
                    "running": false,
                    "message": msg
                })
                .to_string();
            }
            Err(err) => {
                let msg = err.to_string();
                let _ = fs::write(&log_path, format!("{msg}\n").as_bytes());
                let _ = state::write_geo_update_status(
                    env,
                    &GeoUpdateStatus {
                        running: false,
                        ok: false,
                        started_at: now,
                        finished_at: platform::now_epoch(),
                        message: msg.clone(),
                        log_tail: None,
                    },
                );
                return json!({
                    "ok": false,
                    "running": false,
                    "message": msg
                })
                .to_string();
            }
        }
    }

    let _ = state::write_geo_update_status(
        env,
        &GeoUpdateStatus {
            running: true,
            ok: true,
            started_at: now,
            finished_at: 0,
            message: "GeoIP/GeoSite update started in background".to_string(),
            log_tail: None,
        },
    );

    let Ok(exe) = std::env::current_exe() else {
        return json!({
            "ok": false,
            "running": false,
            "message": "opensplit CLI executable not found"
        })
        .to_string();
    };

    let mut cmd = Command::new(exe);
    cmd.arg("rpcd-geo-worker");
    if force {
        cmd.arg("--force");
    }
    apply_app_env_to_command(&mut cmd, env);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    match cmd.spawn() {
        Ok(_child) => json!({
            "ok": true,
            "running": true,
            "message": "GeoIP/GeoSite update started in background"
        })
        .to_string(),
        Err(err) => {
            let msg = format!("Failed to spawn background geo worker: {err}");
            let _ = state::write_geo_update_status(
                env,
                &GeoUpdateStatus {
                    running: false,
                    ok: false,
                    started_at: now,
                    finished_at: platform::now_epoch(),
                    message: msg.clone(),
                    log_tail: None,
                },
            );
            json!({
                "ok": false,
                "running": false,
                "message": msg
            })
            .to_string()
        }
    }
}

/// Detached background worker invoked by `opensplit rpcd-geo-worker [--force]`.
/// Runs `update-geo` capturing stdout/stderr into `${STATE_DIR}/geo_update.log` and
/// atomically writes final `${STATE_DIR}/geo_update_status.json`.
pub fn run_geo_worker(env: &mut AppEnv, force: bool) -> Result<()> {
    let _ = ensure_dir(&env.state_dir);
    let started_at = state::read_geo_update_status(env)
        .map(|s| s.started_at)
        .filter(|&ts| ts > 0)
        .unwrap_or_else(platform::now_epoch);

    let log_path = env.state_path(state::GEO_UPDATE_LOG_FILE);

    let ok = if let Ok(exe) = std::env::current_exe()
        && let Ok(log_file) = File::create(&log_path)
        && let Ok(err_file) = log_file.try_clone()
    {
        let mut cmd = Command::new(exe);
        cmd.arg("update-geo");
        if force {
            cmd.arg("--force");
        }
        apply_app_env_to_command(&mut cmd, env);
        cmd.env("OPENSPLIT_LOG_STDERR", "1");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(err_file));
        cmd.status().map(|s| s.success()).unwrap_or(false)
    } else {
        match core::update_geo(env, force, None) {
            Ok(_) => {
                let _ = fs::write(&log_path, b"GeoIP/GeoSite lists updated successfully\n");
                true
            }
            Err(err) => {
                let _ = fs::write(&log_path, format!("[opensplit][error] {err}\n").as_bytes());
                false
            }
        }
    };

    let finished_at = platform::now_epoch();
    let log_content = fs::read_to_string(&log_path).unwrap_or_default();
    let msg = summarize_geo_worker_message(&log_content, ok);

    state::write_geo_update_status(
        env,
        &GeoUpdateStatus {
            running: false,
            ok,
            started_at,
            finished_at,
            message: msg,
            log_tail: None,
        },
    )?;

    Ok(())
}

fn summarize_geo_worker_message(log_content: &str, ok: bool) -> String {
    let lines: Vec<&str> = log_content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if ok {
        let tail: Vec<&str> = lines.iter().rev().take(3).copied().collect::<Vec<_>>().into_iter().rev().collect();
        let joined = tail.join(" ");
        let collapsed: String = joined.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() {
            "GeoIP/GeoSite lists updated successfully".to_string()
        } else {
            collapsed
        }
    } else {
        let err_lines: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|l| l.contains("[opensplit][error]"))
            .collect();
        let source = if err_lines.is_empty() { &lines } else { &err_lines };
        let tail: Vec<&str> = source.iter().rev().take(3).copied().collect::<Vec<_>>().into_iter().rev().collect();
        let collapsed: String = tail.join(" ").split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() {
            "GeoIP/GeoSite update failed".to_string()
        } else {
            collapsed
        }
    }
}

fn apply_app_env_to_command(cmd: &mut Command, env: &AppEnv) {
    cmd.env("OPENSPLIT_STATE_DIR", &env.state_dir);
    cmd.env("OPENSPLIT_UCI_CONF_DIR", &env.uci_conf_dir);
    if env.geo_dir_from_env {
        cmd.env("OPENSPLIT_GEO_DIR", &env.geo_dir);
    }
    if let Some(ref sr) = env.sys_root {
        cmd.env("OPENSPLIT_SYS_ROOT", sr);
    }
    if let Some(ref dd) = env.dnsmasq_dir {
        cmd.env("OPENSPLIT_DNSMASQ_DIR", dd);
    }
    if let Some(ref bp) = env.bin_path {
        cmd.env("OPENSPLIT_BIN_PATH", bp);
    }
    if env.dry_run {
        cmd.env("OPENSPLIT_DRY_RUN", "1");
    }
    if env.no_syslog {
        cmd.env("OPENSPLIT_NO_SYSLOG", "1");
    }
}

fn method_test_route(env: &mut AppEnv, input: &Value) -> String {
    let target = get_str_field(input, "target");
    let target_t = target.trim();
    if target_t.is_empty()
        || target_t.starts_with('-')
        || (!is_valid_ipv4(target_t) && !is_valid_ipv6(target_t) && !is_valid_domain(target_t))
    {
        return err_json("Invalid target: must be a valid IPv4, IPv6, or domain name");
    }

    let src_ip = get_str_field(input, "src_ip");
    let src_ip_t = src_ip.trim();
    if !src_ip_t.is_empty()
        && (src_ip_t.starts_with('-') || (!is_valid_ipv4(src_ip_t) && !is_valid_ipv6(src_ip_t)))
    {
        return err_json("Invalid src_ip: must be a valid IPv4 or IPv6 address");
    }

    let src_mac = get_str_field(input, "src_mac");
    let src_mac_t = src_mac.trim();
    if !src_mac_t.is_empty() && !is_valid_mac(src_mac_t) {
        return err_json("Invalid src_mac: must be a valid MAC address (aa:bb:cc:dd:ee:ff)");
    }

    let port: u16 = match input.get("port") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => {
            let Some(v) = n.as_u64() else {
                return err_json("Invalid port: must be an integer between 1 and 65535");
            };
            if v == 0 {
                0
            } else if v <= 65535 {
                v as u16
            } else {
                return err_json("Invalid port: must be an integer between 1 and 65535");
            }
        }
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() || t == "0" {
                0
            } else if t.bytes().all(|b| b.is_ascii_digit()) {
                match t.parse::<u16>() {
                    Ok(p) if p >= 1 => p,
                    _ => return err_json("Invalid port: must be an integer between 1 and 65535"),
                }
            } else {
                return err_json("Invalid port: must be an integer between 1 and 65535");
            }
        }
        _ => return err_json("Invalid port: must be an integer between 1 and 65535"),
    };

    let proto = get_str_field(input, "proto");
    let proto_t = if proto.trim().is_empty() {
        "tcp"
    } else {
        proto.trim()
    };
    if !matches!(proto_t, "tcp" | "udp" | "icmp" | "all") {
        return err_json("Invalid proto: must be tcp, udp, icmp, or all");
    }

    let mut cfg = match core::load_env_and_cfg(env) {
        Ok(c) => c,
        Err(err) => return err_json(&err.to_string()),
    };
    let _ = route::load_gateway_auto_v6(env, &mut cfg, false);

    match test_route::simulate_test_route(
        env,
        &cfg,
        target_t,
        (!src_ip_t.is_empty()).then_some(src_ip_t),
        (!src_mac_t.is_empty()).then_some(src_mac_t),
        port,
        proto_t,
    ) {
        Ok(rep) => serde_json::to_string(&rep).unwrap_or_else(|e| err_json(&e.to_string())),
        Err(err) => err_json(&err.to_string()),
    }
}

fn method_resolve_gateway_v6(env: &mut AppEnv, input: &Value) -> String {
    let ipv4 = get_str_field(input, "ipv4");
    let ipv4_t = ipv4.trim();
    if ipv4_t.is_empty() || ipv4_t.starts_with('-') || !is_valid_ipv4(ipv4_t) {
        return err_json("Invalid ipv4: must be a valid IPv4 address");
    }

    let iface = get_str_field(input, "iface");
    let iface_t = iface.trim();
    if !iface_t.is_empty() && !is_valid_iface(iface_t) {
        return err_json("Invalid iface: must be a valid Linux or UCI interface name");
    }

    let mac = get_str_field(input, "mac");
    let mac_t = mac.trim();
    if !mac_t.is_empty() && !is_valid_mac(mac_t) {
        return err_json("Invalid mac: must be a valid MAC address (aa:bb:cc:dd:ee:ff)");
    }

    let cfg = match core::load_env_and_cfg(env) {
        Ok(c) => c,
        Err(err) => return err_json(&err.to_string()),
    };
    let report = route::resolve_gateway_v6(
        env,
        &cfg,
        ipv4_t,
        (!iface_t.is_empty()).then_some(iface_t),
        (!mac_t.is_empty()).then_some(mac_t),
        false,
    );
    serde_json::to_string(&report).unwrap_or_else(|e| err_json(&e.to_string()))
}

fn method_list_neighbors(env: &AppEnv) -> String {
    let report = route::list_neighbors(env);
    serde_json::to_string(&report).unwrap_or_else(|_| "{\"devices\":[]}".to_string())
}

fn tail_lines(text: &str, max_lines: usize) -> Vec<String> {
    let all: Vec<String> = text
        .lines()
        .map(|l| l.trim_end_matches('\r').replace('\t', "    "))
        .collect();
    if all.len() <= max_lines {
        all
    } else {
        all[all.len() - max_lines..].to_vec()
    }
}

fn method_logs(env: &AppEnv, input: &Value) -> String {
    let max_lines = match parse_uint_field(input, "lines", 150, 1, 500) {
        Ok(v) => v as usize,
        Err(msg) => return err_json(&format!("Invalid lines: {msg}")),
    };

    let source = get_str_field(input, "source");
    let source_t = if source.trim().is_empty() {
        "all"
    } else {
        source.trim()
    };
    if !matches!(source_t, "all" | "syslog" | "geo") {
        return err_json("Invalid source: must be all, syslog, or geo");
    }

    let geo_log_path = env.state_path(state::GEO_UPDATE_LOG_FILE);
    let mut combined_lines: Vec<String> = Vec::new();

    if source_t == "all" || source_t == "syslog" {
        if platform::command_exists(env, "logread") {
            if let Ok(out) = platform::run_command_output(env, "logread", &["-e", "opensplit"])
                && out.status.success()
            {
                let txt = String::from_utf8_lossy(&out.stdout);
                combined_lines.extend(tail_lines(&txt, max_lines));
            }
        } else {
            let sys_log = env.sys_path("/var/log/opensplit.log");
            if let Ok(txt) = fs::read_to_string(sys_log) {
                combined_lines.extend(tail_lines(&txt, max_lines));
            }
        }
    }

    let geo_log_text = fs::read_to_string(&geo_log_path).unwrap_or_default();
    if source_t == "geo" {
        combined_lines.extend(tail_lines(&geo_log_text, max_lines));
    } else if source_t == "all" && !geo_log_text.is_empty() {
        for line in tail_lines(&geo_log_text, 30) {
            combined_lines.push(format!("[geo-update] {line}"));
        }
    }

    if combined_lines.len() > max_lines {
        let drop_n = combined_lines.len() - max_lines;
        combined_lines.drain(0..drop_n);
    }

    let mut geo_update = state::read_geo_update_status(env).unwrap_or_default();
    if lock::is_lock_held(env, "geo_update") {
        geo_update.running = true;
    }
    geo_update.log_tail = Some(if geo_log_text.is_empty() {
        Vec::new()
    } else {
        tail_lines(&geo_log_text, 15)
    });

    let report = LogsReport {
        ok: true,
        error: None,
        source: source_t.to_string(),
        lines: combined_lines,
        geo_update,
    };

    serde_json::to_string(&report).unwrap_or_else(|e| err_json(&e.to_string()))
}

fn method_telemetry(env: &AppEnv) -> String {
    let report = state::read_telemetry(env);
    serde_json::to_string(&report).unwrap_or_else(|_| "{\"ok\":true,\"rtt_history\":{},\"events\":[]}".to_string())
}

fn method_flows(env: &mut AppEnv, input: &Value) -> String {
    let src_ip = get_str_field(input, "src_ip");
    let src_ip_t = src_ip.trim();
    if !src_ip_t.is_empty() && !is_valid_ipv4(src_ip_t) && !is_valid_ipv6(src_ip_t) {
        return err_json("Invalid src_ip: must be a valid IPv4 or IPv6 address");
    }

    let bucket = get_str_field(input, "bucket");
    let bucket_t = if bucket.trim().is_empty() {
        "all"
    } else {
        bucket.trim()
    };
    if !matches!(bucket_t, "all" | "direct" | "gateway" | "unmarked") && !is_valid_gw_id(bucket_t) {
        return err_json("Invalid bucket filter");
    }

    let offload = get_str_field(input, "offload");
    let offload_t = if offload.trim().is_empty() {
        "all"
    } else {
        offload.trim()
    };
    if !matches!(offload_t, "all" | "offloaded" | "software") {
        return err_json("Invalid offload filter: must be all, offloaded, or software");
    }

    let limit = match parse_uint_field(input, "limit", 80, 1, 200) {
        Ok(v) => v as usize,
        Err(msg) => return err_json(&format!("Invalid limit: {msg}")),
    };

    let cfg = match core::load_env_and_cfg(env) {
        Ok(c) => c,
        Err(err) => return err_json(&err.to_string()),
    };

    match flows::query_flows(
        env,
        &cfg,
        (!src_ip_t.is_empty()).then_some(src_ip_t),
        Some(bucket_t),
        Some(offload_t),
        limit,
    ) {
        Ok(rep) => serde_json::to_string(&rep).unwrap_or_else(|e| err_json(&e.to_string())),
        Err(err) => err_json(&err.to_string()),
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn method_reload(env: &mut AppEnv) -> String {
    if env.dry_run {
        return json!({"ok": true, "message": "OpenSplit reload skipped (dry-run)"}).to_string();
    }

    let init_script = env.sys_path("/etc/init.d/opensplit");
    if is_executable_file(&init_script) {
        let cfg = OpenSplitConfig::load(env).ok();
        let enabled = cfg.as_ref().is_some_and(|c| c.global.enabled);
        let init_str = init_script.to_string_lossy().into_owned();

        if enabled {
            let is_enabled = platform::run_command_output(env, &init_str, &["enabled"])
                .is_ok_and(|o| o.status.success());
            if !is_enabled {
                let _ = platform::run_command_output(env, &init_str, &["enable"]);
            }
        }

        match platform::run_command_output(env, &init_str, &["reload"]) {
            Ok(out) if out.status.success() => {
                return json!({"ok": true, "message": "OpenSplit reloaded"}).to_string();
            }
            Ok(out) => {
                let combined = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                let msg = if combined.trim().is_empty() {
                    "OpenSplit reload failed".to_string()
                } else {
                    combined.trim().to_string()
                };
                return json!({"ok": false, "message": msg}).to_string();
            }
            Err(err) => {
                return json!({"ok": false, "message": err.to_string()}).to_string();
            }
        }
    }

    match core::reload(env) {
        Ok(()) => json!({"ok": true, "message": "OpenSplit reloaded"}).to_string(),
        Err(err) => json!({"ok": false, "message": err.to_string()}).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "opensplit_rpcd_{label}_{}_{}",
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

    fn setup_rpcd_env(label: &str) -> (PathBuf, AppEnv) {
        let tmp = make_temp_dir(label);
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        let geo_dir = tmp.join("geo");
        let sys_root = tmp.join("sysroot");
        let dns_dir = tmp.join("dnsmasq");
        let mock_bin = tmp.join("bin");

        for d in [&uci_dir, &state_dir, &geo_dir, &sys_root, &dns_dir, &mock_bin] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(sys_root.join("etc/crontabs")).unwrap();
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
        (tmp, env)
    }

    #[test]
    fn list_schema_and_input_validation_are_strict() {
        let (tmp, mut env) = setup_rpcd_env("schema");

        let list_val: Value = serde_json::from_str(&list_schema_json()).unwrap();
        let keys: std::collections::BTreeSet<_> = list_val
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(
            keys,
            [
                "flows",
                "list_neighbors",
                "logs",
                "nss_check",
                "reload",
                "resolve_gateway_v6",
                "status",
                "telemetry",
                "test_route",
                "update_geo"
            ]
            .into_iter()
            .map(String::from)
            .collect()
        );

        // Injection / bad payloads MUST return ok:false + error without executing
        for (method, payload) in [
            ("test_route", r#"{"target":"8.8.8.8; id"}"#),
            ("test_route", r#"{"target":"8.8.8.8","port":"443; id"}"#),
            ("resolve_gateway_v6", r#"{"ipv4":"10.10.10.2; id"}"#),
            ("resolve_gateway_v6", r#"{"ipv4":"10.10.10.2","iface":"-rf"}"#),
            ("logs", r#"{"lines":"10; id"}"#),
            ("logs", r#"{"lines":9999}"#),
            ("logs", r#"{"source":"bad"}"#),
            ("flows", r#"{"limit":999}"#),
            ("flows", r#"{"offload":"bogus"}"#),
            ("flows", r#"{"src_ip":"1.1.1.1; id"}"#),
        ] {
            let (out, rc) = call_method(&mut env, method, payload).unwrap();
            assert_eq!(rc, 0);
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["ok"], Value::Bool(false), "{method} {payload} -> {out}");
            assert!(v.get("error").is_some(), "{method} {payload} -> {out}");
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn status_nss_telemetry_logs_and_reload_endpoints_work() {
        let (tmp, mut env) = setup_rpcd_env("endpoints");

        // status fallback / live
        let (st_out, _) = call_method(&mut env, "status", "{}").unwrap();
        let st: Value = serde_json::from_str(&st_out).unwrap();
        assert!(st.get("gateways").is_some());
        assert!(st.get("stats").is_some());

        // nss_check
        let (nss_out, _) = call_method(&mut env, "nss_check", "{}").unwrap();
        let nss: Value = serde_json::from_str(&nss_out).unwrap();
        assert!(nss.get("detected_stack").is_some());

        // telemetry TSV fallback
        fs::write(
            env.state_path("rtt_history.tsv"),
            "1700000010\tgw_main\tv4\t1\t0.8\n",
        )
        .unwrap();
        let (tel_out, _) = call_method(&mut env, "telemetry", "{}").unwrap();
        let tel: Value = serde_json::from_str(&tel_out).unwrap();
        assert_eq!(tel["ok"], Value::Bool(true));
        assert_eq!(tel["rtt_history"]["gw_main"]["v4"].as_array().unwrap().len(), 1);

        // logs
        fs::write(env.state_path(state::GEO_UPDATE_LOG_FILE), "hello geo\n").unwrap();
        let (logs_out, _) = call_method(&mut env, "logs", r#"{"lines":20,"source":"all"}"#).unwrap();
        let logs: Value = serde_json::from_str(&logs_out).unwrap();
        assert_eq!(logs["ok"], Value::Bool(true));
        assert!(logs["lines"].as_array().unwrap().iter().any(|l| l.as_str().unwrap().contains("hello geo")));

        // reload
        let (rel_out, _) = call_method(&mut env, "reload", "{}").unwrap();
        let rel: Value = serde_json::from_str(&rel_out).unwrap();
        assert_eq!(rel["ok"], Value::Bool(true));

        // test_route + resolve_gateway_v6 + list_neighbors + flows
        let (tr_out, _) = call_method(&mut env, "test_route", r#"{"target":"8.8.8.8","port":443,"proto":"tcp"}"#).unwrap();
        let tr: Value = serde_json::from_str(&tr_out).unwrap();
        assert_eq!(tr["target"], "8.8.8.8");
        assert_eq!(tr["effective_action"], "gateway");

        let (v6_out, _) = call_method(&mut env, "resolve_gateway_v6", r#"{"ipv4":"10.99.99.99"}"#).unwrap();
        let v6: Value = serde_json::from_str(&v6_out).unwrap();
        assert_eq!(v6["ok"], Value::Bool(false));

        let (nb_out, _) = call_method(&mut env, "list_neighbors", "{}").unwrap();
        let nb: Value = serde_json::from_str(&nb_out).unwrap();
        assert!(nb["devices"].is_array());

        let (fl_out, _) = call_method(&mut env, "flows", r#"{"bucket":"all","limit":10}"#).unwrap();
        let fl: Value = serde_json::from_str(&fl_out).unwrap();
        assert_eq!(fl["ok"], Value::Bool(true));

        // update_geo lock busy + dry-run + sync
        {
            let _guard = lock::acquire_lock(&env, "geo_update", 1).unwrap();
            let (ug_busy, _) = call_method(&mut env, "update_geo", r#"{"force":false,"async":true}"#).unwrap();
            let v: Value = serde_json::from_str(&ug_busy).unwrap();
            assert_eq!(v["ok"], Value::Bool(false));
            assert_eq!(v["running"], Value::Bool(true));
        }

        let mut dry_env = env.clone();
        dry_env.dry_run = true;
        let (ug_dry, _) = call_method(&mut dry_env, "update_geo", r#"{"force":false,"async":false}"#).unwrap();
        let v_dry: Value = serde_json::from_str(&ug_dry).unwrap();
        assert_eq!(v_dry["ok"], Value::Bool(true));
        assert_eq!(v_dry["running"], Value::Bool(false));

        let _ = fs::remove_dir_all(&tmp);
    }
}
