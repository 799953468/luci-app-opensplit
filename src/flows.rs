use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs;

use crate::config::OpenSplitConfig;
use crate::env::AppEnv;
use crate::error::{OpenSplitError, Result};
use crate::net::{format_hex32, is_valid_gw_id, is_valid_ipv4, is_valid_ipv6, parse_hex32};
use crate::platform;
use crate::types::{FlowEntry, FlowSummary, FlowsReport};

const MAX_LIMIT: usize = 200;

fn parse_mark(raw: &str) -> Option<u32> {
    if raw.starts_with("0x") || raw.starts_with("0X") {
        parse_hex32(raw)
    } else {
        raw.parse::<u32>().ok()
    }
}

fn read_conntrack_lines(env: &AppEnv) -> Option<String> {
    let ct_file = env.sys_path("/proc/net/nf_conntrack");
    match fs::read_to_string(&ct_file) {
        Ok(content) => Some(content),
        Err(_) if !env.has_sys_root() && platform::command_exists(env, "conntrack") => {
            platform::run_command_output(env, "conntrack", &["-L"])
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        }
        Err(_) => None,
    }
}

fn build_mark_to_gw(cfg: &OpenSplitConfig) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    // Register disabled gateways first so enabled gateways always take precedence on mark ties.
    for gw in cfg.gateways.iter().filter(|g| !g.enabled) {
        if gw.fwmark != 0 {
            map.insert(gw.fwmark, gw.id.clone());
        }
    }
    for gw in cfg.gateways.iter().filter(|g| g.enabled) {
        if gw.fwmark != 0 {
            map.insert(gw.fwmark, gw.id.clone());
        }
    }
    map
}

fn parse_flow_entry(
    line: &str,
    mark_mask: u32,
    direct_mark: u32,
    mark_to_gw: &HashMap<u32, String>,
) -> Option<FlowEntry> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 5 {
        return None;
    }

    let (family, proto) = if tokens[0] == "ipv4" || tokens[0] == "ipv6" {
        (tokens[0].to_string(), tokens[2].to_string())
    } else {
        let fam = if line.contains(':') { "ipv6" } else { "ipv4" };
        (fam.to_string(), tokens[0].to_string())
    };

    let offloaded = line.contains("[OFFLOAD]") || line.contains("[HW_OFFLOAD]");

    let mut src = String::new();
    let mut dst = String::new();
    let mut sport = String::new();
    let mut dport = String::new();
    let mut state = String::new();
    let mut packets: u64 = 0;
    let mut bytes: u64 = 0;
    let mut mark: u32 = 0;

    for tok in &tokens {
        if let Some(v) = tok.strip_prefix("src=") {
            if src.is_empty() {
                src = v.to_ascii_lowercase();
            }
        } else if let Some(v) = tok.strip_prefix("dst=") {
            if dst.is_empty() {
                dst = v.to_ascii_lowercase();
            }
        } else if let Some(v) = tok.strip_prefix("sport=") {
            if sport.is_empty() {
                sport = v.to_string();
            }
        } else if let Some(v) = tok.strip_prefix("dport=") {
            if dport.is_empty() {
                dport = v.to_string();
            }
        } else if let Some(v) = tok.strip_prefix("packets=") {
            if let Ok(p) = v.parse::<u64>() {
                packets = packets.saturating_add(p);
            }
        } else if let Some(v) = tok.strip_prefix("bytes=") {
            if let Ok(b) = v.parse::<u64>() {
                bytes = bytes.saturating_add(b);
            }
        } else if let Some(v) = tok.strip_prefix("mark=") {
            if let Some(m) = parse_mark(v) {
                mark = m;
            }
        } else if state.is_empty()
            && matches!(
                *tok,
                "ESTABLISHED" | "SYN_SENT" | "TIME_WAIT" | "CLOSE_WAIT" | "FIN_WAIT"
            )
        {
            state = (*tok).to_string();
        }
    }

    if src.is_empty() || dst.is_empty() {
        return None;
    }

    let masked = if mark > 0 { mark & mark_mask } else { 0 };
    let bucket = if masked == 0 {
        "unmarked".to_string()
    } else if masked == direct_mark {
        "direct".to_string()
    } else if let Some(gw_id) = mark_to_gw.get(&masked) {
        gw_id.clone()
    } else {
        format!("mark_0x{masked:x}")
    };

    Some(FlowEntry {
        family,
        proto,
        state,
        src,
        sport,
        dst,
        dport,
        packets,
        bytes,
        mark: format_hex32(mark),
        bucket,
        offloaded,
    })
}

/// Query active conntrack flows with summary computed across ALL flows prior to filtering,
/// matching `flows` & `rpcd` contracts.
pub fn query_flows(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    src_ip: Option<&str>,
    bucket: Option<&str>,
    offload: Option<&str>,
    limit: usize,
) -> Result<FlowsReport> {
    let f_src = match src_ip.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ip) => {
            if !is_valid_ipv4(ip) && !is_valid_ipv6(ip) {
                return Err(OpenSplitError::Validation(
                    "Invalid src_ip: must be a valid IPv4 or IPv6 address".to_string(),
                ));
            }
            Some(ip.to_ascii_lowercase())
        }
        None => None,
    };

    let f_bucket = match bucket.map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => {
            if !matches!(b, "all" | "direct" | "gateway" | "unmarked") && !is_valid_gw_id(b) {
                return Err(OpenSplitError::Validation(
                    "Invalid bucket filter".to_string(),
                ));
            }
            b
        }
        None => "all",
    };

    let f_offload = match offload.map(str::trim).filter(|s| !s.is_empty()) {
        Some(o) => {
            if !matches!(o, "all" | "offloaded" | "software") {
                return Err(OpenSplitError::Validation(
                    "Invalid offload filter: must be all, offloaded, or software".to_string(),
                ));
            }
            o
        }
        None => "all",
    };

    let eff_limit = limit.clamp(1, MAX_LIMIT);

    let Some(content) = read_conntrack_lines(env) else {
        return Ok(FlowsReport {
            ok: true,
            error: None,
            source: "none".to_string(),
            summary: FlowSummary::default(),
            flows: Vec::new(),
        });
    };

    let mark_mask = cfg.global.mark_mask;
    let direct_mark = cfg.global.direct_mark;
    let mark_to_gw = build_mark_to_gw(cfg);

    let mut summary = FlowSummary::default();
    let mut matched = Vec::new();

    for line in content.lines() {
        let Some(entry) = parse_flow_entry(line, mark_mask, direct_mark, &mark_to_gw) else {
            continue;
        };

        summary.total_flows += 1;
        if entry.offloaded {
            summary.offloaded_flows += 1;
        }
        if entry.bucket == "direct" {
            summary.direct_flows += 1;
            if entry.offloaded {
                summary.direct_offloaded += 1;
            }
        } else if entry.bucket != "unmarked" {
            summary.gateway_flows += 1;
            if entry.offloaded {
                summary.gateway_offloaded += 1;
            }
        }

        if let Some(ref wanted_src) = f_src
            && entry.src != *wanted_src
        {
            continue;
        }
        if f_offload == "offloaded" && !entry.offloaded {
            continue;
        }
        if f_offload == "software" && entry.offloaded {
            continue;
        }
        match f_bucket {
            "all" => {}
            "direct" if entry.bucket != "direct" => continue,
            "unmarked" if entry.bucket != "unmarked" => continue,
            "gateway" if entry.bucket == "direct" || entry.bucket == "unmarked" => continue,
            other if !matches!(other, "direct" | "unmarked" | "gateway") && entry.bucket != other => {
                continue;
            }
            _ => {}
        }

        matched.push(entry);
    }

    matched.sort_by(|a, b| match b.bytes.cmp(&a.bytes) {
        Ordering::Equal => b.packets.cmp(&a.packets),
        ord => ord,
    });
    matched.truncate(eff_limit);

    Ok(FlowsReport {
        ok: true,
        error: None,
        source: "nf_conntrack".to_string(),
        summary,
        flows: matched,
    })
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
            "opensplit_flows_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup_env_and_cfg(label: &str) -> (PathBuf, AppEnv, OpenSplitConfig) {
        let tmp = make_temp_dir(label);
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        let sys_root = tmp.join("sysroot");
        fs::create_dir_all(&uci_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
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

        let mut env_map = BTreeMap::new();
        env_map.insert(
            "OPENSPLIT_UCI_CONF_DIR".to_string(),
            uci_dir.to_string_lossy().into_owned(),
        );
        env_map.insert(
            "OPENSPLIT_STATE_DIR".to_string(),
            state_dir.to_string_lossy().into_owned(),
        );
        env_map.insert(
            "OPENSPLIT_SYS_ROOT".to_string(),
            sys_root.to_string_lossy().into_owned(),
        );
        let env = AppEnv::from_map(&env_map);
        let cfg = OpenSplitConfig::load(&env).unwrap();
        (tmp, env, cfg)
    }

    #[test]
    fn returns_none_source_when_conntrack_unavailable() {
        let (tmp, env, cfg) = setup_env_and_cfg("missing");
        let rep = query_flows(&env, &cfg, None, None, None, 80).unwrap();
        assert!(rep.ok);
        assert_eq!(rep.source, "none");
        assert_eq!(rep.summary, FlowSummary::default());
        assert!(rep.flows.is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn summarizes_all_flows_filters_sorts_and_truncates() {
        let (tmp, env, cfg) = setup_env_and_cfg("filter");
        let proc_net = env.sys_path("/proc/net");
        fs::create_dir_all(&proc_net).unwrap();
        fs::write(
            proc_net.join("nf_conntrack"),
            concat!(
                "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.50 dst=223.5.5.5 sport=51234 dport=443 packets=120 bytes=98000 src=223.5.5.5 dst=1.2.3.4 sport=443 dport=51234 packets=140 bytes=420000 [OFFLOAD] mark=16646144 use=2\n",
                "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.60 dst=8.8.8.8 sport=51235 dport=443 packets=30 bytes=12000 src=8.8.8.8 dst=10.10.10.1 sport=443 dport=51235 packets=40 bytes=85000 mark=65536 use=2\n",
                "ipv6 10 udp 17 120 src=240E:1::10 dst=2606:4700:4700::1111 sport=40001 dport=443 packets=10 bytes=2000 src=2606:4700:4700::1111 dst=240E:1::10 sport=443 dport=40001 packets=10 bytes=200000 [HW_OFFLOAD] mark=131072 use=2\n",
                "ipv4 2 tcp 6 300 TIME_WAIT src=192.168.1.70 dst=9.9.9.9 sport=51236 dport=443 packets=5 bytes=500 src=9.9.9.9 dst=1.2.3.4 sport=443 dport=51236 packets=5 bytes=1000 mark=0 use=2\n"
            ),
        )
        .unwrap();

        // All flows sorted by bytes descending
        let all = query_flows(&env, &cfg, None, Some("all"), Some("all"), 20).unwrap();
        assert_eq!(all.source, "nf_conntrack");
        assert_eq!(all.summary.total_flows, 4);
        assert_eq!(all.summary.offloaded_flows, 2);
        assert_eq!(all.summary.direct_flows, 1);
        assert_eq!(all.summary.direct_offloaded, 1);
        assert_eq!(all.summary.gateway_flows, 2);
        assert_eq!(all.summary.gateway_offloaded, 1);
        assert_eq!(all.flows.len(), 4);
        assert_eq!(all.flows[0].bucket, "direct");
        assert_eq!(all.flows[0].bytes, 518_000);
        assert_eq!(all.flows[1].bucket, "gw_backup");
        assert_eq!(all.flows[1].bytes, 202_000);
        assert_eq!(all.flows[2].bucket, "gw_main");
        assert_eq!(all.flows[3].bucket, "unmarked");

        // Filter by bucket=gateway -> summary STILL counts all 4 flows!
        let gw_only = query_flows(&env, &cfg, None, Some("gateway"), None, 80).unwrap();
        assert_eq!(gw_only.summary.total_flows, 4);
        assert_eq!(gw_only.flows.len(), 2);
        assert_eq!(gw_only.flows[0].bucket, "gw_backup");
        assert_eq!(gw_only.flows[1].bucket, "gw_main");

        // Filter by specific gw_id
        let main_only = query_flows(&env, &cfg, None, Some("gw_main"), None, 80).unwrap();
        assert_eq!(main_only.flows.len(), 1);
        assert_eq!(main_only.flows[0].mark, "0x00010000");

        // Case-insensitive exact src_ip match (IPv6 uppercase -> lowercase)
        let v6_src = query_flows(&env, &cfg, Some("240E:1::10"), None, None, 80).unwrap();
        assert_eq!(v6_src.flows.len(), 1);
        assert_eq!(v6_src.flows[0].family, "ipv6");

        // Offload filter
        let sw_only = query_flows(&env, &cfg, None, None, Some("software"), 80).unwrap();
        assert_eq!(sw_only.flows.len(), 2);
        assert!(sw_only.flows.iter().all(|f| !f.offloaded));

        // Truncation & limit clamping (1..=200)
        let top1 = query_flows(&env, &cfg, None, None, None, 1).unwrap();
        assert_eq!(top1.flows.len(), 1);
        assert_eq!(top1.flows[0].bucket, "direct");

        let clamp_zero = query_flows(&env, &cfg, None, None, None, 0).unwrap();
        assert_eq!(clamp_zero.flows.len(), 1);

        let clamp_high = query_flows(&env, &cfg, None, None, None, 999).unwrap();
        assert_eq!(clamp_high.flows.len(), 4);

        // Validation errors
        assert!(query_flows(&env, &cfg, Some("bad;ip"), None, None, 80).is_err());
        assert!(query_flows(&env, &cfg, None, Some("BAD_BKT"), None, 80).is_err());
        assert!(query_flows(&env, &cfg, None, None, Some("unknown"), 80).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
