use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::process::Stdio;

use crate::config::{IpFamily, OpenSplitConfig, resolve_effective_gateway};
use crate::env::{AppEnv, atomic_write, ensure_dir};
use crate::error::{OpenSplitError, Result};
use crate::lock;
use crate::log;
use crate::net::{
    is_valid_ipv4_cidr, is_valid_ipv6_cidr, is_valid_ipv6_suffix, is_valid_mac, is_valid_port_spec,
    is_valid_timeout, normalize_mac, parse_hex32, sanitize_tag,
};
use crate::platform;
use crate::types::{AcctCounter, ConntrackAcctState, TrafficStats};

const BASE_LOCAL_V6_ELEMENTS: &str =
    "::/128, ::1/128, 64:ff9b::/96, 100::/64, 2001:db8::/32, fc00::/7, fe80::/10, ff00::/8";

const CONNMARK_ACCT_FILE: &str = "conntrack_acct.json";

/// Canonical gateway action chain name:
/// - `gw_main` -> `mark_gw_main`
/// - `hk` -> `mark_gw_hk`
pub fn nft_gw_chain_name(gw_id: &str) -> String {
    if gw_id.starts_with("gw_") {
        format!("mark_{gw_id}")
    } else {
        format!("mark_gw_{gw_id}")
    }
}

/// Canonical gateway named counter name (persistent across failover chain flushes):
/// - `gw_main` -> `cnt_gw_main`
/// - `hk` -> `cnt_gw_hk`
pub fn nft_gw_counter_name(gw_id: &str) -> String {
    if gw_id.starts_with("gw_") {
        format!("cnt_{gw_id}")
    } else {
        format!("cnt_gw_{gw_id}")
    }
}

fn join_elements(items: &[String], quote: bool) -> String {
    let mut out = String::new();
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push_str(", ");
        }
        if quote {
            out.push('"');
            out.push_str(trimmed);
            out.push('"');
        } else {
            out.push_str(trimmed);
        }
    }
    out
}

fn emit_geoip_elements(out: &mut String, file_path: &Path) {
    let Ok(content) = fs::read_to_string(file_path) else {
        return;
    };
    let mut count = 0usize;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if count == 0 {
            out.push_str("        elements = {\n            ");
            out.push_str(trimmed);
        } else if count.is_multiple_of(8) {
            out.push_str(",\n            ");
            out.push_str(trimmed);
        } else {
            out.push_str(", ");
            out.push_str(trimmed);
        }
        count += 1;
    }
    if count > 0 {
        out.push_str("\n        }\n");
    }
}

fn emit_gw_chain_rules(
    out: &mut String,
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    gw_id: &str,
    indent: &str,
    prefix: &str,
) {
    let clear_mask = &cfg.global.clear_mask_hex;

    for (family, nfproto) in [(IpFamily::V4, "ipv4"), (IpFamily::V6, "ipv6")] {
        let eff = resolve_effective_gateway(env, cfg, gw_id, family);
        if eff == "direct" {
            out.push_str(&format!(
                "{indent}{prefix}meta nfproto {nfproto} jump action_direct\n"
            ));
        } else if let Some(eff_gw) = cfg.gateway(&eff) {
            let mark = &eff_gw.fwmark_hex;
            let cnt = nft_gw_counter_name(&eff);
            // Separate ct mark update from meta mark + accept: in single-arm asymmetric
            // routing, packets can arrive with ct state invalid (ct == NULL), where reading
            // 'ct mark' triggers NFT_BREAK and would otherwise abort before accept.
            out.push_str(&format!(
                "{indent}{prefix}meta nfproto {nfproto} ct state != invalid ct mark set (ct mark & {clear_mask}) | {mark}\n"
            ));
            out.push_str(&format!(
                "{indent}{prefix}meta nfproto {nfproto} meta mark set (meta mark & {clear_mask}) | {mark} counter name \"{cnt}\" accept\n"
            ));
        } else {
            out.push_str(&format!(
                "{indent}{prefix}meta nfproto {nfproto} jump action_direct\n"
            ));
        }
    }
}

fn emit_restore_marks_rules(
    out: &mut String,
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    indent: &str,
    prefix: &str,
) {
    let mark_mask = &cfg.global.mark_mask_hex;
    let clear_mask = &cfg.global.clear_mask_hex;
    let direct_mark = &cfg.global.direct_mark_hex;

    for gw_id in &cfg.enabled_gateway_ids {
        let Some(gw) = cfg.gateway(gw_id) else {
            continue;
        };
        let gw_mark = &gw.fwmark_hex;
        let gw_cnt = nft_gw_counter_name(gw_id);

        let stacks = [
            (!gw.ipv4.is_empty(), IpFamily::V4, "ipv4"),
            (!gw.ipv6.is_empty(), IpFamily::V6, "ipv6"),
        ];

        for (configured, family, nfproto) in stacks {
            if !configured {
                continue;
            }
            let eff = resolve_effective_gateway(env, cfg, gw_id, family);
            if eff == *gw_id {
                out.push_str(&format!(
                    "{indent}{prefix}meta nfproto {nfproto} ct mark & {mark_mask} == {gw_mark} meta mark set (meta mark & {clear_mask}) | {gw_mark} counter name \"{gw_cnt}\" accept\n"
                ));
            } else if eff == "direct" {
                out.push_str(&format!(
                    "{indent}{prefix}meta nfproto {nfproto} ct mark & {mark_mask} == {gw_mark} ct mark set (ct mark & {clear_mask}) | {direct_mark} counter name \"cnt_direct\" accept\n"
                ));
            } else if let Some(eff_gw) = cfg.gateway(&eff) {
                let eff_mark = &eff_gw.fwmark_hex;
                let eff_cnt = nft_gw_counter_name(&eff);
                out.push_str(&format!(
                    "{indent}{prefix}meta nfproto {nfproto} ct mark & {mark_mask} == {gw_mark} meta mark set (meta mark & {clear_mask}) | {eff_mark} ct mark set (ct mark & {clear_mask}) | {eff_mark} counter name \"{eff_cnt}\" accept\n"
                ));
            } else {
                out.push_str(&format!(
                    "{indent}{prefix}meta nfproto {nfproto} ct mark & {mark_mask} == {gw_mark} ct mark set (ct mark & {clear_mask}) | {direct_mark} counter name \"cnt_direct\" accept\n"
                ));
            }
        }
    }
}

fn emit_count_reply_rules(out: &mut String, cfg: &OpenSplitConfig, indent: &str, prefix: &str) {
    let mark_mask = &cfg.global.mark_mask_hex;
    let direct_mark = &cfg.global.direct_mark_hex;

    out.push_str(&format!(
        "{indent}{prefix}ct mark & {mark_mask} == 0x00000000 return\n"
    ));
    out.push_str(&format!(
        "{indent}{prefix}ct mark & {mark_mask} == {direct_mark} counter name \"cnt_direct\" accept\n"
    ));

    for gw_id in &cfg.enabled_gateway_ids {
        let Some(gw) = cfg.gateway(gw_id) else {
            continue;
        };
        let gw_cnt = nft_gw_counter_name(gw_id);
        out.push_str(&format!(
            "{indent}{prefix}ct mark & {mark_mask} == {} counter name \"{gw_cnt}\" accept\n",
            gw.fwmark_hex
        ));
    }
}

fn format_local_v6_elements(local_v6_pds: &[String]) -> String {
    let pds: Vec<String> = local_v6_pds
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if pds.is_empty() {
        BASE_LOCAL_V6_ELEMENTS.to_string()
    } else {
        format!("{BASE_LOCAL_V6_ELEMENTS}, {}", join_elements(&pds, false))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectorFamily {
    Any,
    V4,
    V6,
}

fn proto_port_expr(proto: &str, ports_csv: &str, fam: SelectorFamily) -> String {
    let mut parts = Vec::new();
    match proto {
        "tcp" => parts.push("meta l4proto tcp"),
        "udp" => parts.push("meta l4proto udp"),
        "tcpudp" => parts.push("meta l4proto { tcp, udp }"),
        "icmp" => match fam {
            SelectorFamily::V4 => parts.push("meta l4proto icmp"),
            SelectorFamily::V6 => parts.push("meta l4proto ipv6-icmp"),
            SelectorFamily::Any => parts.push("meta l4proto { icmp, ipv6-icmp }"),
        },
        _ => {
            if !ports_csv.is_empty() {
                parts.push("meta l4proto { tcp, udp }");
            }
        }
    }

    let mut expr = parts.join(" ");
    if !ports_csv.is_empty() && proto != "icmp" {
        if !expr.is_empty() {
            expr.push(' ');
        }
        expr.push_str(&format!("th dport {{ {ports_csv} }}"));
    }
    expr
}

fn find_primary_v4_gateway(cfg: &OpenSplitConfig) -> Option<String> {
    let def_pol = &cfg.global.default_policy;
    if def_pol != "direct"
        && let Some(gw) = cfg.gateway(def_pol)
        && gw.enabled
        && !gw.ipv4.is_empty()
    {
        return Some(gw.id.clone());
    }

    for r in &cfg.rules {
        if r.action != "gateway" {
            continue;
        }
        if r.geosite.is_empty() && r.domain.is_empty() {
            continue;
        }
        if let Some(gw) = cfg.gateway(&r.gateway)
            && gw.enabled
            && !gw.ipv4.is_empty()
        {
            return Some(gw.id.clone());
        }
    }

    for gw_id in &cfg.enabled_gateway_ids {
        if let Some(gw) = cfg.gateway(gw_id)
            && !gw.ipv4.is_empty()
        {
            return Some(gw.id.clone());
        }
    }

    None
}

fn push_unique_ordered(list: &mut Vec<String>, seen: &mut BTreeSet<String>, val: String) {
    if !val.is_empty() && seen.insert(val.clone()) {
        list.push(val);
    }
}

/// Generate the full `table inet opensplit` ruleset matching `nft.sh`.
pub fn generate_ruleset(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    local_v6_pds: &[String],
) -> Result<String> {
    let gs_timeout = if is_valid_timeout(&cfg.global.geosite_timeout) {
        cfg.global.geosite_timeout.as_str()
    } else {
        "6h"
    };

    // Anti-loop gateway sets
    let mut gw_macs_set = BTreeSet::new();
    let mut gw_v4s_set = BTreeSet::new();
    let mut gw_v6s_set = BTreeSet::new();
    for gw_id in &cfg.enabled_gateway_ids {
        let Some(gw) = cfg.gateway(gw_id) else {
            continue;
        };
        if !gw.mac.is_empty() {
            gw_macs_set.insert(gw.mac.clone());
        }
        if !gw.ipv4.is_empty() {
            gw_v4s_set.insert(gw.ipv4.clone());
        }
        if !gw.ipv6.is_empty() {
            gw_v6s_set.insert(gw.ipv6.clone());
        }
    }

    // Per-device direct bypass sets
    let mut dir_macs_set = BTreeSet::new();
    let mut dir_v4s_set = BTreeSet::new();
    let mut dir_v6s_set = BTreeSet::new();
    for dev in &cfg.bypass_devices {
        if dev.action == "gateway" {
            continue;
        }
        if !dev.mac.is_empty()
            && let Some(norm) = normalize_mac(&dev.mac)
        {
            dir_macs_set.insert(norm);
        }
        if !dev.ipv4.is_empty() && is_valid_ipv4_cidr(&dev.ipv4) {
            dir_v4s_set.insert(dev.ipv4.clone());
        }
        if !dev.ipv6.is_empty() && is_valid_ipv6_cidr(&dev.ipv6) {
            dir_v6s_set.insert(dev.ipv6.clone());
        }
    }

    // Unique GeoIP / GeoSite tags in sorted-rule order
    let mut geoip_tags = Vec::new();
    let mut geoip_seen = BTreeSet::new();
    let mut geosite_tags = Vec::new();
    let mut geosite_seen = BTreeSet::new();

    for r in &cfg.rules {
        for tag in &r.geoip {
            push_unique_ordered(&mut geoip_tags, &mut geoip_seen, sanitize_tag(tag));
        }
        for tag in &r.geosite {
            push_unique_ordered(&mut geosite_tags, &mut geosite_seen, sanitize_tag(tag));
        }
    }

    let lan_elems = join_elements(&cfg.global.lan_devs, true);
    let sa_elems = join_elements(&cfg.single_arm_devs, true);
    let gw_mac_elems = join_elements(&gw_macs_set.into_iter().collect::<Vec<_>>(), false);
    let gw_v4_elems = join_elements(&gw_v4s_set.into_iter().collect::<Vec<_>>(), false);
    let gw_v6_elems = join_elements(&gw_v6s_set.into_iter().collect::<Vec<_>>(), false);
    let dir_mac_elems = join_elements(&dir_macs_set.into_iter().collect::<Vec<_>>(), false);
    let dir_v4_elems = join_elements(&dir_v4s_set.into_iter().collect::<Vec<_>>(), false);
    let dir_v6_elems = join_elements(&dir_v6s_set.into_iter().collect::<Vec<_>>(), false);
    let local_v6_elems = format_local_v6_elements(local_v6_pds);

    let geo_dir = if env.geo_dir_from_env
        || (cfg.global.geo_dir == Path::new(crate::env::DEFAULT_GEO_DIR)
            && env.geo_dir != Path::new(crate::env::DEFAULT_GEO_DIR))
    {
        &env.geo_dir
    } else {
        &cfg.global.geo_dir
    };

    let mut out = String::with_capacity(8192);
    out.push_str(&format!(
        "# Auto-generated by OpenSplit v{} - DO NOT EDIT\n",
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str(
        "# Strict isolation: operates ONLY inside table inet opensplit (isolated from firewall4)\n",
    );
    out.push_str("table inet opensplit\n");
    out.push_str("flush table inet opensplit\n\n");
    out.push_str("table inet opensplit {\n");
    out.push_str("    # --- Persistent Named Traffic Counters (survive failover chain flushes) ---\n");
    out.push_str("    counter cnt_direct { }\n");
    for gw_id in &cfg.enabled_gateway_ids {
        out.push_str(&format!("    counter {} {{ }}\n", nft_gw_counter_name(gw_id)));
    }
    for r in &cfg.rules {
        out.push_str(&format!("    counter cnt_rule_{} {{ }}\n", sanitize_tag(&r.id)));
    }
    for d in &cfg.bypass_devices {
        out.push_str(&format!("    counter cnt_dev_{} {{ }}\n", sanitize_tag(&d.id)));
    }

    // Interface & Topology Sets
    out.push_str("\n    # --- Interface & Topology Sets ---\n");
    out.push_str("    set lan_ifaces {\n");
    out.push_str("        type ifname\n");
    out.push_str(&format!("        elements = {{ {lan_elems} }}\n"));
    out.push_str("    }\n");
    out.push_str("    set single_arm_ifaces {\n");
    out.push_str("        type ifname\n");
    if !sa_elems.is_empty() {
        out.push_str(&format!("        elements = {{ {sa_elems} }}\n"));
    }
    out.push_str("    }\n");

    // Anti-Loop Gateway Sets
    out.push_str("\n    # --- Anti-Loop Gateway Sets ---\n");
    out.push_str("    set bypass_gw_mac {\n        type ether_addr\n");
    if !gw_mac_elems.is_empty() {
        out.push_str(&format!("        elements = {{ {gw_mac_elems} }}\n"));
    }
    out.push_str("    }\n");
    out.push_str("    set bypass_gw_v4 {\n        type ipv4_addr\n");
    if !gw_v4_elems.is_empty() {
        out.push_str(&format!("        elements = {{ {gw_v4_elems} }}\n"));
    }
    out.push_str("    }\n");
    out.push_str("    set bypass_gw_v6 {\n        type ipv6_addr\n");
    if !gw_v6_elems.is_empty() {
        out.push_str(&format!("        elements = {{ {gw_v6_elems} }}\n"));
    }
    out.push_str("    }\n");

    // Local / Reserved / Dynamic LAN IPv6 PD Sets
    out.push_str("\n    # --- Local / Reserved / Dynamic LAN IPv6 PD Sets ---\n");
    out.push_str(
        "    set local_v4 {\n\
         \x20       type ipv4_addr\n\
         \x20       flags interval\n\
         \x20       auto-merge\n\
         \x20       elements = {\n\
         \x20           0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,\n\
         \x20           169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,\n\
         \x20           224.0.0.0/4, 240.0.0.0/4\n\
         \x20       }\n\
         \x20   }\n",
    );
    out.push_str(&format!(
        "    set local_v6 {{\n\
         \x20       type ipv6_addr\n\
         \x20       flags interval\n\
         \x20       auto-merge\n\
         \x20       elements = {{ {local_v6_elems} }}\n\
         \x20   }}\n"
    ));

    // Per-Device Direct Bypass Sets
    out.push_str("\n    # --- Per-Device Direct Bypass Sets ---\n");
    out.push_str("    set direct_macs {\n        type ether_addr\n");
    if !dir_mac_elems.is_empty() {
        out.push_str(&format!("        elements = {{ {dir_mac_elems} }}\n"));
    }
    out.push_str("    }\n");
    out.push_str(
        "    set direct_src_v4 {\n        type ipv4_addr\n        flags interval\n        auto-merge\n",
    );
    if !dir_v4_elems.is_empty() {
        out.push_str(&format!("        elements = {{ {dir_v4_elems} }}\n"));
    }
    out.push_str("    }\n");
    out.push_str(
        "    set direct_src_v6 {\n        type ipv6_addr\n        flags interval\n        auto-merge\n",
    );
    if !dir_v6_elems.is_empty() {
        out.push_str(&format!("        elements = {{ {dir_v6_elems} }}\n"));
    }
    out.push_str("    }\n");

    // GeoIP Sets (flags interval; auto-merge)
    for st in &geoip_tags {
        out.push_str(&format!(
            "\n    set geoip_{st}_v4 {{\n        type ipv4_addr\n        flags interval\n        auto-merge\n"
        ));
        emit_geoip_elements(&mut out, &geo_dir.join(format!("geoip_{st}.v4")));
        out.push_str("    }\n");

        out.push_str(&format!(
            "    set geoip_{st}_v6 {{\n        type ipv6_addr\n        flags interval\n        auto-merge\n"
        ));
        emit_geoip_elements(&mut out, &geo_dir.join(format!("geoip_{st}.v6")));
        out.push_str("    }\n");
    }

    // GeoSite Sets (flags timeout ONLY — NO interval flag!)
    for st in &geosite_tags {
        out.push_str(&format!(
            "\n    set geosite_{st}_v4 {{\n        type ipv4_addr\n        flags timeout\n        timeout {gs_timeout}\n        gc-interval 5m\n    }}\n"
        ));
        out.push_str(&format!(
            "    set geosite_{st}_v6 {{\n        type ipv6_addr\n        flags timeout\n        timeout {gs_timeout}\n        gc-interval 5m\n    }}\n"
        ));
    }

    // Per-Rule Custom Sets
    for r in &cfg.rules {
        let sr = sanitize_tag(&r.id);

        if !r.domain.is_empty() {
            out.push_str(&format!(
                "\n    set rule_{sr}_dom_v4 {{\n        type ipv4_addr\n        flags timeout\n        timeout {gs_timeout}\n        gc-interval 5m\n    }}\n"
            ));
            out.push_str(&format!(
                "    set rule_{sr}_dom_v6 {{\n        type ipv6_addr\n        flags timeout\n        timeout {gs_timeout}\n        gc-interval 5m\n    }}\n"
            ));
        }

        let smacs: BTreeSet<String> = r
            .src_mac
            .iter()
            .filter(|m| is_valid_mac(m))
            .filter_map(|m| normalize_mac(m))
            .collect();
        if !smacs.is_empty() {
            let elems = join_elements(&smacs.into_iter().collect::<Vec<_>>(), false);
            out.push_str(&format!(
                "    set rule_{sr}_src_mac {{ type ether_addr; elements = {{ {elems} }}; }}\n"
            ));
        }

        let sv4: BTreeSet<String> = r
            .src_ip
            .iter()
            .filter(|x| is_valid_ipv4_cidr(x))
            .cloned()
            .collect();
        if !sv4.is_empty() {
            let elems = join_elements(&sv4.into_iter().collect::<Vec<_>>(), false);
            out.push_str(&format!(
                "    set rule_{sr}_src_v4 {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {elems} }}; }}\n"
            ));
        }

        let sv6: BTreeSet<String> = r
            .src_ip6
            .iter()
            .filter(|x| is_valid_ipv6_cidr(x))
            .cloned()
            .collect();
        if !sv6.is_empty() {
            let elems = join_elements(&sv6.into_iter().collect::<Vec<_>>(), false);
            out.push_str(&format!(
                "    set rule_{sr}_src_v6 {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {elems} }}; }}\n"
            ));
        }

        let dv4: BTreeSet<String> = r
            .dst_ip
            .iter()
            .filter(|x| is_valid_ipv4_cidr(x))
            .cloned()
            .collect();
        if !dv4.is_empty() {
            let elems = join_elements(&dv4.into_iter().collect::<Vec<_>>(), false);
            out.push_str(&format!(
                "    set rule_{sr}_dst_v4 {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {elems} }}; }}\n"
            ));
        }

        let dv6: BTreeSet<String> = r
            .dst_ip6
            .iter()
            .filter(|x| is_valid_ipv6_cidr(x))
            .cloned()
            .collect();
        if !dv6.is_empty() {
            let elems = join_elements(&dv6.into_iter().collect::<Vec<_>>(), false);
            out.push_str(&format!(
                "    set rule_{sr}_dst_v6 {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {elems} }}; }}\n"
            ));
        }
    }

    // Action Sub-Chains
    out.push_str("\n    # --- Action Sub-Chains ---\n");
    out.push_str("    chain action_direct {\n");
    out.push_str(&format!(
        "        ct state != invalid ct mark set (ct mark & {}) | {}\n",
        cfg.global.clear_mask_hex, cfg.global.direct_mark_hex
    ));
    out.push_str(&format!(
        "        meta mark set (meta mark & {}) counter name \"cnt_direct\" accept\n",
        cfg.global.clear_mask_hex
    ));
    out.push_str("    }\n");

    for gw_id in &cfg.enabled_gateway_ids {
        let cname = nft_gw_chain_name(gw_id);
        out.push_str(&format!("\n    chain {cname} {{\n"));
        emit_gw_chain_rules(&mut out, env, cfg, gw_id, "        ", "");
        out.push_str("    }\n");
    }

    out.push_str("\n    # Established-connection mark restoration (PPE flowtable & PBR invariant)\n");
    out.push_str("    chain restore_marks {\n");
    emit_restore_marks_rules(&mut out, env, cfg, "        ", "");
    out.push_str("    }\n");

    out.push_str("\n    # Reply-direction (download) traffic accounting for classified flows\n");
    out.push_str("    chain count_reply {\n");
    emit_count_reply_rules(&mut out, cfg, "        ", "");
    out.push_str("    }\n");

    // Per-Device Policy Chain
    out.push_str("\n    chain bypass_devices {\n");
    for d in &cfg.bypass_devices {
        let sd = sanitize_tag(&d.id);
        let target = if d.action == "gateway" {
            nft_gw_chain_name(&d.gateway)
        } else {
            "action_direct".to_string()
        };
        if !d.mac.is_empty()
            && let Some(norm) = normalize_mac(&d.mac)
        {
            out.push_str(&format!(
                "        ether saddr {norm} counter name \"cnt_dev_{sd}\" jump {target}\n"
            ));
        }
        if !d.ipv4.is_empty() && is_valid_ipv4_cidr(&d.ipv4) {
            out.push_str(&format!(
                "        ip saddr {} counter name \"cnt_dev_{sd}\" jump {target}\n",
                d.ipv4
            ));
        }
        if !d.ipv6.is_empty() && is_valid_ipv6_cidr(&d.ipv6) {
            out.push_str(&format!(
                "        ip6 saddr {} counter name \"cnt_dev_{sd}\" jump {target}\n",
                d.ipv6
            ));
        }
        if !d.ipv6_suffix.is_empty() && is_valid_ipv6_suffix(&d.ipv6_suffix) {
            out.push_str(&format!(
                "        ip6 saddr & ::ffff:ffff:ffff:ffff == {} counter name \"cnt_dev_{sd}\" jump {target}\n",
                d.ipv6_suffix
            ));
        }
    }
    out.push_str("        ether saddr @direct_macs jump action_direct\n");
    out.push_str("        ip saddr @direct_src_v4 jump action_direct\n");
    out.push_str("        ip6 saddr @direct_src_v6 jump action_direct\n");
    out.push_str("    }\n");

    // Main Ingress Classification Chain
    out.push_str("\n    chain prerouting {\n");
    out.push_str("        type filter hook prerouting priority mangle; policy accept;\n\n");
    out.push_str("        # 0. Count reply-direction (download) packets for OpenSplit-classified flows\n");
    out.push_str("        ct direction reply jump count_reply\n\n");
    out.push_str("        # 1. Only inspect configured LAN ingress interfaces\n");
    out.push_str("        iifname != @lan_ifaces accept\n\n");
    out.push_str("        # 2. Anti-loop: accept traffic originating from bypass gateways immediately\n");
    out.push_str("        ether saddr @bypass_gw_mac accept\n");
    out.push_str("        ip saddr @bypass_gw_v4 accept\n");
    out.push_str("        ip6 saddr @bypass_gw_v6 accept\n\n");
    out.push_str("        # 3. Local / LAN-to-LAN / Wi-Fi-to-LAN / Multicast / Dynamic LAN IPv6 PD early accept\n");
    out.push_str("        fib daddr type { local, broadcast, multicast, anycast } accept\n");
    out.push_str("        ip daddr @local_v4 accept\n");
    out.push_str("        ip6 daddr @local_v6 accept\n\n");
    out.push_str("        # 4. O(1) Fast-path for already-direct connections\n");
    out.push_str(&format!(
        "        ct mark & {} == {} counter name \"cnt_direct\" accept\n\n",
        cfg.global.mark_mask_hex, cfg.global.direct_mark_hex
    ));
    out.push_str(
        "        # 5. Per-device direct bypass (must precede restore_marks so newly added\n\
         \x20       #    bypass devices immediately override any stale proxy ct mark)\n",
    );
    out.push_str("        jump bypass_devices\n\n");
    out.push_str("        # 6. Restore meta mark for established bypass-gateway connections\n");
    out.push_str("        jump restore_marks\n\n");
    out.push_str("        # 7. User split-routing rules (ascending priority)\n");

    for r in &cfg.rules {
        let sr = sanitize_tag(&r.id);
        let target_chain = if r.action == "gateway" {
            if !cfg.is_gateway_enabled(&r.gateway) {
                log::warn(&format!(
                    "Rule '{}' references disabled/unknown gateway '{}'; skipping",
                    r.id, r.gateway
                ));
                continue;
            }
            nft_gw_chain_name(&r.gateway)
        } else {
            "action_direct".to_string()
        };

        let mut valid_ports = Vec::new();
        for ps in &r.dst_port {
            if is_valid_port_spec(ps) {
                valid_ports.push(ps.clone());
            } else {
                log::warn(&format!(
                    "Rule '{}' has invalid dst_port '{ps}'; ignoring",
                    r.id
                ));
            }
        }
        let ports_csv = valid_ports.join(", ");

        let mut src_items: Vec<(SelectorFamily, String)> = Vec::new();
        if r.src_mac.iter().any(|m| is_valid_mac(m)) {
            src_items.push((
                SelectorFamily::Any,
                format!("ether saddr @rule_{sr}_src_mac"),
            ));
        }
        if r.src_ip.iter().any(|x| is_valid_ipv4_cidr(x)) {
            src_items.push((SelectorFamily::V4, format!("ip saddr @rule_{sr}_src_v4")));
        }
        if r.src_ip6.iter().any(|x| is_valid_ipv6_cidr(x)) {
            src_items.push((SelectorFamily::V6, format!("ip6 saddr @rule_{sr}_src_v6")));
        }
        if src_items.is_empty() {
            src_items.push((SelectorFamily::Any, String::new()));
        }

        let mut dst_items: Vec<(SelectorFamily, String)> = Vec::new();
        for tag in &r.geoip {
            let st = sanitize_tag(tag);
            if !st.is_empty() {
                dst_items.push((SelectorFamily::V4, format!("ip daddr @geoip_{st}_v4")));
                dst_items.push((SelectorFamily::V6, format!("ip6 daddr @geoip_{st}_v6")));
            }
        }
        for tag in &r.geosite {
            let st = sanitize_tag(tag);
            if !st.is_empty() {
                dst_items.push((SelectorFamily::V4, format!("ip daddr @geosite_{st}_v4")));
                dst_items.push((SelectorFamily::V6, format!("ip6 daddr @geosite_{st}_v6")));
            }
        }
        if !r.domain.is_empty() {
            dst_items.push((SelectorFamily::V4, format!("ip daddr @rule_{sr}_dom_v4")));
            dst_items.push((SelectorFamily::V6, format!("ip6 daddr @rule_{sr}_dom_v6")));
        }
        if r.dst_ip.iter().any(|x| is_valid_ipv4_cidr(x)) {
            dst_items.push((SelectorFamily::V4, format!("ip daddr @rule_{sr}_dst_v4")));
        }
        if r.dst_ip6.iter().any(|x| is_valid_ipv6_cidr(x)) {
            dst_items.push((SelectorFamily::V6, format!("ip6 daddr @rule_{sr}_dst_v6")));
        }
        if dst_items.is_empty() {
            dst_items.push((SelectorFamily::Any, String::new()));
        }

        out.push_str(&format!("        # rule: {} (action={})\n", r.id, r.action));

        for (sfam, sexpr) in &src_items {
            for (dfam, dexpr) in &dst_items {
                if (*sfam == SelectorFamily::V4 && *dfam == SelectorFamily::V6)
                    || (*sfam == SelectorFamily::V6 && *dfam == SelectorFamily::V4)
                {
                    continue;
                }

                let eff_fam = match (*sfam, *dfam) {
                    (SelectorFamily::V4, _) | (_, SelectorFamily::V4) => SelectorFamily::V4,
                    (SelectorFamily::V6, _) | (_, SelectorFamily::V6) => SelectorFamily::V6,
                    _ => SelectorFamily::Any,
                };

                let pexpr = proto_port_expr(&r.proto, &ports_csv, eff_fam);
                let mut rule_parts = Vec::new();
                if !sexpr.is_empty() {
                    rule_parts.push(sexpr.as_str());
                }
                if !pexpr.is_empty() {
                    rule_parts.push(pexpr.as_str());
                }
                if !dexpr.is_empty() {
                    rule_parts.push(dexpr.as_str());
                }

                if rule_parts.is_empty() {
                    out.push_str(&format!(
                        "        counter name \"cnt_rule_{sr}\" jump {target_chain}\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "        {} counter name \"cnt_rule_{sr}\" jump {target_chain}\n",
                        rule_parts.join(" ")
                    ));
                }
            }
        }
    }

    // 7b. Fake-IP Fallback (RFC 2544 198.18.0.0/15 — never WAN-routable)
    let def_pol = &cfg.global.default_policy;
    if (def_pol == "direct" || !cfg.is_gateway_enabled(def_pol))
        && let Some(fakeip_gw) = find_primary_v4_gateway(cfg)
    {
        out.push_str(&format!(
            "\n        # 7b. Fake-IP fallback (198.18.0.0/15 -> {fakeip_gw})\n"
        ));
        out.push_str(&format!(
            "        ip daddr 198.18.0.0/15 jump {}\n",
            nft_gw_chain_name(&fakeip_gw)
        ));
    }

    // 8. Default Policy
    out.push_str(&format!("\n        # 8. Default policy ({def_pol})\n"));
    if def_pol != "direct" && cfg.is_gateway_enabled(def_pol) {
        out.push_str(&format!("        jump {}\n", nft_gw_chain_name(def_pol)));
    } else {
        out.push_str("        jump action_direct\n");
    }

    out.push_str("    }\n\n");
    out.push_str(
        "    # --- Single-Arm IPv6 Anti-Redirect Chain ---\n\
         \x20   # Linux lacks net.ipv6.conf.*.send_redirects; drop ICMPv6 Type 137 here.\n\
         \x20   chain output {\n\
         \x20       type filter hook output priority filter; policy accept;\n\
         \x20       oifname @single_arm_ifaces icmpv6 type nd-redirect counter drop\n\
         \x20   }\n",
    );
    out.push_str("}\n");

    Ok(out)
}

fn run_nft_stdin(env: &AppEnv, payload: &str) -> Result<()> {
    if !platform::command_exists(env, "nft") {
        return Err(OpenSplitError::Command {
            cmd: "nft".to_string(),
            code: None,
            stderr: "nft binary not found in PATH".to_string(),
        });
    }

    let mut cmd = platform::build_command(env, "nft", &["-f", "-"])?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(OpenSplitError::Command {
            cmd: "nft -f -".to_string(),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Generate `${STATE_DIR}/opensplit.nft` atomically and apply via `nft -f <path>`.
pub fn apply_ruleset(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    local_v6_pds: &[String],
) -> Result<()> {
    ensure_dir(&env.state_dir)?;
    let ruleset = generate_ruleset(env, cfg, local_v6_pds)?;
    let nft_file = env.state_path("opensplit.nft");
    atomic_write(&nft_file, ruleset.as_bytes())?;

    if env.dry_run {
        log::info(&format!(
            "[dry-run] Generated nftables ruleset at {}",
            nft_file.display()
        ));
        return Ok(());
    }

    if !platform::command_exists(env, "nft") {
        log::error("nft binary not found in PATH");
        return Err(OpenSplitError::Command {
            cmd: "nft".to_string(),
            code: None,
            stderr: "nft binary not found in PATH".to_string(),
        });
    }

    let nft_file_arg = nft_file.to_string_lossy().into_owned();
    let out = platform::run_command_output(env, "nft", &["-f", &nft_file_arg])?;
    if out.status.success() {
        log::info(&format!(
            "Applied table inet opensplit atomically from {}",
            nft_file.display()
        ));
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        log::error(&format!(
            "Failed to apply nftables ruleset from {}",
            nft_file.display()
        ));
        Err(OpenSplitError::Command {
            cmd: format!("nft -f {nft_file_arg}"),
            code: out.status.code(),
            stderr,
        })
    }
}

/// Generate fast atomic failover transaction flushing & re-adding ONLY `mark_*` and `restore_marks`.
pub fn generate_failover_ruleset(env: &AppEnv, cfg: &OpenSplitConfig) -> String {
    let mut out = String::new();
    for gw_id in &cfg.enabled_gateway_ids {
        let cname = nft_gw_chain_name(gw_id);
        out.push_str(&format!("flush chain inet opensplit {cname}\n"));
        let prefix = format!("add rule inet opensplit {cname} ");
        emit_gw_chain_rules(&mut out, env, cfg, gw_id, "", &prefix);
    }
    out.push_str("flush chain inet opensplit restore_marks\n");
    emit_restore_marks_rules(
        &mut out,
        env,
        cfg,
        "",
        "add rule inet opensplit restore_marks ",
    );
    out
}

/// Generate `${STATE_DIR}/failover.nft` atomically and apply via `nft -f -` (never flushes Geo sets).
pub fn apply_failover(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    ensure_dir(&env.state_dir)?;
    let tx = generate_failover_ruleset(env, cfg);
    let tx_file = env.state_path("failover.nft");
    atomic_write(&tx_file, tx.as_bytes())?;

    if env.dry_run {
        log::info(&format!(
            "[dry-run] Generated fast failover nft transaction at {}",
            tx_file.display()
        ));
        return Ok(());
    }

    match run_nft_stdin(env, &tx) {
        Ok(()) => {
            log::info("Applied fast atomic failover chain swap (Geo sets untouched)");
            Ok(())
        }
        Err(err) => {
            log::error("Fast atomic failover nft transaction failed");
            Err(err)
        }
    }
}

/// Generate transaction flushing & re-populating `@local_v6`.
pub fn generate_local_v6_ruleset(local_v6_pds: &[String]) -> String {
    let elems = format_local_v6_elements(local_v6_pds);
    format!(
        "flush set inet opensplit local_v6\nadd element inet opensplit local_v6 {{ {elems} }}\n"
    )
}

/// Write `${STATE_DIR}/local_v6.nft` atomically and apply when `table inet opensplit` is loaded.
pub fn apply_local_v6_refresh(env: &AppEnv, local_v6_pds: &[String]) -> Result<()> {
    ensure_dir(&env.state_dir)?;
    let tx = generate_local_v6_ruleset(local_v6_pds);
    let tx_file = env.state_path("local_v6.nft");
    atomic_write(&tx_file, tx.as_bytes())?;

    if env.dry_run {
        log::info(&format!(
            "[dry-run] Would refresh local_v6 set: {}",
            format_local_v6_elements(local_v6_pds)
        ));
        return Ok(());
    }

    if !platform::command_exists(env, "nft") {
        return Err(OpenSplitError::Command {
            cmd: "nft".to_string(),
            code: None,
            stderr: "nft binary not found in PATH".to_string(),
        });
    }

    if table_exists(env) {
        run_nft_stdin(env, &tx)?;
        log::info("Atomically refreshed set inet opensplit local_v6");
    }
    Ok(())
}

/// Safely remove ONLY `table inet opensplit` if present (never touches `fw4`).
pub fn delete_table(env: &AppEnv) -> Result<()> {
    if env.dry_run {
        log::info("[dry-run] Would delete table inet opensplit");
        return Ok(());
    }
    if platform::command_exists(env, "nft") && table_exists(env) {
        let _ = platform::run_command_output(env, "nft", &["delete", "table", "inet", "opensplit"]);
        log::info("Deleted table inet opensplit (fw4 untouched)");
    }
    Ok(())
}

pub fn table_exists(env: &AppEnv) -> bool {
    if !platform::command_exists(env, "nft") {
        return false;
    }
    platform::run_command_output(env, "nft", &["list", "table", "inet", "opensplit"])
        .is_ok_and(|o| o.status.success())
}

// ------------------------------------------------------------------------------
// Conntrack & nftables Traffic Accounting
// ------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ParsedAcctRow {
    bucket: String,
    key: String,
    packets: u64,
    bytes: u64,
}

fn build_mark_to_bucket(cfg: &OpenSplitConfig) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    map.insert(cfg.global.direct_mark, "direct".to_string());
    for gw_id in &cfg.enabled_gateway_ids {
        if let Some(gw) = cfg.gateway(gw_id)
            && gw.fwmark != 0
        {
            map.insert(gw.fwmark, gw_id.clone());
        }
    }
    map
}

fn parse_mark_token(raw: &str) -> Option<u32> {
    if raw.starts_with("0x") || raw.starts_with("0X") {
        parse_hex32(raw)
    } else {
        raw.parse::<u32>().ok()
    }
}

fn read_conntrack_source(env: &AppEnv) -> Option<String> {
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

fn parse_conntrack_acct_line(
    line: &str,
    mark_mask: u32,
    mark_to_bucket: &HashMap<u32, String>,
) -> Option<(bool, Option<ParsedAcctRow>)> {
    let saw_bytes = line.contains("bytes=");

    let mark_val = if let Some(pos) = line.find(" mark=") {
        let rest = &line[pos + 6..];
        let tok = rest.split_whitespace().next()?;
        parse_mark_token(tok)?
    } else if let Some(rest) = line.strip_prefix("mark=") {
        let tok = rest.split_whitespace().next()?;
        parse_mark_token(tok)?
    } else {
        return Some((saw_bytes, None));
    };

    if mark_val == 0 || !saw_bytes {
        return Some((saw_bytes, None));
    }

    let masked = mark_val & mark_mask;
    let Some(bucket) = mark_to_bucket.get(&masked) else {
        return Some((saw_bytes, None));
    };

    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return Some((saw_bytes, None));
    }

    let (fam, proto) = if tokens[0] == "ipv4" || tokens[0] == "ipv6" {
        if tokens.len() < 3 {
            return Some((saw_bytes, None));
        }
        (tokens[0], tokens[2])
    } else {
        let f = if line.contains(':') { "ipv6" } else { "ipv4" };
        (f, tokens[0])
    };

    let mut orig_src = "";
    let mut orig_dst = "";
    let mut orig_sp = "";
    let mut orig_dp = "";
    let mut orig_id = "";
    let mut zone_val = "0";
    let mut fp: u64 = 0;
    let mut fb: u64 = 0;
    let mut has_b = false;

    for tok in &tokens {
        if let Some(v) = tok.strip_prefix("src=") {
            if orig_src.is_empty() {
                orig_src = v;
            }
        } else if let Some(v) = tok.strip_prefix("dst=") {
            if orig_dst.is_empty() {
                orig_dst = v;
            }
        } else if let Some(v) = tok.strip_prefix("sport=") {
            if orig_sp.is_empty() {
                orig_sp = v;
            }
        } else if let Some(v) = tok.strip_prefix("dport=") {
            if orig_dp.is_empty() {
                orig_dp = v;
            }
        } else if let Some(v) = tok.strip_prefix("type=") {
            if orig_sp.is_empty() {
                orig_sp = v;
            }
        } else if let Some(v) = tok.strip_prefix("code=") {
            if orig_dp.is_empty() {
                orig_dp = v;
            }
        } else if let Some(v) = tok.strip_prefix("id=") {
            if orig_id.is_empty() {
                orig_id = v;
            }
        } else if let Some(v) = tok.strip_prefix("packets=") {
            if let Ok(p) = v.parse::<u64>() {
                fp = fp.saturating_add(p);
            }
        } else if let Some(v) = tok.strip_prefix("bytes=") {
            if let Ok(b) = v.parse::<u64>() {
                fb = fb.saturating_add(b);
                has_b = true;
            }
        } else if let Some(v) = tok.strip_prefix("zone=") {
            zone_val = v;
        }
    }

    if !has_b {
        return Some((saw_bytes, None));
    }

    let key = format!("{fam}|{proto}|{zone_val}|{orig_src}|{orig_dst}|{orig_sp}|{orig_dp}|{orig_id}");
    Some((
        saw_bytes,
        Some(ParsedAcctRow {
            bucket: bucket.clone(),
            key,
            packets: fp,
            bytes: fb,
        }),
    ))
}

fn load_conntrack_acct_state(path: &Path) -> Option<ConntrackAcctState> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<ConntrackAcctState>(&raw).ok()
}

fn update_conntrack_acct(env: &AppEnv, cfg: &OpenSplitConfig, seed_only: bool) -> Result<()> {
    let Some(content) = read_conntrack_source(env) else {
        return Ok(());
    };

    ensure_dir(&env.state_dir)?;
    let _guard = lock::acquire_lock(env, "acct", 5)?;

    let state_file = env.state_path(CONNMARK_ACCT_FILE);
    let prev_state = if seed_only {
        None
    } else {
        load_conntrack_acct_state(&state_file)
    };

    let state_existed = prev_state.is_some();
    let mut totals = prev_state
        .as_ref()
        .map(|s| s.totals.clone())
        .unwrap_or_default();
    let prev_flows = prev_state.map(|s| s.flows).unwrap_or_default();
    let mut cur_flows: BTreeMap<String, AcctCounter> = BTreeMap::new();

    let mark_to_bucket = build_mark_to_bucket(cfg);
    let mark_mask = cfg.global.mark_mask;
    let mut seen_acct = false;

    for line in content.lines() {
        if let Some((saw_b, maybe_row)) =
            parse_conntrack_acct_line(line, mark_mask, &mark_to_bucket)
        {
            if saw_b {
                seen_acct = true;
            }
            if let Some(row) = maybe_row {
                cur_flows.insert(
                    row.key.clone(),
                    AcctCounter {
                        packets: row.packets,
                        bytes: row.bytes,
                    },
                );

                if !seed_only {
                    let (dp, db) = match prev_flows.get(&row.key) {
                        Some(prev) if row.bytes >= prev.bytes && row.packets >= prev.packets => {
                            (row.packets - prev.packets, row.bytes - prev.bytes)
                        }
                        _ => (row.packets, row.bytes),
                    };
                    let entry = totals.entry(row.bucket).or_default();
                    entry.packets = entry.packets.saturating_add(dp);
                    entry.bytes = entry.bytes.saturating_add(db);
                }
            }
        }
    }

    if seed_only || seen_acct || state_existed {
        let next_state = ConntrackAcctState {
            totals,
            flows: cur_flows,
        };
        let encoded = serde_json::to_vec(&next_state)?;
        atomic_write(&state_file, &encoded)?;
    }

    Ok(())
}

/// Seed cumulative conntrack accounting baseline (pre-existing flows are not counted as new).
pub fn seed_conntrack_acct(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    clear_conntrack_acct(env);
    update_conntrack_acct(env, cfg, true)
}

/// Poll `nf_conntrack` and accumulate 64-bit deltas into `${STATE_DIR}/conntrack_acct.json`.
pub fn poll_conntrack_acct(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    update_conntrack_acct(env, cfg, false)
}

/// Remove `${STATE_DIR}/conntrack_acct.json`.
pub fn clear_conntrack_acct(env: &AppEnv) {
    let path = env.state_path(CONNMARK_ACCT_FILE);
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => log::warn(&format!("Failed to remove {CONNMARK_ACCT_FILE}: {err}")),
    }
}

fn fetch_nft_counter_output(env: &AppEnv) -> Option<String> {
    if !platform::command_exists(env, "nft") {
        return None;
    }
    if let Ok(out) =
        platform::run_command_output(env, "nft", &["list", "counters", "table", "inet", "opensplit"])
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if stdout.contains("counter ") {
            return Some(stdout);
        }
    }
    if let Ok(out) =
        platform::run_command_output(env, "nft", &["list", "table", "inet", "opensplit"])
        && out.status.success()
    {
        return Some(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    None
}

fn extract_packets_bytes(tokens: &[&str]) -> (u64, u64) {
    let mut pkts = 0u64;
    let mut bytes = 0u64;
    let mut i = 0usize;
    while i + 1 < tokens.len() {
        if tokens[i] == "packets"
            && let Ok(v) = tokens[i + 1].parse::<u64>()
        {
            pkts = pkts.saturating_add(v);
        } else if tokens[i] == "bytes"
            && let Ok(v) = tokens[i + 1].parse::<u64>()
        {
            bytes = bytes.saturating_add(v);
        }
        i += 1;
    }
    (pkts, bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CounterKind {
    Bucket,
    Rule,
    Device,
}

#[derive(Default)]
struct ParsedNftCounters {
    buckets: BTreeMap<String, AcctCounter>,
    rules: BTreeMap<String, AcctCounter>,
    devices: BTreeMap<String, AcctCounter>,
}

fn parse_nft_counters(cfg: &OpenSplitConfig, nft_output: &str) -> ParsedNftCounters {
    let mut cnt_to_bucket: HashMap<String, String> = HashMap::new();
    cnt_to_bucket.insert("cnt_direct".to_string(), "direct".to_string());

    let mut chain_to_bucket: HashMap<String, String> = HashMap::new();
    chain_to_bucket.insert("action_direct".to_string(), "direct".to_string());

    let mut mark_to_bucket: HashMap<String, String> = HashMap::new();

    for gw_id in &cfg.enabled_gateway_ids {
        cnt_to_bucket.insert(nft_gw_counter_name(gw_id), gw_id.clone());
        chain_to_bucket.insert(nft_gw_chain_name(gw_id), gw_id.clone());
        if let Some(gw) = cfg.gateway(gw_id) {
            mark_to_bucket.insert(gw.fwmark_hex.to_ascii_lowercase(), gw_id.clone());
        }
    }

    let mut cnt_to_rule: HashMap<String, String> = HashMap::new();
    for r in &cfg.rules {
        cnt_to_rule.insert(format!("cnt_rule_{}", sanitize_tag(&r.id)), r.id.clone());
    }

    let mut cnt_to_dev: HashMap<String, String> = HashMap::new();
    for d in &cfg.bypass_devices {
        cnt_to_dev.insert(format!("cnt_dev_{}", sanitize_tag(&d.id)), d.id.clone());
    }

    let direct_mark_low = cfg.global.direct_mark_hex.to_ascii_lowercase();

    let mut named_buckets: BTreeMap<String, AcctCounter> = BTreeMap::new();
    let mut legacy_buckets: BTreeMap<String, AcctCounter> = BTreeMap::new();
    let mut rule_counters: BTreeMap<String, AcctCounter> = BTreeMap::new();
    let mut dev_counters: BTreeMap<String, AcctCounter> = BTreeMap::new();

    let mut found_named = false;
    let mut cur_counter: Option<(CounterKind, String)> = None;
    let mut cur_chain = String::new();

    for raw_line in nft_output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        // Continue multi-line named counter block
        if let Some((kind, ref name)) = cur_counter {
            let (pk, by) = extract_packets_bytes(&tokens);
            let target_map = match kind {
                CounterKind::Bucket => &mut named_buckets,
                CounterKind::Rule => &mut rule_counters,
                CounterKind::Device => &mut dev_counters,
            };
            if pk > 0 || by > 0 || trimmed.contains('}') {
                let entry = target_map.entry(name.clone()).or_default();
                entry.packets = entry.packets.saturating_add(pk);
                entry.bytes = entry.bytes.saturating_add(by);
            }
            if trimmed.contains('}') {
                cur_counter = None;
            }
            continue;
        }

        // Start named counter block: `counter <name> { ...`
        if tokens[0] == "counter" && tokens.len() >= 2 {
            let cname = tokens[1];
            let matched = if let Some(b) = cnt_to_bucket.get(cname) {
                found_named = true;
                Some((CounterKind::Bucket, b.clone()))
            } else if let Some(r) = cnt_to_rule.get(cname) {
                Some((CounterKind::Rule, r.clone()))
            } else {
                cnt_to_dev
                    .get(cname)
                    .map(|d| (CounterKind::Device, d.clone()))
            };

            if let Some((kind, target_name)) = matched {
                let (pk, by) = extract_packets_bytes(&tokens[2..]);
                let target_map = match kind {
                    CounterKind::Bucket => &mut named_buckets,
                    CounterKind::Rule => &mut rule_counters,
                    CounterKind::Device => &mut dev_counters,
                };
                let entry = target_map.entry(target_name.clone()).or_default();
                entry.packets = entry.packets.saturating_add(pk);
                entry.bytes = entry.bytes.saturating_add(by);
                if !trimmed.contains('}') {
                    cur_counter = Some((kind, target_name));
                }
                continue;
            }
        }

        // Legacy fallback: inline chain rule counters
        if tokens[0] == "chain" && tokens.len() >= 2 {
            cur_chain = tokens[1].to_string();
            continue;
        }
        if !cur_chain.is_empty() && trimmed == "}" {
            cur_chain.clear();
            continue;
        }
        if !cur_chain.is_empty() && trimmed.contains("counter packets") {
            let (pk, by) = extract_packets_bytes(&tokens);
            let low = trimmed.to_ascii_lowercase();
            let bkt = if let Some(b) = chain_to_bucket.get(&cur_chain) {
                Some(b.clone())
            } else if cur_chain == "prerouting" && low.contains(&direct_mark_low) {
                Some("direct".to_string())
            } else if cur_chain == "restore_marks" {
                if low.contains(&format!("| {direct_mark_low}")) {
                    Some("direct".to_string())
                } else {
                    mark_to_bucket
                        .iter()
                        .find(|(mk, _)| low.contains(&format!("| {mk}")))
                        .map(|(_, b)| b.clone())
                }
            } else {
                None
            };

            if let Some(b) = bkt {
                let entry = legacy_buckets.entry(b).or_default();
                entry.packets = entry.packets.saturating_add(pk);
                entry.bytes = entry.bytes.saturating_add(by);
            }
        }
    }

    ParsedNftCounters {
        buckets: if found_named {
            named_buckets
        } else {
            legacy_buckets
        },
        rules: rule_counters,
        devices: dev_counters,
    }
}

/// Read combined traffic statistics from `${STATE_DIR}/conntrack_acct.json` and live
/// `nft list counters table inet opensplit` (with legacy inline chain counter fallback),
/// taking `max(nft, ct)` per bucket using 64-bit safe `u64` arithmetic.
pub fn read_traffic_stats(env: &AppEnv, cfg: &OpenSplitConfig) -> TrafficStats {
    let mut stats = TrafficStats {
        rules_count: cfg.enabled_rules_count as u64,
        bypass_devices_count: cfg.enabled_bypass_devices_count as u64,
        ..Default::default()
    };

    let parsed_nft = fetch_nft_counter_output(env)
        .map(|out| parse_nft_counters(cfg, &out))
        .unwrap_or_default();

    let ct_totals = load_conntrack_acct_state(&env.state_path(CONNMARK_ACCT_FILE))
        .map(|s| s.totals)
        .unwrap_or_default();

    let nft_dir = parsed_nft.buckets.get("direct").cloned().unwrap_or_default();
    let ct_dir = ct_totals.get("direct").cloned().unwrap_or_default();
    stats.direct_packets = nft_dir.packets.max(ct_dir.packets);
    stats.direct_bytes = nft_dir.bytes.max(ct_dir.bytes);

    for gw_id in &cfg.enabled_gateway_ids {
        let nft_gw = parsed_nft.buckets.get(gw_id).cloned().unwrap_or_default();
        let ct_gw = ct_totals.get(gw_id).cloned().unwrap_or_default();
        stats
            .gateway_packets
            .insert(gw_id.clone(), nft_gw.packets.max(ct_gw.packets));
        stats
            .gateway_bytes
            .insert(gw_id.clone(), nft_gw.bytes.max(ct_gw.bytes));
    }

    for (rule_id, cnt) in parsed_nft.rules {
        stats.rule_packets.insert(rule_id.clone(), cnt.packets);
        stats.rule_bytes.insert(rule_id, cnt.bytes);
    }

    for (dev_id, cnt) in parsed_nft.devices {
        stats.device_packets.insert(dev_id.clone(), cnt.packets);
        stats.device_bytes.insert(dev_id, cnt.bytes);
    }

    stats
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::config::{GwStatus, write_gw_status};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "opensplit_nft_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup_fixture_env(label: &str, opensplit_fixture: &str) -> (PathBuf, AppEnv, OpenSplitConfig) {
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
        fs::copy(fixture_dir.join(opensplit_fixture), uci_dir.join("opensplit")).unwrap();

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
            "OPENSPLIT_GEO_DIR".to_string(),
            geo_dir.to_string_lossy().into_owned(),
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
    fn generates_golden_ruleset_invariants_dedicated() {
        let (tmp, env, cfg) = setup_fixture_env("golden", "opensplit_dedicated");
        fs::write(env.geo_path("geoip_cn.v4"), "1.0.1.0/24\n114.114.114.0/24\n").unwrap();
        fs::write(env.geo_path("geoip_cn.v6"), "2400:3200::/32\n").unwrap();

        let pds = vec!["240e:3b4:1234:5600::/64".to_string()];
        let nft = generate_ruleset(&env, &cfg, &pds).unwrap();

        // Isolation invariants
        assert!(nft.contains("table inet opensplit"));
        assert!(nft.contains("flush table inet opensplit"));
        assert!(!nft.contains("table inet fw4"));
        assert!(!nft.contains("flowtable ft"));
        assert!(!nft.contains("flush ruleset"));

        // Persistent named counters
        assert!(nft.contains("counter cnt_direct { }"));
        assert!(nft.contains("counter cnt_gw_main { }"));
        assert!(nft.contains("counter cnt_gw_backup { }"));
        assert!(nft.contains("counter cnt_rule_cn_direct { }"));
        assert!(nft.contains("counter cnt_dev_nas_direct { }"));

        // Constant-RHS marks & separate ct mark / meta mark statements
        assert!(nft.contains("ct state != invalid ct mark set (ct mark & 0xff00ffff) | 0x00fe0000"));
        assert!(nft.contains(
            "meta nfproto ipv4 ct state != invalid ct mark set (ct mark & 0xff00ffff) | 0x00010000"
        ));
        assert!(nft.contains(
            "meta nfproto ipv4 meta mark set (meta mark & 0xff00ffff) | 0x00010000 counter name \"cnt_gw_main\" accept"
        ));
        assert!(!nft.contains("| ct mark"));
        assert!(!nft.contains("| (ct mark"));

        // restore_marks constant RHS
        assert!(nft.contains(
            "meta nfproto ipv4 ct mark & 0x00ff0000 == 0x00010000 meta mark set (meta mark & 0xff00ffff) | 0x00010000 counter name \"cnt_gw_main\" accept"
        ));

        // GeoSite flags timeout ONLY (NO flags interval!)
        let gs_start = nft.find("set geosite_cn_v4 {").unwrap();
        let gs_end = nft[gs_start..].find('}').unwrap() + gs_start;
        let gs_block = &nft[gs_start..gs_end];
        assert!(gs_block.contains("flags timeout"));
        assert!(gs_block.contains("timeout 6h"));
        assert!(gs_block.contains("gc-interval 5m"));
        assert!(!gs_block.contains("flags interval"));

        // GeoIP flags interval + auto-merge + elements
        assert!(nft.contains("1.0.1.0/24, 114.114.114.0/24"));
        assert!(nft.contains("2400:3200::/32"));

        // LAN IPv6 PD in local_v6
        assert!(nft.contains("240e:3b4:1234:5600::/64"));

        // bypass_devices BEFORE restore_marks in prerouting
        let pre_pos = nft.find("chain prerouting {").unwrap();
        let pos_bypass = nft[pre_pos..].find("jump bypass_devices").unwrap();
        let pos_restore = nft[pre_pos..].find("jump restore_marks").unwrap();
        assert!(pos_bypass < pos_restore);

        // Per-device IPv6 suffix match
        assert!(nft.contains("ip6 saddr & ::ffff:ffff:ffff:ffff == ::1234:5678:9abc:def0"));

        // Single-arm output chain nd-redirect drop
        assert!(nft.contains("oifname @single_arm_ifaces icmpv6 type nd-redirect counter drop"));

        // When default_policy is direct, Fake-IP fallback rule appears before default policy
        let mut direct_cfg = cfg.clone();
        direct_cfg.global.default_policy = "direct".to_string();
        let nft_direct = generate_ruleset(&env, &direct_cfg, &pds).unwrap();
        let fakeip_pos = nft_direct
            .find("ip daddr 198.18.0.0/15 jump mark_gw_main")
            .expect("fakeip fallback");
        let def_pos = nft_direct.find("# 8. Default policy (direct)").unwrap();
        assert!(fakeip_pos < def_pos);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn generates_failover_and_local_v6_transactions_and_dry_run_apply() {
        let (tmp, mut env, cfg) = setup_fixture_env("failover_tx", "opensplit_dedicated");
        env.dry_run = true;

        // Mark gw_main v4 down (falls back to gw_backup) and gw_backup v4 down (falls back to direct)
        write_gw_status(&env, "gw_main", IpFamily::V4, GwStatus::Down).unwrap();
        write_gw_status(&env, "gw_backup", IpFamily::V4, GwStatus::Down).unwrap();

        let fo_tx = generate_failover_ruleset(&env, &cfg);
        assert!(fo_tx.contains("flush chain inet opensplit mark_gw_main"));
        assert!(fo_tx.contains("flush chain inet opensplit mark_gw_backup"));
        assert!(fo_tx.contains("flush chain inet opensplit restore_marks"));
        // Must NOT touch GeoIP / GeoSite sets or flush table
        assert!(!fo_tx.contains("flush table"));
        assert!(!fo_tx.contains("geoip_"));
        assert!(!fo_tx.contains("geosite_"));

        // gw_main v4 chain falls back to action_direct because gw_backup is also down
        assert!(fo_tx.contains("add rule inet opensplit mark_gw_main meta nfproto ipv4 jump action_direct"));
        // gw_main v6 is still up -> keeps 0x00010000
        assert!(fo_tx.contains(
            "add rule inet opensplit mark_gw_main meta nfproto ipv6 ct state != invalid ct mark set (ct mark & 0xff00ffff) | 0x00010000"
        ));
        // restore_marks rewrites gw_main v4 ct mark to direct_mark
        assert!(fo_tx.contains(
            "add rule inet opensplit restore_marks meta nfproto ipv4 ct mark & 0x00ff0000 == 0x00010000 ct mark set (ct mark & 0xff00ffff) | 0x00fe0000 counter name \"cnt_direct\" accept"
        ));

        apply_ruleset(&env, &cfg, &["240e:1:2:3::/64".to_string()]).unwrap();
        assert!(env.state_path("opensplit.nft").is_file());

        apply_failover(&env, &cfg).unwrap();
        assert!(env.state_path("failover.nft").is_file());

        let v6_tx = generate_local_v6_ruleset(&["240e:99:88::/56".to_string()]);
        assert!(v6_tx.contains("flush set inet opensplit local_v6"));
        assert!(v6_tx.contains("240e:99:88::/56"));
        apply_local_v6_refresh(&env, &["240e:99:88::/56".to_string()]).unwrap();
        assert!(env.state_path("local_v6.nft").is_file());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn conntrack_64bit_accounting_seed_delta_expiry_reuse_and_nft_max() {
        let (tmp, env, cfg) = setup_fixture_env("acct", "opensplit_dedicated");
        let proc_net = env.sys_path("/proc/net");
        fs::create_dir_all(&proc_net).unwrap();
        let ct_path = proc_net.join("nf_conntrack");

        // Pre-existing flow before start MUST be baselined on seed
        fs::write(
            &ct_path,
            "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.99 dst=1.2.3.4 sport=40000 dport=443 packets=500 bytes=500000 src=1.2.3.4 dst=198.51.100.10 sport=443 dport=40000 packets=5000 bytes=7000000 [HW_OFFLOAD] mark=16646144 zone=0 use=2\n",
        )
        .unwrap();

        seed_conntrack_acct(&env, &cfg).unwrap();
        let st0 = read_traffic_stats(&env, &cfg);
        assert_eq!(st0.direct_bytes, 0);
        assert_eq!(st0.direct_packets, 0);

        // Poll 1: pre-existing flow +1000 bytes (+3 pkts), new >4GiB direct flow, new gw_main flow, unmarked Leg 2 ignored
        fs::write(
            &ct_path,
            concat!(
                "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.99 dst=1.2.3.4 sport=40000 dport=443 packets=501 bytes=500100 src=1.2.3.4 dst=198.51.100.10 sport=443 dport=40000 packets=5002 bytes=7000900 [HW_OFFLOAD] mark=16646144 zone=0 use=2\n",
                "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.50 dst=114.114.114.114 sport=54321 dport=443 packets=100000 bytes=6000000 src=114.114.114.114 dst=198.51.100.10 sport=443 dport=54321 packets=3500000 bytes=5000000000 [HW_OFFLOAD] mark=16646400 zone=0 use=2\n",
                "ipv4 2 tcp 6 431990 ESTABLISHED src=192.168.1.50 dst=8.8.8.8 sport=55000 dport=443 packets=1000 bytes=100000 src=8.8.8.8 dst=192.168.1.50 sport=443 dport=55000 packets=20000 bytes=29900000 [HW_OFFLOAD] mark=65536 zone=0 use=2\n",
                "ipv4 2 tcp 6 431990 ESTABLISHED src=10.10.10.2 dst=203.0.113.5 sport=41234 dport=443 packets=20000 bytes=30000000 src=203.0.113.5 dst=198.51.100.10 sport=443 dport=41234 packets=20000 bytes=30000000 [HW_OFFLOAD] mark=0 zone=0 use=2\n"
            ),
        )
        .unwrap();

        poll_conntrack_acct(&env, &cfg).unwrap();
        let st1 = read_traffic_stats(&env, &cfg);
        assert_eq!(st1.direct_bytes, 5_006_001_000);
        assert_eq!(st1.direct_packets, 3_600_003);
        assert_eq!(st1.gateway_bytes.get("gw_main"), Some(&30_000_000));
        assert_eq!(st1.gateway_packets.get("gw_main"), Some(&21_000));

        // Poll 2: direct flows expire -> totals do not drop; gw_main grows by +1000 pkts / +1_000_000 bytes
        fs::write(
            &ct_path,
            "ipv4 2 tcp 6 431990 ESTABLISHED src=192.168.1.50 dst=8.8.8.8 sport=55000 dport=443 packets=1200 bytes=200000 src=8.8.8.8 dst=192.168.1.50 sport=443 dport=55000 packets=20800 bytes=30800000 [HW_OFFLOAD] mark=65536 zone=0 use=2\n",
        )
        .unwrap();
        poll_conntrack_acct(&env, &cfg).unwrap();
        let st2 = read_traffic_stats(&env, &cfg);
        assert_eq!(st2.direct_bytes, 5_006_001_000);
        assert_eq!(st2.gateway_bytes.get("gw_main"), Some(&31_000_000));
        assert_eq!(st2.gateway_packets.get("gw_main"), Some(&22_000));

        // Poll 3: 5-tuple reused with lower counters -> full new counters added
        fs::write(
            &ct_path,
            "ipv4 2 tcp 6 431990 ESTABLISHED src=192.168.1.50 dst=8.8.8.8 sport=55000 dport=443 packets=10 bytes=1000 src=8.8.8.8 dst=192.168.1.50 sport=443 dport=55000 packets=20 bytes=4000 [HW_OFFLOAD] mark=65536 zone=0 use=2\n",
        )
        .unwrap();
        poll_conntrack_acct(&env, &cfg).unwrap();
        let st3 = read_traffic_stats(&env, &cfg);
        assert_eq!(st3.gateway_bytes.get("gw_main"), Some(&31_005_000));
        assert_eq!(st3.gateway_packets.get("gw_main"), Some(&22_030));

        // Test legacy inline nft counter parser
        let legacy = "\
table inet opensplit {
    chain action_direct {
        ct mark set (ct mark & 0xff00ffff) | 0x00fe0000 counter packets 10 bytes 600 accept
    }
    chain mark_gw_main {
        meta nfproto ipv4 meta mark set (meta mark & 0xff00ffff) | 0x00010000 counter packets 5 bytes 300 accept
    }
    chain restore_marks {
        meta nfproto ipv4 ct mark & 0x00ff0000 == 0x00010000 meta mark set (meta mark & 0xff00ffff) | 0x00010000 counter packets 95 bytes 99700 accept
    }
    chain prerouting {
        ct mark & 0x00ff0000 == 0x00fe0000 counter packets 190 bytes 199400 accept
    }
}";
        let parsed_leg = parse_nft_counters(&cfg, legacy);
        assert_eq!(parsed_leg.buckets.get("direct").unwrap().packets, 200);
        assert_eq!(parsed_leg.buckets.get("direct").unwrap().bytes, 200_000);
        assert_eq!(parsed_leg.buckets.get("gw_main").unwrap().packets, 100);
        assert_eq!(parsed_leg.buckets.get("gw_main").unwrap().bytes, 100_000);

        // Named counter parser including rule & device counters
        let named = "\
table inet opensplit {
    counter cnt_direct {
        packets 12 bytes 720
    }
    counter cnt_gw_main {
        packets 400 bytes 480000
    }
    counter cnt_rule_cn_direct { packets 50 bytes 12345 }
    counter cnt_dev_nas_direct { packets 25 bytes 5000 }
}";
        let parsed_named = parse_nft_counters(&cfg, named);
        assert_eq!(parsed_named.buckets.get("direct").unwrap().bytes, 720);
        assert_eq!(parsed_named.buckets.get("gw_main").unwrap().bytes, 480_000);
        assert_eq!(parsed_named.rules.get("cn_direct").unwrap().bytes, 12345);
        assert_eq!(parsed_named.devices.get("nas_direct").unwrap().bytes, 5000);

        clear_conntrack_acct(&env);
        assert!(!env.state_path(CONNMARK_ACCT_FILE).exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mock_nft_apply_table_exists_delete_and_read_stats_max_merge() {
        let (tmp, mut env, cfg) = setup_fixture_env("mock_nft", "opensplit_dedicated");
        let bin_dir = tmp.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let state_flag = tmp.join("table_loaded");
        let log_file = tmp.join("nft_calls.log");

        let mock_nft = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> \"{}\"\n\
             case \"$1\" in\n\
               -f)\n\
                 if [ \"$2\" = \"-\" ]; then cat >/dev/null; fi\n\
                 touch \"{}\"\n\
                 exit 0\n\
                 ;;\n\
               list)\n\
                 if [ ! -f \"{}\" ]; then exit 1; fi\n\
                 if echo \"$*\" | grep -q 'counters'; then\n\
                   echo 'table inet opensplit {{'\n\
                   echo '  counter cnt_direct {{ packets 5000000 bytes 9000000000 }}'\n\
                   echo '  counter cnt_gw_main {{ packets 10 bytes 1000 }}'\n\
                   echo '}}'\n\
                 fi\n\
                 exit 0\n\
                 ;;\n\
               delete)\n\
                 rm -f \"{}\"\n\
                 exit 0\n\
                 ;;\n\
             esac\n\
             exit 0\n",
            log_file.to_string_lossy().replace('\\', "/"),
            state_flag.to_string_lossy().replace('\\', "/"),
            state_flag.to_string_lossy().replace('\\', "/"),
            state_flag.to_string_lossy().replace('\\', "/"),
        );

        let nft_path = bin_dir.join("nft");
        fs::write(&nft_path, mock_nft).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&nft_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        env.bin_path = Some(bin_dir);

        assert!(!table_exists(&env));
        apply_ruleset(&env, &cfg, &[]).unwrap();
        assert!(table_exists(&env));

        apply_failover(&env, &cfg).unwrap();
        apply_local_v6_refresh(&env, &["240e:1:2:3::/64".to_string()]).unwrap();

        // Seed conntrack with smaller direct and larger gw_main to verify max(nft, ct) per bucket
        let proc_net = env.sys_path("/proc/net");
        fs::create_dir_all(&proc_net).unwrap();
        let ct_path = proc_net.join("nf_conntrack");
        fs::write(&ct_path, "").unwrap();
        seed_conntrack_acct(&env, &cfg).unwrap();
        fs::write(
            &ct_path,
            "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.50 dst=8.8.8.8 sport=1000 dport=443 packets=200 bytes=50000 src=8.8.8.8 dst=10.10.10.1 sport=443 dport=1000 packets=200 bytes=50000 mark=65536 use=2\n",
        )
        .unwrap();
        poll_conntrack_acct(&env, &cfg).unwrap();

        let stats = read_traffic_stats(&env, &cfg);
        assert_eq!(stats.direct_packets, 5_000_000);
        assert_eq!(stats.direct_bytes, 9_000_000_000);
        assert_eq!(stats.gateway_packets.get("gw_main"), Some(&400));
        assert_eq!(stats.gateway_bytes.get("gw_main"), Some(&100_000));

        delete_table(&env).unwrap();
        assert!(!table_exists(&env));

        let _ = fs::remove_dir_all(&tmp);
    }
}
