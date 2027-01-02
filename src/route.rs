use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::Ipv6Addr;

use crate::config::{
    GatewayConfig, GwStatus, IpFamily, OpenSplitConfig, parse_valid_manual_rt_table,
    read_auto_v6_cache, read_gw_status, resolve_bridge_master, resolve_effective_gateway,
    resolve_iface_dev, write_gw_status,
};
use crate::env::{AppEnv, atomic_write, ensure_dir};
use crate::error::{OpenSplitError, Result};
use crate::log;
use crate::net::{
    IPV6_IID_MASK, Ipv6Cidr, dns_server_extract_ip, dns_server_family, ipv6_scope_rank,
    is_ipv6_link_local, is_ipv6_link_local_str, is_nonzero_mac, is_valid_gw_id, is_valid_iface,
    is_valid_ipv4, is_valid_ipv6, is_valid_mac, normalize_mac, parse_strict_ipv6,
};
use crate::platform;
use crate::types::{
    NeighborDevice, NeighborsReport, ResolveGwV6Report, RuntimeGatewayState, RuntimeState,
};
use crate::uci::UciPackage;

const RUNTIME_JSON_FILE: &str = "runtime.json";

/// Resolve a gateway IPv6 next-hop from its IPv4 address (and optional iface/mac).
/// Preference: link-local (with dev) > ULA > global, then neighbor state & router flag.
pub fn resolve_gateway_v6(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    ipv4: &str,
    iface: Option<&str>,
    mac: Option<&str>,
    no_probe: bool,
) -> ResolveGwV6Report {
    resolve_gateway_v6_with_net_uci(env, &cfg.network_uci, ipv4, iface, mac, no_probe)
}

fn resolve_gateway_v6_with_net_uci(
    env: &AppEnv,
    network_uci: &UciPackage,
    ipv4: &str,
    iface: Option<&str>,
    mac: Option<&str>,
    no_probe: bool,
) -> ResolveGwV6Report {
    if ipv4.is_empty() || !is_valid_ipv4(ipv4) {
        return ResolveGwV6Report {
            ok: false,
            ipv4: ipv4.to_string(),
            error: Some("Invalid or missing IPv4 address".to_string()),
            ..Default::default()
        };
    }

    let mut resolved_dev = String::new();
    if let Some(raw_if) = iface.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(dev) = resolve_iface_dev(env, network_uci, raw_if)
            && is_valid_iface(&dev)
        {
            resolved_dev = resolve_bridge_master(env, &dev).unwrap_or(dev);
        } else {
            return ResolveGwV6Report {
                ok: false,
                ipv4: ipv4.to_string(),
                error: Some("Invalid interface name".to_string()),
                ..Default::default()
            };
        }
    }

    let mut resolved_mac = String::new();
    if let Some(raw_mac) = mac.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(norm) = normalize_mac(raw_mac)
            && is_nonzero_mac(&norm)
        {
            resolved_mac = norm;
        } else {
            return ResolveGwV6Report {
                ok: false,
                ipv4: ipv4.to_string(),
                iface: resolved_dev,
                error: Some("Invalid MAC address".to_string()),
                ..Default::default()
            };
        }
    }

    // Step 1: Resolve MAC and egress device from IPv4 neighbor table / leases / ethers
    if resolved_mac.is_empty() || resolved_dev.is_empty() {
        let dev_hint = (!resolved_dev.is_empty()).then_some(resolved_dev.as_str());
        let mut v4_info = resolve_v4_neigh_info(env, ipv4, dev_hint);

        if v4_info.is_none() && !no_probe {
            if resolved_dev.is_empty()
                && let Some(rdev) = resolve_v4_route_dev(env, ipv4)
            {
                resolved_dev = rdev;
            }
            let probe_dev = (!resolved_dev.is_empty()).then_some(resolved_dev.as_str());
            probe_v4_neigh(env, ipv4, probe_dev);
            v4_info = resolve_v4_neigh_info(env, ipv4, probe_dev);
        }

        if let Some((found_mac, found_dev)) = v4_info {
            if resolved_mac.is_empty() && is_nonzero_mac(&found_mac) {
                resolved_mac = found_mac;
            }
            if resolved_dev.is_empty()
                && !found_dev.is_empty()
                && is_valid_iface(&found_dev)
            {
                resolved_dev = resolve_bridge_master(env, &found_dev).unwrap_or(found_dev);
            }
        }

        if resolved_dev.is_empty()
            && let Some(rdev) = resolve_v4_route_dev(env, ipv4)
        {
            resolved_dev = resolve_bridge_master(env, &rdev).unwrap_or(rdev);
        }
    }

    if resolved_mac.is_empty() {
        return ResolveGwV6Report {
            ok: false,
            ipv4: ipv4.to_string(),
            iface: resolved_dev,
            error: Some(format!(
                "Could not resolve MAC address for IPv4 {ipv4} from ARP/neighbor table"
            )),
            ..Default::default()
        };
    }

    // Step 2: Query IPv6 neighbor entries matching the gateway's MAC
    let dev_hint = (!resolved_dev.is_empty()).then_some(resolved_dev.as_str());
    let mut cands = list_v6_candidates_from_mac(env, &resolved_mac, dev_hint);
    if cands.is_empty() && !no_probe && !resolved_dev.is_empty() {
        probe_v6_neigh(env, &resolved_dev);
        cands = list_v6_candidates_from_mac(env, &resolved_mac, dev_hint);
    }

    if cands.is_empty() {
        return ResolveGwV6Report {
            ok: false,
            ipv4: ipv4.to_string(),
            iface: resolved_dev,
            mac: resolved_mac,
            error: Some(format!("No IPv6 neighbor found for IPv4 {ipv4}")),
            ..Default::default()
        };
    }

    let best = &cands[0];
    if resolved_dev.is_empty() && !best.dev.is_empty() && is_valid_iface(&best.dev) {
        resolved_dev = best.dev.clone();
    }
    let candidates = cands.iter().map(|c| c.ipv6.clone()).collect();

    ResolveGwV6Report {
        ok: true,
        ipv4: ipv4.to_string(),
        ipv6: best.ipv6.clone(),
        scope: best.scope.to_string(),
        iface: resolved_dev,
        mac: resolved_mac,
        candidates,
        error: None,
    }
}

/// Resolve `ipv6='auto'` gateways (and missing neighbor MACs) against live ARP/NDP tables
/// and `${STATE_DIR}/gw_auto_v6.<gw_id>`. Returns whether any `ipv6='auto'` gateway's
/// resolved IPv6 address changed.
pub fn load_gateway_auto_v6(
    env: &AppEnv,
    cfg: &mut OpenSplitConfig,
    force_probe: bool,
) -> Result<bool> {
    let mut any_changed = false;
    let no_probe = !force_probe;

    let network_uci = cfg.network_uci.clone();
    let opensplit_uci = cfg.opensplit_uci.clone();
    let lan_devs = cfg.global.lan_devs.clone();

    for gw in &mut cfg.gateways {
        if gw.ipv6_auto {
            let prev_ipv6 = gw.ipv6.clone();

            if gw.ipv4.is_empty() && gw.mac.is_empty() {
                log::warn(&format!(
                    "Gateway {} has ipv6='auto' without a valid ipv4 or mac; disabling IPv6 for {}",
                    gw.id, gw.id
                ));
            } else if !gw.ipv4.is_empty() {
                let iface_opt = (!gw.iface_dev.is_empty()).then_some(gw.iface_dev.as_str());
                let mac_opt = (!gw.mac.is_empty()).then_some(gw.mac.as_str());
                let report = resolve_gateway_v6_with_net_uci(
                    env,
                    &network_uci,
                    &gw.ipv4,
                    iface_opt,
                    mac_opt,
                    no_probe,
                );

                if report.ok {
                    gw.ipv6 = report.ipv6.clone();
                    if gw.iface_dev.is_empty()
                        && !report.iface.is_empty()
                        && is_valid_iface(&report.iface)
                    {
                        gw.iface_dev = report.iface.clone();
                    }
                    if gw.mac.is_empty()
                        && !report.mac.is_empty()
                        && is_valid_mac(&report.mac)
                    {
                        gw.mac = report.mac.clone();
                    }
                    write_auto_v6_cache(
                        env,
                        &gw.id,
                        &gw.ipv4,
                        &gw.cfg_dev,
                        &gw.ipv6,
                        &gw.iface_dev,
                        &gw.mac,
                        &report.scope,
                    )?;
                    log::debug(&format!(
                        "Gateway {} auto-resolved IPv6 '{}' (scope={}, dev={}, mac={}) from IPv4 '{}'",
                        gw.id,
                        gw.ipv6,
                        if report.scope.is_empty() {
                            "unknown"
                        } else {
                            report.scope.as_str()
                        },
                        if gw.iface_dev.is_empty() {
                            "none"
                        } else {
                            gw.iface_dev.as_str()
                        },
                        if gw.mac.is_empty() {
                            "none"
                        } else {
                            gw.mac.as_str()
                        },
                        gw.ipv4
                    ));
                } else if let Some(cached) =
                    read_auto_v6_cache(env, &gw.id, &gw.ipv4, &gw.cfg_dev)
                {
                    gw.ipv6 = cached.ipv6;
                    if gw.iface_dev.is_empty()
                        && !cached.dev.is_empty()
                        && is_valid_iface(&cached.dev)
                    {
                        gw.iface_dev = cached.dev;
                    }
                    if gw.mac.is_empty()
                        && !cached.mac.is_empty()
                        && is_valid_mac(&cached.mac)
                    {
                        gw.mac = cached.mac;
                    }
                    log::debug(&format!(
                        "Gateway {} reusing cached auto-resolved IPv6 '{}' for IPv4 '{}'",
                        gw.id, gw.ipv6, gw.ipv4
                    ));
                } else {
                    log::warn(&format!(
                        "Gateway {} has ipv6='auto' but could not resolve IPv6 from ipv4 '{}' (will retry on reload/hotplug/watchdog)",
                        gw.id, gw.ipv4
                    ));
                }
            } else {
                // ipv4 empty, mac present: query IPv6 candidates directly by MAC
                let iface_opt = (!gw.iface_dev.is_empty()).then_some(gw.iface_dev.as_str());
                let mut cands = list_v6_candidates_from_mac(env, &gw.mac, iface_opt);
                if cands.is_empty() && !no_probe && !gw.iface_dev.is_empty() {
                    probe_v6_neigh(env, &gw.iface_dev);
                    cands = list_v6_candidates_from_mac(env, &gw.mac, iface_opt);
                }
                if let Some(best) = cands.first() {
                    gw.ipv6 = best.ipv6.clone();
                    if gw.iface_dev.is_empty()
                        && !best.dev.is_empty()
                        && is_valid_iface(&best.dev)
                    {
                        gw.iface_dev = best.dev.clone();
                    }
                    write_auto_v6_cache(
                        env,
                        &gw.id,
                        &gw.ipv4,
                        &gw.cfg_dev,
                        &gw.ipv6,
                        &gw.iface_dev,
                        &gw.mac,
                        best.scope,
                    )?;
                }
            }

            if !gw.ipv6.is_empty()
                && is_ipv6_link_local_str(&gw.ipv6)
                && gw.iface_dev.is_empty()
            {
                log::error(&format!(
                    "Gateway {} uses link-local IPv6 ({}) without a valid iface; disabling IPv6 for {}",
                    gw.id, gw.ipv6, gw.id
                ));
                gw.ipv6.clear();
            }

            if gw.ipv6 != prev_ipv6 {
                any_changed = true;
            }
        }

        // Resolve MAC from neighbor table if still empty
        if gw.mac.is_empty() {
            let dev_opt = (!gw.iface_dev.is_empty()).then_some(gw.iface_dev.as_str());
            if !gw.ipv4.is_empty()
                && let Some(mac) = resolve_gw_mac_from_neigh(env, &gw.ipv4, IpFamily::V4, dev_opt)
            {
                gw.mac = mac;
            }
            if gw.mac.is_empty()
                && !gw.ipv6.is_empty()
                && let Some(mac) = resolve_gw_mac_from_neigh(env, &gw.ipv6, IpFamily::V6, dev_opt)
            {
                gw.mac = mac;
            }
        }

        // Re-evaluate topology='auto' if iface_dev was discovered above
        let raw_topo = opensplit_uci.get_option_or(&gw.id, "topology", "auto");
        if raw_topo == "auto" && !gw.iface_dev.is_empty() {
            gw.topology = if lan_devs.contains(&gw.iface_dev) {
                "single-arm".to_string()
            } else {
                "dedicated".to_string()
            };
        }
    }

    // Recompute single_arm_devs from enabled gateways
    let mut single_arm_devs = Vec::new();
    for gw in cfg.enabled_gateways() {
        if gw.topology == "single-arm"
            && !gw.iface_dev.is_empty()
            && !single_arm_devs.contains(&gw.iface_dev)
        {
            single_arm_devs.push(gw.iface_dev.clone());
        }
    }
    cfg.single_arm_devs = single_arm_devs;

    Ok(any_changed)
}

/// Collect active global/delegated LAN IPv6 prefixes, normalized and deduplicated.
pub fn collect_lan_ipv6_pds(env: &AppEnv, cfg: &OpenSplitConfig) -> Vec<String> {
    let raw_lans = if cfg.global.lan_ifaces.is_empty() {
        vec!["br-lan".to_string()]
    } else {
        cfg.global.lan_ifaces.clone()
    };

    let mut candidates: Vec<String> = Vec::new();

    // 1. Query ubus network.interface.<iface> status (also query 'lan' when 'br-lan' configured)
    if platform::command_exists(env, "ubus") {
        let mut ubus_ifaces: Vec<String> = Vec::new();
        for lif in &raw_lans {
            if !ubus_ifaces.contains(lif) {
                ubus_ifaces.push(lif.clone());
            }
            if lif == "br-lan" && !ubus_ifaces.iter().any(|x| x == "lan") {
                ubus_ifaces.push("lan".to_string());
            }
        }

        for uif in ubus_ifaces {
            let path = format!("network.interface.{uif}");
            if let Ok(out) = platform::run_command_output(env, "ubus", &["call", &path, "status"])
                && out.status.success()
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
            {
                for key in ["ipv6-prefix-assignment", "ipv6-address"] {
                    if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
                        for entry in arr {
                            if let (Some(addr), Some(mask)) = (
                                entry.get("address").and_then(|v| v.as_str()),
                                entry.get("mask").and_then(|v| v.as_u64()),
                            ) {
                                candidates.push(format!("{addr}/{mask}"));
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Supplement/fallback via `ip -6 addr show dev <dev> scope global`
    if platform::command_exists(env, "ip") {
        for lif in &raw_lans {
            let Some(dev) = resolve_iface_dev(env, &cfg.network_uci, lif) else {
                continue;
            };
            if let Ok(out) = platform::run_command_output(
                env,
                "ip",
                &["-6", "addr", "show", "dev", &dev, "scope", "global"],
            ) && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let tokens: Vec<&str> = line.split_whitespace().collect();
                    if tokens.len() >= 2 && tokens[0] == "inet6" && tokens[1].contains('/') {
                        candidates.push(tokens[1].to_string());
                    }
                }
            }
        }
    }

    // 3. Normalize, filter reserved/link-local/ULA/unspecified/loopback/multicast, and deduplicate
    let mut normalized = BTreeSet::new();
    for cand in candidates {
        let Some(cidr) = Ipv6Cidr::parse(&cand) else {
            continue;
        };
        if cidr.prefix == 0 {
            continue;
        }
        let net_ip = cidr.network_addr();
        if net_ip.is_unspecified()
            || net_ip.is_loopback()
            || net_ip.is_multicast()
            || is_ipv6_link_local(net_ip)
            || (net_ip.segments()[0] & 0xfe00) == 0xfc00
        {
            continue;
        }
        normalized.insert(cidr.to_string());
    }

    normalized.into_iter().collect()
}

/// Full policy routing setup for all enabled gateways (routes installed before rules).
pub fn route_setup_all(env: &AppEnv, cfg: &mut OpenSplitConfig) -> Result<()> {
    load_gateway_auto_v6(env, cfg, true)?;
    clean_rules(env);

    for gw in cfg.enabled_gateways() {
        if !gw.ipv4.is_empty() {
            let _ = install_gw_default_route(env, gw, IpFamily::V4);
            let _ = install_gw_probe_rule(env, gw, IpFamily::V4);
            if read_gw_status(env, &gw.id, IpFamily::V4) == GwStatus::Up {
                let _ = enable_gateway_family_rules(env, cfg, gw, IpFamily::V4, false);
            }
        }
        if !gw.ipv6.is_empty() {
            let _ = install_gw_default_route(env, gw, IpFamily::V6);
            let _ = install_gw_probe_rule(env, gw, IpFamily::V6);
            if read_gw_status(env, &gw.id, IpFamily::V6) == GwStatus::Up {
                let _ = enable_gateway_family_rules(env, cfg, gw, IpFamily::V6, false);
            }
        }
    }

    sync_fakeip_rule(env, cfg);
    write_runtime_state(env, cfg)?;
    Ok(())
}

/// Ensure external watchdog probe rules (`pref 800..=849`) exist for all enabled gateways.
pub fn route_ensure_probe_rules(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    for gw in cfg.enabled_gateways() {
        if !gw.ipv4.is_empty() {
            let _ = install_gw_probe_rule(env, gw, IpFamily::V4);
        }
        if !gw.ipv6.is_empty() {
            let _ = install_gw_probe_rule(env, gw, IpFamily::V6);
        }
    }
    Ok(())
}

/// Verify and recover gateway default routes; returns `true` if any `ipv6='auto'`
/// gateway resolved a new IPv6 address compared to `runtime.json`.
pub fn route_verify_routes(env: &AppEnv, cfg: &mut OpenSplitConfig) -> Result<bool> {
    let prev_runtime = read_runtime_state(env);
    load_gateway_auto_v6(env, cfg, true)?;

    let mut auto_v6_changed = false;
    for gw in cfg.enabled_gateways() {
        if !gw.ipv4.is_empty() {
            let _ = install_gw_default_route(env, gw, IpFamily::V4);
        }
        if !gw.ipv6.is_empty() {
            let _ = install_gw_default_route(env, gw, IpFamily::V6);
            if gw.ipv6_auto {
                let prev_v6 = prev_runtime
                    .as_ref()
                    .and_then(|rt| rt.gateways.get(&gw.id))
                    .map(|g| g.ipv6.as_str())
                    .unwrap_or("");
                if prev_v6 != gw.ipv6 {
                    log::info(&format!(
                        "Gateway '{}' auto-resolved IPv6 updated on route verify: '{}' -> '{}'",
                        gw.id,
                        if prev_v6.is_empty() { "none" } else { prev_v6 },
                        gw.ipv6
                    ));
                    let _ = install_gw_probe_rule(env, gw, IpFamily::V6);
                    if read_gw_status(env, &gw.id, IpFamily::V6) == GwStatus::Up {
                        let _ = enable_gateway_family_rules(env, cfg, gw, IpFamily::V6, false);
                    }
                    auto_v6_changed = true;
                }
            }
        }
    }

    if auto_v6_changed {
        write_runtime_state(env, cfg)?;
    }

    Ok(auto_v6_changed)
}

/// Apply routing changes for a single gateway/family failover or failback transition.
pub fn route_apply_failover(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    gw_id: &str,
    fam: IpFamily,
    status: GwStatus,
    effective_target: &str,
) -> Result<()> {
    if !is_valid_gw_id(gw_id) {
        return Err(OpenSplitError::Validation(format!(
            "Invalid gateway ID '{gw_id}'"
        )));
    }
    let Some(gw) = cfg.gateway(gw_id) else {
        return Err(OpenSplitError::Validation(format!(
            "Unknown gateway ID '{gw_id}'"
        )));
    };

    write_gw_status(env, gw_id, fam, status)?;

    let eff = if effective_target.trim().is_empty() {
        resolve_effective_gateway(env, cfg, gw_id, fam)
    } else {
        effective_target.trim().to_string()
    };

    match status {
        GwStatus::Down => {
            log::debug(&format!(
                "route_apply_failover: gateway={gw_id} family={} -> down (effective={eff})",
                fam.as_str()
            ));
            disable_gateway_family_rules(env, cfg, gw, fam);
        }
        GwStatus::Up => {
            log::debug(&format!(
                "route_apply_failover: gateway={gw_id} family={} -> up (effective={eff})",
                fam.as_str()
            ));
            let _ = enable_gateway_family_rules(env, cfg, gw, fam, true);
        }
    }

    Ok(())
}

/// Remove all OpenSplit `ip -4/-6 rule` entries in `800..=999` and flush routing tables
/// `200..=250` plus any tables referenced in `runtime.json` or `cfg.gateways`.
pub fn route_cleanup_all(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    clean_rules(env);

    let mut tables: BTreeSet<u32> = (200..=250).collect();
    for gw in &cfg.gateways {
        if gw.rt_table > 0 {
            tables.insert(gw.rt_table);
        }
    }
    if let Some(rt) = read_runtime_state(env) {
        for gw in rt.gateways.values() {
            if gw.rt_table > 0 {
                tables.insert(gw.rt_table);
            }
        }
    }
    // Also read legacy runtime.env if present during upgrades
    let legacy_renv = env.state_path("runtime.env");
    if let Ok(content) = fs::read_to_string(legacy_renv) {
        for line in content.lines() {
            if let Some((k, v)) = line.split_once('=')
                && k.ends_with("_RT_TABLE")
            {
                let trimmed = v.trim().trim_matches('"');
                if let Some(t) = parse_valid_manual_rt_table(trimmed) {
                    tables.insert(t);
                }
            }
        }
    }

    for t in tables {
        if is_forbidden_rt_table(t) {
            continue;
        }
        let t_str = t.to_string();
        let _ = run_ip_quiet(env, &["-4", "route", "flush", "table", &t_str]);
        let _ = run_ip_quiet(env, &["-6", "route", "flush", "table", &t_str]);
    }

    Ok(())
}

/// Aggregate active LAN neighbors from `dhcp.leases`, `ethers`, `ip -4 neigh`, and `ip -6 neigh`
/// for the `rpcd list_neighbors` endpoint.
pub fn list_neighbors(env: &AppEnv) -> NeighborsReport {
    let mut devices: Vec<NeighborDevice> = Vec::new();
    let mut mac_to_idx: HashMap<String, usize> = HashMap::new();

    let ensure_mac = |devices: &mut Vec<NeighborDevice>,
                      mac_to_idx: &mut HashMap<String, usize>,
                      mac: &str|
     -> usize {
        if let Some(&idx) = mac_to_idx.get(mac) {
            return idx;
        }
        let idx = devices.len();
        devices.push(NeighborDevice {
            mac: mac.to_string(),
            hostname: String::new(),
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            ipv6_suffixes: Vec::new(),
            iface: String::new(),
            state: String::new(),
        });
        mac_to_idx.insert(mac.to_string(), idx);
        idx
    };

    // 1. /tmp/dhcp.leases: <expiry> <mac> <ip> <hostname> <clientid>
    let leases_path = env.sys_path("/tmp/dhcp.leases");
    if let Ok(content) = fs::read_to_string(leases_path) {
        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let Some(mac) = normalize_mac(parts[1]).filter(|m| is_nonzero_mac(m)) else {
                continue;
            };
            let idx = ensure_mac(&mut devices, &mut mac_to_idx, &mac);
            if is_valid_ipv4(parts[2]) {
                push_unique(&mut devices[idx].ipv4, parts[2]);
            }
            let host = parts[3];
            if !host.is_empty() && host != "*" && devices[idx].hostname.is_empty() {
                devices[idx].hostname = host.to_string();
            }
            update_neighbor_state(&mut devices[idx].state, "DHCP");
        }
    }

    // 2. /etc/ethers: <mac> <hostname_or_ip>
    let ethers_path = env.sys_path("/etc/ethers");
    if let Ok(content) = fs::read_to_string(ethers_path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }
            let Some(mac) = normalize_mac(parts[0]).filter(|m| is_nonzero_mac(m)) else {
                continue;
            };
            let idx = ensure_mac(&mut devices, &mut mac_to_idx, &mac);
            let val = parts[1];
            if is_valid_ipv4(val) {
                push_unique(&mut devices[idx].ipv4, val);
            } else if !val.is_empty() && devices[idx].hostname.is_empty() {
                devices[idx].hostname = val.to_string();
            }
        }
    }

    // 3. `ip -4 neigh show` & `ip -6 neigh show`
    if platform::command_exists(env, "ip") {
        if let Ok(out4) = platform::run_command_output(env, "ip", &["-4", "neigh", "show"])
            && out4.status.success()
        {
            let text4 = String::from_utf8_lossy(&out4.stdout);
            for line in text4.lines() {
                if let Some(parsed) = parse_neigh_line(line) {
                    let idx = ensure_mac(&mut devices, &mut mac_to_idx, &parsed.mac);
                    if is_valid_ipv4(&parsed.ip) {
                        push_unique(&mut devices[idx].ipv4, &parsed.ip);
                    }
                    if !parsed.dev.is_empty()
                        && (devices[idx].iface.is_empty() || parsed.dev == "br-lan")
                    {
                        devices[idx].iface = parsed.dev;
                    }
                    update_neighbor_state(&mut devices[idx].state, &parsed.state);
                }
            }
        }

        if let Ok(out6) = platform::run_command_output(env, "ip", &["-6", "neigh", "show"])
            && out6.status.success()
        {
            let text6 = String::from_utf8_lossy(&out6.stdout);
            for line in text6.lines() {
                if let Some(parsed) = parse_neigh_line(line) {
                    let bare_ip = parsed.ip.split('%').next().unwrap_or("");
                    let Some(addr) = parse_strict_ipv6(bare_ip) else {
                        continue;
                    };
                    if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
                        continue;
                    }
                    let idx = ensure_mac(&mut devices, &mut mac_to_idx, &parsed.mac);
                    let norm_ip = addr.to_string();
                    push_unique(&mut devices[idx].ipv6, &norm_ip);
                    if let Some(suf) = extract_v6_suffix(addr) {
                        push_unique(&mut devices[idx].ipv6_suffixes, &suf);
                    }
                    if !parsed.dev.is_empty()
                        && (devices[idx].iface.is_empty() || parsed.dev == "br-lan")
                    {
                        devices[idx].iface = parsed.dev;
                    }
                    update_neighbor_state(&mut devices[idx].state, &parsed.state);
                }
            }
        }
    }

    NeighborsReport { devices }
}

/// Select the primary enabled IPv4 gateway responsible for Fake-IP (`198.18.0.0/15`) traffic.
/// Order: `default_policy` gateway > highest-priority domain/geosite gateway rule > first enabled IPv4 gateway.
pub fn find_primary_v4_gateway(cfg: &OpenSplitConfig) -> Option<String> {
    if cfg.global.default_policy != "direct"
        && let Some(gw) = cfg.gateway(&cfg.global.default_policy)
        && gw.enabled
        && !gw.ipv4.is_empty()
    {
        return Some(gw.id.clone());
    }

    for rule in &cfg.rules {
        if !rule.enabled || rule.action != "gateway" {
            continue;
        }
        if rule.geosite.is_empty() && rule.domain.is_empty() {
            continue;
        }
        if let Some(gw) = cfg.gateway(&rule.gateway)
            && gw.enabled
            && !gw.ipv4.is_empty()
        {
            return Some(gw.id.clone());
        }
    }

    cfg.enabled_gateways()
        .into_iter()
        .find(|gw| !gw.ipv4.is_empty())
        .map(|gw| gw.id.clone())
}

// ------------------------------------------------------------------------------
// Internal Neighbor & Probe Helpers
// ------------------------------------------------------------------------------

struct V6Candidate {
    score: u32,
    ipv6: String,
    dev: String,
    scope: &'static str,
}

struct ParsedNeighLine {
    ip: String,
    dev: String,
    mac: String,
    state: String,
}

fn state_rank(st: &str) -> u32 {
    match st {
        "REACHABLE" => 60,
        "PERMANENT" => 50,
        "DELAY" => 40,
        "PROBE" => 30,
        "STALE" => 20,
        _ => 10,
    }
}

fn neighbor_list_state_rank(st: &str) -> u32 {
    match st {
        "REACHABLE" => 6,
        "PERMANENT" => 5,
        "DELAY" => 4,
        "PROBE" => 3,
        "STALE" => 2,
        "DHCP" => 1,
        _ => 0,
    }
}

fn update_neighbor_state(cur: &mut String, candidate: &str) {
    if neighbor_list_state_rank(candidate) > neighbor_list_state_rank(cur) {
        *cur = candidate.to_string();
    }
}

fn parse_neigh_line(line: &str) -> Option<ParsedNeighLine> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 {
        return None;
    }
    let state = tokens[tokens.len() - 1];
    if matches!(state, "FAILED" | "INCOMPLETE" | "NONE") {
        return None;
    }
    let mut dev = String::new();
    let mut mac = String::new();
    let mut i = 1;
    while i < tokens.len() {
        if tokens[i] == "dev" && i + 1 < tokens.len() {
            dev = tokens[i + 1].to_string();
            i += 2;
            continue;
        }
        if tokens[i] == "lladdr" && i + 1 < tokens.len() {
            if let Some(norm) = normalize_mac(tokens[i + 1])
                && is_nonzero_mac(&norm)
            {
                mac = norm;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    if mac.is_empty() {
        return None;
    }
    Some(ParsedNeighLine {
        ip: tokens[0].to_string(),
        dev,
        mac,
        state: state.to_string(),
    })
}

fn resolve_v4_neigh_info(
    env: &AppEnv,
    ip: &str,
    pref_dev: Option<&str>,
) -> Option<(String, String)> {
    if ip.is_empty() {
        return None;
    }

    if platform::command_exists(env, "ip")
        && let Ok(out) = platform::run_command_output(env, "ip", &["-4", "neigh", "show", ip])
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut best: Option<(u32, String, String)> = None;
        for line in text.lines() {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.is_empty() || tokens[0] != ip {
                continue;
            }
            let Some(parsed) = parse_neigh_line(line) else {
                continue;
            };
            let mut score = state_rank(&parsed.state);
            if pref_dev.is_some_and(|pd| !pd.is_empty() && parsed.dev == pd) {
                score += 100;
            }
            if best.as_ref().is_none_or(|(bs, _, _)| score > *bs) {
                best = Some((score, parsed.mac, parsed.dev));
            }
        }
        if let Some((_, mac, dev)) = best {
            return Some((mac, dev));
        }
    }

    // Passive fallback: /tmp/dhcp.leases (<expiry> <mac> <ip> <host> ...)
    let leases_path = env.sys_path("/tmp/dhcp.leases");
    if let Ok(content) = fs::read_to_string(leases_path) {
        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3
                && parts[2] == ip
                && let Some(mac) = normalize_mac(parts[1])
                && is_nonzero_mac(&mac)
            {
                return Some((mac, String::new()));
            }
        }
    }

    // Passive fallback: /etc/ethers (<mac> <ip_or_host>)
    let ethers_path = env.sys_path("/etc/ethers");
    if let Ok(content) = fs::read_to_string(ethers_path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2
                && parts[1] == ip
                && let Some(mac) = normalize_mac(parts[0])
                && is_nonzero_mac(&mac)
            {
                return Some((mac, String::new()));
            }
        }
    }

    None
}

fn resolve_v4_route_dev(env: &AppEnv, ip: &str) -> Option<String> {
    if ip.is_empty() || !platform::command_exists(env, "ip") {
        return None;
    }
    let out = platform::run_command_output(env, "ip", &["-4", "route", "get", ip]).ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut has_via = false;
    let mut dev = String::new();
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "via" {
            has_via = true;
        } else if tokens[i] == "dev" && i + 1 < tokens.len() {
            dev = tokens[i + 1].to_string();
            i += 1;
        }
        i += 1;
    }
    if !has_via && !dev.is_empty() && dev != "lo" && is_valid_iface(&dev) {
        Some(dev)
    } else {
        None
    }
}

fn resolve_gw_mac_from_neigh(
    env: &AppEnv,
    ip: &str,
    fam: IpFamily,
    pref_dev: Option<&str>,
) -> Option<String> {
    if ip.is_empty() {
        return None;
    }
    match fam {
        IpFamily::V4 => resolve_v4_neigh_info(env, ip, pref_dev).map(|(mac, _)| mac),
        IpFamily::V6 => {
            if !platform::command_exists(env, "ip") {
                return None;
            }
            let target_ip = parse_strict_ipv6(ip)?;
            let out =
                platform::run_command_output(env, "ip", &["-6", "neigh", "show", ip]).ok()?;
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let mut best: Option<(u32, String)> = None;
            for line in text.lines() {
                let Some(parsed) = parse_neigh_line(line) else {
                    continue;
                };
                let bare = parsed.ip.split('%').next().unwrap_or("");
                let Some(cand_ip) = parse_strict_ipv6(bare) else {
                    continue;
                };
                if cand_ip != target_ip {
                    continue;
                }
                let mut score = state_rank(&parsed.state);
                if pref_dev.is_some_and(|pd| !pd.is_empty() && parsed.dev == pd) {
                    score += 100;
                }
                if best.as_ref().is_none_or(|(bs, _)| score > *bs) {
                    best = Some((score, parsed.mac));
                }
            }
            best.map(|(_, mac)| mac)
        }
    }
}

fn probe_v4_neigh(env: &AppEnv, ip: &str, dev: Option<&str>) {
    if env.dry_run || ip.is_empty() || !platform::command_exists(env, "ping") {
        return;
    }
    let out = match dev {
        Some(d) if !d.is_empty() => {
            platform::run_command_output(env, "ping", &["-4", "-c", "1", "-W", "1", "-I", d, ip])
        }
        _ => platform::run_command_output(env, "ping", &["-4", "-c", "1", "-W", "1", ip]),
    };
    if let Ok(res) = out {
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&res.stdout),
            String::from_utf8_lossy(&res.stderr)
        )
        .to_ascii_lowercase();
        if combined.contains("unrecognized")
            || combined.contains("invalid")
            || combined.contains("illegal")
            || combined.contains("usage:")
        {
            match dev {
                Some(d) if !d.is_empty() => {
                    let _ =
                        platform::run_command_output(env, "ping", &["-c", "1", "-W", "1", "-I", d, ip]);
                }
                _ => {
                    let _ = platform::run_command_output(env, "ping", &["-c", "1", "-W", "1", ip]);
                }
            }
        }
    }
}

fn probe_v6_neigh(env: &AppEnv, dev: &str) {
    if env.dry_run || dev.is_empty() {
        return;
    }
    if platform::command_exists(env, "ping") {
        if let Ok(res) = platform::run_command_output(
            env,
            "ping",
            &["-6", "-c", "1", "-W", "1", "-I", dev, "ff02::1"],
        ) {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&res.stdout),
                String::from_utf8_lossy(&res.stderr)
            )
            .to_ascii_lowercase();
            if (combined.contains("unrecognized")
                || combined.contains("invalid")
                || combined.contains("illegal")
                || combined.contains("usage:")
                || combined.contains("not found"))
                && platform::command_exists(env, "ping6")
            {
                let _ = platform::run_command_output(
                    env,
                    "ping6",
                    &["-c", "1", "-W", "1", "-I", dev, "ff02::1"],
                );
            }
        }
    } else if platform::command_exists(env, "ping6") {
        let _ =
            platform::run_command_output(env, "ping6", &["-c", "1", "-W", "1", "-I", dev, "ff02::1"]);
    }
}

fn list_v6_candidates_from_mac(
    env: &AppEnv,
    target_mac: &str,
    pref_dev: Option<&str>,
) -> Vec<V6Candidate> {
    let Some(norm_mac) = normalize_mac(target_mac) else {
        return Vec::new();
    };
    if !platform::command_exists(env, "ip") {
        return Vec::new();
    }
    let Ok(out) = platform::run_command_output(env, "ip", &["-6", "neigh", "show"]) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut best_by_ip: HashMap<String, V6Candidate> = HashMap::new();

    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        let state = tokens[tokens.len() - 1];
        if matches!(state, "FAILED" | "INCOMPLETE" | "NONE") {
            continue;
        }
        let bare_ip = tokens[0].split('%').next().unwrap_or("");
        let Some(addr) = parse_strict_ipv6(bare_ip) else {
            continue;
        };
        let Some((scope, base_score)) = ipv6_scope_rank(addr) else {
            continue;
        };

        let mut dev = String::new();
        let mut mac = String::new();
        let mut is_router = false;
        let mut i = 1;
        while i < tokens.len() {
            if tokens[i] == "dev" && i + 1 < tokens.len() {
                dev = tokens[i + 1].to_string();
                i += 2;
                continue;
            }
            if tokens[i] == "lladdr" && i + 1 < tokens.len() {
                if let Some(m) = normalize_mac(tokens[i + 1]) {
                    mac = m;
                }
                i += 2;
                continue;
            }
            if tokens[i] == "router" {
                is_router = true;
            }
            i += 1;
        }

        if mac != norm_mac {
            continue;
        }
        if let Some(pd) = pref_dev
            && !pd.is_empty()
            && !dev.is_empty()
            && dev != pd
        {
            continue;
        }

        let eff_dev = if !dev.is_empty() {
            dev
        } else {
            pref_dev.unwrap_or("").to_string()
        };

        if scope == "link-local" && eff_dev.is_empty() {
            continue;
        }

        let score = base_score + state_rank(state) + if is_router { 10 } else { 0 };
        let norm_ip = addr.to_string();
        if best_by_ip
            .get(&norm_ip)
            .is_none_or(|existing| score > existing.score)
        {
            best_by_ip.insert(
                norm_ip.clone(),
                V6Candidate {
                    score,
                    ipv6: norm_ip,
                    dev: eff_dev,
                    scope,
                },
            );
        }
    }

    let mut list: Vec<V6Candidate> = best_by_ip.into_values().collect();
    list.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.ipv6.cmp(&a.ipv6))
    });
    list
}

fn write_auto_v6_cache(
    env: &AppEnv,
    gw_id: &str,
    key_v4: &str,
    key_dev: &str,
    val_v6: &str,
    val_dev: &str,
    val_mac: &str,
    val_scope: &str,
) -> Result<()> {
    if val_v6.is_empty() {
        return Ok(());
    }
    let cache_path = env.state_path(&format!("gw_auto_v6.{gw_id}"));
    let payload = format!("{key_v4}|{key_dev}|{val_v6}|{val_dev}|{val_mac}|{val_scope}");
    if let Ok(existing) = fs::read_to_string(&cache_path)
        && existing.lines().next().map(str::trim_end) == Some(payload.as_str())
    {
        return Ok(());
    }
    ensure_dir(&env.state_dir)?;
    atomic_write(&cache_path, format!("{payload}\n").as_bytes())
}

// ------------------------------------------------------------------------------
// iproute2 Rule & Route Helpers
// ------------------------------------------------------------------------------

fn is_forbidden_rt_table(t: u32) -> bool {
    matches!(t, 0 | 253 | 254 | 255)
}

fn run_ip_quiet(env: &AppEnv, args: &[&str]) -> bool {
    if env.dry_run {
        log::debug(&format!("[dry-run] ip {}", args.join(" ")));
        return true;
    }
    platform::run_command_output(env, "ip", args)
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn install_gw_default_route(env: &AppEnv, gw: &GatewayConfig, fam: IpFamily) -> bool {
    if gw.rt_table == 0 || is_forbidden_rt_table(gw.rt_table) {
        return false;
    }
    let tab_str = gw.rt_table.to_string();

    match fam {
        IpFamily::V4 => {
            if gw.ipv4.is_empty() {
                return true;
            }
            if !gw.iface_dev.is_empty() {
                if !run_ip_quiet(
                    env,
                    &[
                        "-4",
                        "route",
                        "replace",
                        "default",
                        "via",
                        &gw.ipv4,
                        "dev",
                        &gw.iface_dev,
                        "table",
                        &tab_str,
                    ],
                ) && !run_ip_quiet(
                    env,
                    &[
                        "-4",
                        "route",
                        "replace",
                        "default",
                        "via",
                        &gw.ipv4,
                        "dev",
                        &gw.iface_dev,
                        "table",
                        &tab_str,
                        "onlink",
                    ],
                ) {
                    log::error(&format!(
                        "Failed to install IPv4 default route via {} dev {} table {}",
                        gw.ipv4, gw.iface_dev, gw.rt_table
                    ));
                    return false;
                }
            } else if !run_ip_quiet(
                env,
                &[
                    "-4",
                    "route",
                    "replace",
                    "default",
                    "via",
                    &gw.ipv4,
                    "table",
                    &tab_str,
                ],
            ) {
                log::error(&format!(
                    "Failed to install IPv4 default route via {} table {}",
                    gw.ipv4, gw.rt_table
                ));
                return false;
            }
            true
        }
        IpFamily::V6 => {
            if gw.ipv6.is_empty() {
                return true;
            }
            if !gw.iface_dev.is_empty() {
                if !run_ip_quiet(
                    env,
                    &[
                        "-6",
                        "route",
                        "replace",
                        "default",
                        "via",
                        &gw.ipv6,
                        "dev",
                        &gw.iface_dev,
                        "table",
                        &tab_str,
                    ],
                ) {
                    log::error(&format!(
                        "Failed to install IPv6 default route via {} dev {} table {}",
                        gw.ipv6, gw.iface_dev, gw.rt_table
                    ));
                    return false;
                }
            } else {
                if is_ipv6_link_local_str(&gw.ipv6) {
                    log::error(&format!(
                        "Cannot install link-local IPv6 route {} without dev for gateway {}",
                        gw.ipv6, gw.id
                    ));
                    return false;
                }
                if !run_ip_quiet(
                    env,
                    &[
                        "-6",
                        "route",
                        "replace",
                        "default",
                        "via",
                        &gw.ipv6,
                        "table",
                        &tab_str,
                    ],
                ) {
                    log::error(&format!(
                        "Failed to install IPv6 default route via {} table {}",
                        gw.ipv6, gw.rt_table
                    ));
                    return false;
                }
            }
            true
        }
    }
}

fn enable_gateway_family_rules(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    gw: &GatewayConfig,
    fam: IpFamily,
    update_fakeip: bool,
) -> bool {
    let gw_ip = match fam {
        IpFamily::V4 => &gw.ipv4,
        IpFamily::V6 => &gw.ipv6,
    };
    if gw_ip.is_empty() {
        return true;
    }

    if !install_gw_default_route(env, gw, fam) {
        return false;
    }

    let ip_flag = match fam {
        IpFamily::V4 => "-4",
        IpFamily::V6 => "-6",
    };
    let tab_str = gw.rt_table.to_string();
    let prio_str = gw.rule_prio.unwrap_or(950).to_string();
    let fw_spec = format!("{}/{}", gw.fwmark_hex, cfg.global.mark_mask_hex);

    let _ = run_ip_quiet(
        env,
        &[ip_flag, "rule", "del", "fwmark", &fw_spec, "lookup", &tab_str],
    );
    if !run_ip_quiet(
        env,
        &[
            ip_flag,
            "rule",
            "add",
            "fwmark",
            &fw_spec,
            "lookup",
            &tab_str,
            "pref",
            &prio_str,
        ],
    ) {
        log::error(&format!(
            "Failed to add ip {ip_flag} rule fwmark {fw_spec} lookup {tab_str} pref {prio_str}"
        ));
        return false;
    }

    install_gw_dns_rule(env, cfg, gw, fam);
    if update_fakeip && fam == IpFamily::V4 {
        sync_fakeip_rule(env, cfg);
    }
    true
}

fn disable_gateway_family_rules(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    gw: &GatewayConfig,
    fam: IpFamily,
) {
    let ip_flag = match fam {
        IpFamily::V4 => "-4",
        IpFamily::V6 => "-6",
    };
    let tab_str = gw.rt_table.to_string();
    let fw_spec = format!("{}/{}", gw.fwmark_hex, cfg.global.mark_mask_hex);

    let _ = run_ip_quiet(
        env,
        &[ip_flag, "rule", "del", "fwmark", &fw_spec, "lookup", &tab_str],
    );
    remove_gw_dns_rule(env, gw, fam);
    if fam == IpFamily::V4 {
        sync_fakeip_rule(env, cfg);
    }
}

fn extract_probe_ip(check_type: &str, target: &str, fam: IpFamily, gw_ip: &str) -> Option<String> {
    if check_type == "none" {
        return None;
    }
    if target.is_empty() {
        if check_type == "http" {
            return None;
        }
        return Some(gw_ip.to_string());
    }

    let mut host = target;
    if check_type == "http" {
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

fn install_gw_probe_rule(env: &AppEnv, gw: &GatewayConfig, fam: IpFamily) -> bool {
    let (gw_ip, target, ip_flag) = match fam {
        IpFamily::V4 => (&gw.ipv4, &gw.check_target_v4, "-4"),
        IpFamily::V6 => (&gw.ipv6, &gw.check_target_v6, "-6"),
    };
    if gw_ip.is_empty() {
        return true;
    }
    let Some(probe_ip) = extract_probe_ip(&gw.check_type, target, fam, gw_ip) else {
        return true;
    };
    if probe_ip == *gw_ip {
        return true;
    }

    let pref = (800 + gw.slot.saturating_sub(1)).min(849);
    let pref_str = pref.to_string();
    let tab_str = gw.rt_table.to_string();

    let _ = run_ip_quiet(
        env,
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
    if !run_ip_quiet(
        env,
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
    ) {
        log::warn(&format!(
            "Failed to install watchdog probe rule ({ip_flag} iif lo to {probe_ip} lookup {tab_str} pref {pref_str})"
        ));
        return false;
    }
    true
}

fn extract_external_dns_ip(gw: &GatewayConfig, fam: IpFamily) -> Option<String> {
    if gw.dns_server.is_empty() {
        return None;
    }
    let dev_opt = (!gw.iface_dev.is_empty()).then_some(gw.iface_dev.as_str());
    let dns_ip = dns_server_extract_ip(&gw.dns_server, dev_opt)?;
    let dns_fam = dns_server_family(&gw.dns_server, dev_opt)?;
    if dns_fam != fam.as_str() {
        return None;
    }
    if dns_ip.starts_with("127.") || matches!(dns_ip.as_str(), "0.0.0.0" | "::" | "::1") {
        return None;
    }

    match fam {
        IpFamily::V4 => {
            if gw.ipv4.is_empty() || dns_ip == gw.ipv4 {
                None
            } else {
                Some(dns_ip)
            }
        }
        IpFamily::V6 => {
            if gw.ipv6.is_empty() {
                return None;
            }
            if let (Some(a), Some(b)) = (parse_strict_ipv6(&dns_ip), parse_strict_ipv6(&gw.ipv6))
                && a == b
            {
                return None;
            }
            if dns_ip == gw.ipv6 {
                None
            } else {
                Some(dns_ip)
            }
        }
    }
}

fn install_gw_dns_rule(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    gw: &GatewayConfig,
    fam: IpFamily,
) {
    if !cfg.global.dns_split {
        return;
    }
    let Some(dns_ip) = extract_external_dns_ip(gw, fam) else {
        return;
    };
    let pref = (850 + gw.slot.saturating_sub(1)).min(898);
    let pref_str = pref.to_string();
    let tab_str = gw.rt_table.to_string();
    let ip_flag = match fam {
        IpFamily::V4 => "-4",
        IpFamily::V6 => "-6",
    };

    let _ = run_ip_quiet(
        env,
        &[
            ip_flag,
            "rule",
            "del",
            "iif",
            "lo",
            "to",
            &dns_ip,
            "lookup",
            &tab_str,
        ],
    );
    if !run_ip_quiet(
        env,
        &[
            ip_flag,
            "rule",
            "add",
            "iif",
            "lo",
            "to",
            &dns_ip,
            "lookup",
            &tab_str,
            "pref",
            &pref_str,
        ],
    ) {
        log::warn(&format!(
            "Failed to install external DNS rule ({ip_flag} iif lo to {dns_ip} lookup {tab_str} pref {pref_str})"
        ));
    }
}

fn remove_gw_dns_rule(env: &AppEnv, gw: &GatewayConfig, fam: IpFamily) {
    let Some(dns_ip) = extract_external_dns_ip(gw, fam) else {
        return;
    };
    let tab_str = gw.rt_table.to_string();
    let ip_flag = match fam {
        IpFamily::V4 => "-4",
        IpFamily::V6 => "-6",
    };
    let _ = run_ip_quiet(
        env,
        &[
            ip_flag,
            "rule",
            "del",
            "iif",
            "lo",
            "to",
            &dns_ip,
            "lookup",
            &tab_str,
        ],
    );
}

fn sync_fakeip_rule(env: &AppEnv, cfg: &OpenSplitConfig) {
    let _ = run_ip_quiet(env, &["-4", "rule", "del", "pref", "899"]);

    let Some(fgw) = find_primary_v4_gateway(cfg) else {
        return;
    };
    let eff_gw = resolve_effective_gateway(env, cfg, &fgw, IpFamily::V4);
    if eff_gw.is_empty() || eff_gw == "direct" {
        return;
    }
    let Some(gw) = cfg.gateway(&eff_gw) else {
        return;
    };
    if gw.rt_table == 0 {
        return;
    }
    let tab_str = gw.rt_table.to_string();
    if !run_ip_quiet(
        env,
        &[
            "-4",
            "rule",
            "add",
            "iif",
            "lo",
            "to",
            "198.18.0.0/15",
            "lookup",
            &tab_str,
            "pref",
            "899",
        ],
    ) {
        log::warn(&format!(
            "Failed to install router-local Fake-IP rule (-4 iif lo to 198.18.0.0/15 lookup {tab_str} pref 899)"
        ));
    }
}

fn clean_rules(env: &AppEnv) {
    if !platform::command_exists(env, "ip") {
        return;
    }
    for flag in ["-4", "-6"] {
        let Ok(out) = platform::run_command_output(env, "ip", &[flag, "rule", "show"]) else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut prefs: BTreeSet<u32> = BTreeSet::new();
        for line in text.lines() {
            if let Some((pref_part, _)) = line.split_once(':')
                && let Ok(p) = pref_part.trim().parse::<u32>()
                && (800..=999).contains(&p)
            {
                prefs.insert(p);
            }
        }
        for p in prefs {
            let p_str = p.to_string();
            for _ in 0..10 {
                if env.dry_run {
                    log::debug(&format!("[dry-run] ip {flag} rule del pref {p_str}"));
                    break;
                }
                if !run_ip_quiet(env, &[flag, "rule", "del", "pref", &p_str]) {
                    break;
                }
            }
        }
    }
}

fn write_runtime_state(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    ensure_dir(&env.state_dir)?;
    let mut gateways = BTreeMap::new();
    for gw in &cfg.gateways {
        gateways.insert(
            gw.id.clone(),
            RuntimeGatewayState {
                rt_table: gw.rt_table,
                fwmark: gw.fwmark_hex.clone(),
                iface_dev: gw.iface_dev.clone(),
                topology: gw.topology.clone(),
                ipv4: gw.ipv4.clone(),
                ipv6: gw.ipv6.clone(),
                ipv6_auto: gw.ipv6_auto,
                mac: gw.mac.clone(),
                dns_server: gw.dns_server.clone(),
            },
        );
    }

    let state = RuntimeState {
        mark_mask: cfg.global.mark_mask_hex.clone(),
        direct_mark: cfg.global.direct_mark_hex.clone(),
        default_policy: cfg.global.default_policy.clone(),
        lan_devs: cfg.global.lan_devs.clone(),
        single_arm_devs: cfg.single_arm_devs.clone(),
        gateways,
    };

    let mut bytes = serde_json::to_vec(&state)?;
    bytes.push(b'\n');
    atomic_write(&env.state_path(RUNTIME_JSON_FILE), &bytes)
}

fn read_runtime_state(env: &AppEnv) -> Option<RuntimeState> {
    let bytes = fs::read(env.state_path(RUNTIME_JSON_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn push_unique(vec: &mut Vec<String>, val: &str) {
    if !vec.iter().any(|x| x == val) {
        vec.push(val.to_string());
    }
}

fn extract_v6_suffix(addr: Ipv6Addr) -> Option<String> {
    if addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || is_ipv6_link_local(addr)
    {
        return None;
    }
    let iid = u128::from(addr) & IPV6_IID_MASK;
    if iid == 0 {
        return None;
    }
    Some(Ipv6Addr::from(iid).to_string())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "opensplit_route_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
    }

    fn write_mock_script(bin_dir: &Path, name: &str, body: &str) {
        fs::create_dir_all(bin_dir).unwrap();
        let path = bin_dir.join(name);
        fs::write(&path, body).unwrap();
        #[cfg(unix)]
        platform::set_file_mode(&path, 0o755).unwrap();
    }

    fn setup_route_sandbox(
        label: &str,
        opensplit_uci: &str,
    ) -> (PathBuf, AppEnv, PathBuf) {
        let tmp = make_temp_dir(label);
        let sys_root = tmp.join("sysroot");
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        let bin_dir = tmp.join("bin");
        let mock_log = tmp.join("mock.log");

        fs::create_dir_all(sys_root.join("tmp")).unwrap();
        fs::create_dir_all(sys_root.join("etc")).unwrap();
        fs::create_dir_all(&uci_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        fs::copy(
            fixtures_dir().join("uci").join(opensplit_uci),
            uci_dir.join("opensplit"),
        )
        .unwrap();
        fs::copy(
            fixtures_dir().join("uci").join("dhcp_default"),
            uci_dir.join("dhcp"),
        )
        .unwrap();
        fs::copy(
            fixtures_dir().join("sys_ppe_nss_ok/tmp/dhcp.leases"),
            sys_root.join("tmp/dhcp.leases"),
        )
        .unwrap();

        let mock_log_posix = mock_log.to_string_lossy().replace('\\', "/");
        let mock_ip_script = format!(
            r#"#!/bin/sh
echo "ip $*" >> "{mock_log_posix}"
FAMILY="4"
ARGS=""
for a in "$@"; do
    case "$a" in
        -4) FAMILY="4" ;;
        -6) FAMILY="6" ;;
        -o|-j|-br|-s|-d) ;;
        *) ARGS="$ARGS $a" ;;
    esac
done
ARGS="${{ARGS# }}"
OBJ="${{ARGS%% *}}"
case "$OBJ" in
    neigh)
        if [ -n "${{TEST_NEIGH_FILE:-}}" ] && [ -f "$TEST_NEIGH_FILE" ]; then
            grep "^v${{FAMILY}}:" "$TEST_NEIGH_FILE" | sed "s/^v${{FAMILY}}://"
            exit 0
        fi
        if [ "$FAMILY" = "4" ]; then
            echo "192.168.1.100 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE"
            echo "192.168.1.50 dev br-lan lladdr 11:22:33:44:55:66 STALE"
            echo "10.10.10.2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE"
            echo "10.10.10.99 dev lan4 lladdr 00:00:00:00:00:00 FAILED"
        else
            echo "240e:3b4:1234:5600::100 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE"
            echo "fe80::a8bb:ccff:fedd:ee01 dev br-lan lladdr aa:bb:cc:dd:ee:01 STALE"
            echo "240e:3b4:1234:5600:1a2b:3c4d:5e6f:7788 dev br-lan lladdr 11:22:33:44:55:66 REACHABLE"
            echo "fe80::2e0:4cff:fe68:1234 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE"
            echo "240e:bad::1 dev lan4 lladdr 00:e0:4c:68:12:34 FAILED"
        fi
        ;;
    addr)
        if [ "$FAMILY" = "6" ]; then
            echo "2: br-lan    inet6 240e:3b4:1234:5600::1/64 scope global dynamic noprefixroute"
            echo "2: br-lan    inet6 fe80::1/64 scope link"
        fi
        ;;
    rule)
        case "$ARGS" in
            rule\ show*|rule\ list*|rule)
                echo "0:	from all lookup local"
                echo "800:	from all iif lo to 1.1.1.1 lookup 201"
                echo "899:	from all iif lo to 198.18.0.0/15 lookup 201"
                echo "900:	from all fwmark 0x00010000/0x00ff0000 lookup 201"
                echo "32766:	from all lookup main"
                ;;
        esac
        ;;
esac
exit 0
"#
        );
        write_mock_script(&bin_dir, "ip", &mock_ip_script);

        let mock_ubus_script = r#"#!/bin/sh
case "$*" in
    *"network.interface.lan status"*|*"network.interface.br-lan status"*)
        cat <<'EOF'
{
  "up": true,
  "l3_device": "br-lan",
  "ipv6-prefix-assignment": [
    { "address": "240e:3b4:1234:5600::1", "mask": 64 }
  ],
  "ipv6-address": [
    { "address": "fd00:abcd::1", "mask": 64 },
    { "address": "fe80::1", "mask": 64 },
    { "address": "240e:3b4:1234:5601::5", "mask": 64 }
  ]
}
EOF
        ;;
    *)
        echo "{}"
        ;;
esac
"#;
        write_mock_script(&bin_dir, "ubus", mock_ubus_script);
        write_mock_script(&bin_dir, "ping", "#!/bin/sh\nexit 0\n");

        let mut map = BTreeMap::new();
        map.insert(
            "OPENSPLIT_SYS_ROOT".to_string(),
            sys_root.to_string_lossy().into_owned(),
        );
        map.insert(
            "OPENSPLIT_UCI_CONF_DIR".to_string(),
            uci_dir.to_string_lossy().into_owned(),
        );
        map.insert(
            "OPENSPLIT_STATE_DIR".to_string(),
            state_dir.to_string_lossy().into_owned(),
        );
        map.insert(
            "OPENSPLIT_BIN_PATH".to_string(),
            bin_dir.to_string_lossy().into_owned(),
        );
        map.insert("OPENSPLIT_NO_SYSLOG".to_string(), "1".to_string());
        map.insert("OPENSPLIT_LOG_STDERR".to_string(), "0".to_string());

        (tmp, AppEnv::from_map(&map), mock_log)
    }

    #[test]
    fn resolves_gateway_v6_with_scope_and_state_ranking() {
        let (tmp, env, _) = setup_route_sandbox("resolve_v6", "opensplit_dedicated");
        let cfg = OpenSplitConfig::load(&env).unwrap();

        let rep = resolve_gateway_v6(&env, &cfg, "10.10.10.2", Some("lan4"), None, true);
        assert!(rep.ok);
        assert_eq!(rep.ipv6, "fe80::2e0:4cff:fe68:1234");
        assert_eq!(rep.scope, "link-local");
        assert_eq!(rep.iface, "lan4");
        assert_eq!(rep.mac, "00:e0:4c:68:12:34");

        // Invalid IPv4 / interface / MAC return ok=false with error
        let bad_ip = resolve_gateway_v6(&env, &cfg, "not_an_ip", None, None, true);
        assert!(!bad_ip.ok);
        assert!(bad_ip.error.is_some());

        let bad_mac = resolve_gateway_v6(&env, &cfg, "10.10.10.2", None, Some("bad"), true);
        assert!(!bad_mac.ok);
        assert!(bad_mac.error.is_some());

        // Override ip mock to test link-local > ULA > global + router flag tie-breaking
        let ip_bin = env.bin_path.as_ref().unwrap().join("ip");
        let multi_ip = r#"#!/bin/sh
FAMILY="4"
for a in "$@"; do
    case "$a" in -6) FAMILY="6" ;; esac
done
if [ "$FAMILY" = "4" ]; then
    echo "10.10.10.2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE"
else
    echo "240e:3b4:1234::2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE"
    echo "fd00:10:10::2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE"
    echo "fe80::2e0:4cff:fe68:1234 dev lan4 lladdr 00:e0:4c:68:12:34 STALE"
fi
"#;
        fs::write(&ip_bin, multi_ip).unwrap();
        #[cfg(unix)]
        platform::set_file_mode(&ip_bin, 0o755).unwrap();

        let ranked = resolve_gateway_v6(&env, &cfg, "10.10.10.2", None, None, true);
        assert!(ranked.ok);
        assert_eq!(ranked.ipv6, "fe80::2e0:4cff:fe68:1234");
        assert_eq!(ranked.scope, "link-local");
        assert_eq!(
            ranked.candidates,
            vec![
                "fe80::2e0:4cff:fe68:1234",
                "fd00:10:10::2",
                "240e:3b4:1234::2"
            ]
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn loads_and_caches_gateway_auto_v6_with_invalidation() {
        let (tmp, env, _) = setup_route_sandbox("auto_v6", "opensplit_dedicated");
        let uci_path = env.uci_path("opensplit");
        let orig = fs::read_to_string(&uci_path).unwrap();
        let edited = orig
            .replace("\toption ipv6 'fe80::2e0:4cff:fe68:1234'\n", "\toption ipv6 'auto'\n")
            .replace("\toption mac '00:e0:4c:68:12:34'\n", "")
            .replace("\toption iface 'lan4'\n", "");
        fs::write(&uci_path, edited).unwrap();

        let mut cfg = OpenSplitConfig::load(&env).unwrap();
        let changed = load_gateway_auto_v6(&env, &mut cfg, false).unwrap();
        assert!(changed);
        let gw = cfg.gateway("gw_main").unwrap();
        assert_eq!(gw.ipv6, "fe80::2e0:4cff:fe68:1234");
        assert_eq!(gw.iface_dev, "lan4");
        assert_eq!(gw.mac, "00:e0:4c:68:12:34");
        assert!(env.state_path("gw_auto_v6.gw_main").is_file());

        // Subsequent load with empty neighbor reuses cached auto_v6 when ipv4 & cfg_dev unchanged
        let ip_bin = env.bin_path.as_ref().unwrap().join("ip");
        fs::write(&ip_bin, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        platform::set_file_mode(&ip_bin, 0o755).unwrap();

        let mut cfg_cached = OpenSplitConfig::load(&env).unwrap();
        assert_eq!(
            cfg_cached.gateway("gw_main").unwrap().ipv6,
            "fe80::2e0:4cff:fe68:1234"
        );
        let changed2 = load_gateway_auto_v6(&env, &mut cfg_cached, false).unwrap();
        assert!(!changed2);

        // Changing ipv4 in UCI invalidates cache
        let changed_v4 = fs::read_to_string(&uci_path)
            .unwrap()
            .replace("\toption ipv4 '10.10.10.2'\n", "\toption ipv4 '10.10.88.2'\n");
        fs::write(&uci_path, changed_v4).unwrap();
        let cfg_inv = OpenSplitConfig::load(&env).unwrap();
        assert_eq!(cfg_inv.gateway("gw_main").unwrap().ipv6, "");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn collects_and_normalizes_lan_ipv6_pds() {
        let (tmp, env, _) = setup_route_sandbox("lan_pd", "opensplit_dedicated");
        let cfg = OpenSplitConfig::load(&env).unwrap();
        let pds = collect_lan_ipv6_pds(&env, &cfg);
        // Host bits zeroed, fe80 & fd00 filtered, deduplicated
        assert_eq!(
            pds,
            vec![
                "240e:3b4:1234:5600::/64".to_string(),
                "240e:3b4:1234:5601::/64".to_string()
            ]
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn route_setup_failover_verify_and_cleanup_install_and_remove_expected_rules() {
        let (tmp, env, mock_log) = setup_route_sandbox("setup", "opensplit_single_arm");
        let mut cfg = OpenSplitConfig::load(&env).unwrap();
        // Add external dns_server to test 850..898 rule
        if let Some(gw) = cfg.gateway_mut("gw_sa") {
            gw.dns_server = "8.8.8.8#53".to_string();
        }

        route_setup_all(&env, &mut cfg).unwrap();
        assert!(env.state_path("runtime.json").is_file());

        let log_txt = fs::read_to_string(&mock_log).unwrap();
        // Route must be installed before fwmark rule
        let pos_route4 = log_txt
            .find("ip -4 route replace default via 192.168.1.2 dev br-lan table 201")
            .unwrap();
        let pos_rule4 = log_txt
            .find("ip -4 rule add fwmark 0x00010000/0x00ff0000 lookup 201 pref 900")
            .unwrap();
        assert!(pos_route4 < pos_rule4);
        assert!(log_txt.contains("ip -4 rule add iif lo to 1.1.1.1 lookup 201 pref 800"));
        assert!(log_txt.contains("ip -6 rule add iif lo to 2606:4700:4700::1111 lookup 201 pref 800"));
        assert!(log_txt.contains("ip -4 rule add iif lo to 8.8.8.8 lookup 201 pref 850"));
        assert!(log_txt.contains("ip -4 rule add iif lo to 198.18.0.0/15 lookup 201 pref 899"));

        // Ensure probe rules
        fs::write(&mock_log, "").unwrap();
        route_ensure_probe_rules(&env, &cfg).unwrap();
        let probe_log = fs::read_to_string(&mock_log).unwrap();
        assert!(probe_log.contains("ip -4 rule add iif lo to 1.1.1.1 lookup 201 pref 800"));

        // Verify routes returns false when no auto_v6 changed
        assert!(!route_verify_routes(&env, &mut cfg).unwrap());

        // Failover gw_sa v4 -> down removes fwmark rule, external DNS rule, and pref 899
        fs::write(&mock_log, "").unwrap();
        route_apply_failover(&env, &cfg, "gw_sa", IpFamily::V4, GwStatus::Down, "direct").unwrap();
        let fo_log = fs::read_to_string(&mock_log).unwrap();
        assert!(fo_log.contains("ip -4 rule del fwmark 0x00010000/0x00ff0000 lookup 201"));
        assert!(fo_log.contains("ip -4 rule del iif lo to 8.8.8.8 lookup 201"));
        assert!(fo_log.contains("ip -4 rule del pref 899"));
        assert!(!fo_log.contains("ip -4 rule add iif lo to 198.18.0.0/15"));

        // Failback gw_sa v4 -> up restores route, fwmark rule, DNS rule, and pref 899
        fs::write(&mock_log, "").unwrap();
        route_apply_failover(&env, &cfg, "gw_sa", IpFamily::V4, GwStatus::Up, "gw_sa").unwrap();
        let fb_log = fs::read_to_string(&mock_log).unwrap();
        assert!(fb_log.contains("ip -4 route replace default via 192.168.1.2 dev br-lan table 201"));
        assert!(fb_log.contains("ip -4 rule add fwmark 0x00010000/0x00ff0000 lookup 201 pref 900"));
        assert!(fb_log.contains("ip -4 rule add iif lo to 8.8.8.8 lookup 201 pref 850"));
        assert!(fb_log.contains("ip -4 rule add iif lo to 198.18.0.0/15 lookup 201 pref 899"));

        // Cleanup removes 800..=999 rules and flushes tables 200..=250
        fs::write(&mock_log, "").unwrap();
        route_cleanup_all(&env, &cfg).unwrap();
        let cln_log = fs::read_to_string(&mock_log).unwrap();
        assert!(cln_log.contains("ip -4 rule del pref 800"));
        assert!(cln_log.contains("ip -4 rule del pref 899"));
        assert!(cln_log.contains("ip -4 rule del pref 900"));
        assert!(cln_log.contains("ip -4 route flush table 200"));
        assert!(cln_log.contains("ip -4 route flush table 201"));
        assert!(cln_log.contains("ip -6 route flush table 250"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn lists_and_merges_neighbors_filtering_invalid_entries() {
        let (tmp, env, _) = setup_route_sandbox("neighbors", "opensplit_dedicated");
        fs::write(
            env.sys_path("/etc/ethers"),
            "# comment\n33:44:55:66:77:88 192.168.1.222\n44:55:66:77:88:99 nas-box\n00:00:00:00:00:00 bad\n",
        )
        .unwrap();

        let report = list_neighbors(&env);
        let by_mac: HashMap<&str, &NeighborDevice> = report
            .devices
            .iter()
            .map(|d| (d.mac.as_str(), d))
            .collect();

        // Zero MAC and FAILED entries must be excluded
        assert!(!by_mac.contains_key("00:00:00:00:00:00"));

        let nas = by_mac.get("aa:bb:cc:dd:ee:01").unwrap();
        assert_eq!(nas.hostname, "Home-NAS");
        assert_eq!(nas.ipv4, vec!["192.168.1.100"]);
        assert_eq!(
            nas.ipv6,
            vec!["240e:3b4:1234:5600::100", "fe80::a8bb:ccff:fedd:ee01"]
        );
        // Only non-link-local IPv6 suffixes included
        assert_eq!(nas.ipv6_suffixes, vec!["::100"]);
        assert_eq!(nas.iface, "br-lan");
        assert_eq!(nas.state, "REACHABLE");

        let gw = by_mac.get("00:e0:4c:68:12:34").unwrap();
        assert_eq!(gw.ipv4, vec!["10.10.10.2"]);
        // FAILED 240e:bad::1 excluded; fe80 excluded from ipv6_suffixes
        assert_eq!(gw.ipv6, vec!["fe80::2e0:4cff:fe68:1234"]);
        assert!(gw.ipv6_suffixes.is_empty());

        assert_eq!(
            by_mac.get("33:44:55:66:77:88").unwrap().ipv4,
            vec!["192.168.1.222"]
        );
        assert_eq!(
            by_mac.get("44:55:66:77:88:99").unwrap().hostname,
            "nas-box"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
