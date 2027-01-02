use std::fs;
use std::process::Stdio;

use crate::config::{
    GwStatus, IpFamily, OpenSplitConfig, read_gw_status, resolve_effective_gateway,
    write_gw_status,
};
use crate::dnsmasq;
use crate::env::{AppEnv, atomic_write};
use crate::error::{OpenSplitError, Result};
use crate::geo;
use crate::lock;
use crate::log;
use crate::net::{is_valid_gw_id, is_valid_iface, is_valid_ipv4, is_valid_mac, parse_hex32};
use crate::nft;
use crate::nss;
use crate::platform;
use crate::route;
use crate::state;

pub fn load_env_and_cfg(env: &mut AppEnv) -> Result<OpenSplitConfig> {
    let cfg = OpenSplitConfig::load(env)?;
    if !env.geo_dir_from_env {
        env.geo_dir = cfg.global.geo_dir.clone();
    }
    log::set_level_str(&cfg.global.log_level);
    Ok(cfg)
}

/// Synchronize `/etc/crontabs/root` entry for automatic GeoIP/GeoSite updates.
pub fn sync_cron(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    let cron_file = env.sys_path("/etc/crontabs/root");
    if env.dry_run {
        log::debug(&format!(
            "[dry-run] Would sync cron in {} (enabled={} auto={})",
            cron_file.display(),
            cfg.global.enabled,
            cfg.global.auto_update
        ));
        return Ok(());
    }

    let mut existing_lines: Vec<String> = Vec::new();
    if let Ok(content) = fs::read_to_string(&cron_file) {
        for line in content.lines() {
            if !line.contains("# opensplit-auto-update") {
                existing_lines.push(line.to_string());
            }
        }
    }

    let expr = cfg.global.auto_update_cron.trim();
    if cfg.global.enabled && cfg.global.auto_update && !expr.is_empty() {
        let new_line = format!(
            "{expr} /usr/bin/opensplit update-geo --force >/dev/null 2>&1 # opensplit-auto-update"
        );
        existing_lines.push(new_line);
        let mut payload = existing_lines.join("\n");
        payload.push('\n');
        atomic_write(&cron_file, payload.as_bytes())?;
        log::debug(&format!("Synced auto_update cron entry: {expr}"));
    } else if cron_file.exists() {
        let payload = if existing_lines.is_empty() {
            String::new()
        } else {
            let mut s = existing_lines.join("\n");
            s.push('\n');
            s
        };
        atomic_write(&cron_file, payload.as_bytes())?;
    }

    if !env.has_sys_root() {
        let cron_init = std::path::Path::new("/etc/init.d/cron");
        if cron_init.exists()
            && let Ok(mut cmd) = platform::build_command(env, "/etc/init.d/cron", &["reload"])
        {
            let _ = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    Ok(())
}

pub fn start(env: &mut AppEnv) -> Result<()> {
    let mut cfg = load_env_and_cfg(env)?;
    crate::env::ensure_dir(&env.state_dir)?;

    if !cfg.global.enabled {
        log::info("OpenSplit is disabled in UCI (global.main.enabled=0); not starting");
        state::write_running(env, false)?;
        let _ = state::build_and_write_state_json_with_options(
            env,
            &cfg,
            true,
            Some(false),
            None,
            None,
            None,
        )?;
        return Ok(());
    }

    let _guard = lock::acquire_lock(env, "core", 15)?;
    log::info(&format!(
        "Starting OpenSplit v{}...",
        env!("CARGO_PKG_VERSION")
    ));

    if let Err(err) = geo::ensure_geo_files(env, &cfg) {
        log::warn(&format!(
            "ensure_geo_files reported warnings; continuing: {err}"
        ));
    }

    route::route_setup_all(env, &mut cfg)?;
    nss::apply_single_arm_sysctls(env, &cfg)?;
    nss::enable_conntrack_acct(env)?;

    let pds = route::collect_lan_ipv6_pds(env, &cfg);
    if let Err(err) = nft::apply_ruleset(env, &cfg, &pds) {
        log::error("Aborting OpenSplit start because nftables ruleset failed to load");
        return Err(err);
    }

    nft::seed_conntrack_acct(env, &cfg)?;
    let _ = nss::defunct_bypass_devices(env, &cfg);

    match dnsmasq::generate_and_apply_dnsmasq(env, &cfg, true) {
        Ok(false) => {
            if dnsmasq::has_dynamic_nftsets(env, &cfg) {
                dnsmasq::flush_dnsmasq_cache(env);
            }
        }
        Ok(true) => {}
        Err(err) => {
            log::warn(&format!(
                "dnsmasq nftset config generation reported warnings: {err}"
            ));
        }
    }

    sync_cron(env, &cfg)?;
    state::write_started_at(env, platform::now_epoch())?;
    state::write_running(env, true)?;
    let _ = state::build_and_write_state_json_with_options(
        env,
        &cfg,
        true,
        Some(true),
        None,
        None,
        Some(&pds),
    )?;

    log::info("OpenSplit started successfully (table inet opensplit active)");
    Ok(())
}

pub fn stop(env: &mut AppEnv) -> Result<()> {
    let mut cfg = load_env_and_cfg(env)?;
    crate::env::ensure_dir(&env.state_dir)?;

    let _guard = lock::acquire_lock(env, "core", 15)?;
    log::info("Stopping OpenSplit (preserving fw4 & NSS/Wi-Fi)...");

    let _ = dnsmasq::remove_dnsmasq_confs(env, &cfg);
    nft::delete_table(env)?;
    nft::clear_conntrack_acct(env);
    state::remove_if_exists(&env.state_path("conntrack_acct.state"));

    let _ = route::load_gateway_auto_v6(env, &mut cfg, false);
    for gw in cfg.enabled_gateways() {
        if gw.fwmark != 0 {
            let _ = nss::defunct_gateway(env, &cfg, IpFamily::V4, gw.fwmark, cfg.global.mark_mask);
            let _ = nss::defunct_gateway(env, &cfg, IpFamily::V6, gw.fwmark, cfg.global.mark_mask);
        }
    }
    route::route_cleanup_all(env, &cfg)?;
    nss::remove_single_arm_sysctls(env)?;

    state::write_running(env, false)?;
    let _ = state::build_and_write_state_json_with_options(
        env,
        &cfg,
        true,
        Some(false),
        None,
        None,
        None,
    )?;

    log::info("OpenSplit stopped cleanly");
    Ok(())
}

pub fn restart(env: &mut AppEnv) -> Result<()> {
    stop(env)?;
    start(env)
}

pub fn reload(env: &mut AppEnv) -> Result<()> {
    let mut cfg = load_env_and_cfg(env)?;
    if !cfg.global.enabled {
        log::info("OpenSplit disabled in UCI on reload; stopping service");
        stop(env)?;
        sync_cron(env, &cfg)?;
        return Ok(());
    }

    let _guard = lock::acquire_lock(env, "core", 15)?;
    log::info("Atomically reloading OpenSplit configuration...");

    if let Err(err) = geo::ensure_geo_files(env, &cfg) {
        log::warn(&format!(
            "ensure_geo_files reported warnings during reload: {err}"
        ));
    }

    route::route_setup_all(env, &mut cfg)?;
    nss::apply_single_arm_sysctls(env, &cfg)?;
    nss::enable_conntrack_acct(env)?;

    let pds = route::collect_lan_ipv6_pds(env, &cfg);
    if let Err(err) = nft::apply_ruleset(env, &cfg, &pds) {
        log::error("Atomic nftables reload failed");
        return Err(err);
    }

    if !env.state_path("conntrack_acct.json").exists() {
        nft::seed_conntrack_acct(env, &cfg)?;
    } else {
        let _ = nft::poll_conntrack_acct(env, &cfg);
    }

    let _ = nss::defunct_bypass_devices(env, &cfg);

    match dnsmasq::generate_and_apply_dnsmasq(env, &cfg, true) {
        Ok(false) => {
            if dnsmasq::has_dynamic_nftsets(env, &cfg) {
                dnsmasq::flush_dnsmasq_cache(env);
            }
        }
        Ok(true) => {}
        Err(err) => {
            log::warn(&format!(
                "dnsmasq nftset reload reported warnings: {err}"
            ));
        }
    }

    sync_cron(env, &cfg)?;

    if !env.state_path(state::STARTED_AT_FILE).exists() {
        state::write_started_at(env, platform::now_epoch())?;
    }
    state::write_running(env, true)?;
    let _ = state::build_and_write_state_json_with_options(
        env,
        &cfg,
        true,
        Some(true),
        None,
        None,
        Some(&pds),
    )?;

    log::info("OpenSplit reloaded cleanly");
    Ok(())
}

pub fn status(env: &mut AppEnv, json: bool) -> Result<String> {
    let mut cfg = load_env_and_cfg(env)?;
    let _ = route::load_gateway_auto_v6(env, &mut cfg, env.auto_v6_probe);
    if state::is_running(env) || env.state_path("conntrack_acct.json").exists() {
        let _ = nft::poll_conntrack_acct(env, &cfg);
    }
    let st = state::build_and_write_state_json(env, &cfg, true)?;

    if json {
        return Ok(serde_json::to_string(&st)?);
    }

    let running_disp = if st.running { "running" } else { "stopped" };
    let enabled_num = u8::from(cfg.global.enabled);
    let mut out = String::new();
    out.push_str(&format!(
        "OpenSplit v{} Status\n",
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str("====================\n");
    out.push_str(&format!(
        "Service        : {running_disp} (enabled={enabled_num})\n"
    ));
    out.push_str(&format!("Default Policy : {}\n", st.default_policy));
    out.push_str(&format!(
        "Mark Mask      : {} (direct={})\n",
        st.mark_mask, st.direct_mark
    ));
    out.push_str(&format!(
        "LAN Interfaces : {}\n",
        cfg.global.lan_devs.join(" ")
    ));
    out.push_str(&format!("Geo Directory  : {}\n", st.geo.geo_dir));
    out.push_str(&format!("DNS Split      : {}\n", st.dns.enabled));
    out.push_str(&format!(
        "Offload Stack  : {} (wifi_nss={}, hw_flows={})\n",
        st.nss.detected_stack, st.nss.wifi_nss_active, st.nss.hw_offload_flows
    ));
    if !st.lan_ipv6_prefixes.is_empty() {
        out.push_str(&format!(
            "LAN IPv6 PDs   : {}\n",
            st.lan_ipv6_prefixes.join(" ")
        ));
    }

    out.push_str("\nGateways:\n");
    for gw in &cfg.gateways {
        let s4 = if gw.ipv4.is_empty() {
            "n/a".to_string()
        } else {
            read_gw_status(env, &gw.id, IpFamily::V4)
                .as_str()
                .to_string()
        };
        let s6 = if gw.ipv6.is_empty() {
            "n/a".to_string()
        } else {
            read_gw_status(env, &gw.id, IpFamily::V6)
                .as_str()
                .to_string()
        };
        let v6_disp = if gw.ipv6_auto {
            if gw.ipv6.is_empty() {
                "auto:unresolved".to_string()
            } else {
                format!("{}[auto]", gw.ipv6)
            }
        } else if gw.ipv6.is_empty() {
            "none".to_string()
        } else {
            gw.ipv6.clone()
        };
        let v4_disp = if gw.ipv4.is_empty() {
            "none"
        } else {
            gw.ipv4.as_str()
        };
        let en_num = u8::from(gw.enabled);
        let dev_disp = if gw.iface_dev.is_empty() {
            gw.iface.as_str()
        } else {
            gw.iface_dev.as_str()
        };
        out.push_str(&format!(
            "  {:<12} enabled={} topo={:<10} dev={:<8} table={:<3} mark={} v4={}({}) v6={}({})\n",
            gw.id, en_num, gw.topology, dev_disp, gw.rt_table, gw.fwmark_hex, v4_disp, s4, v6_disp, s6
        ));
    }

    Ok(out)
}

pub fn update_geo(env: &mut AppEnv, force: bool, tag: Option<&str>) -> Result<geo::GeoUpdateResult> {
    let cfg = load_env_and_cfg(env)?;
    let res = geo::update_geo(env, &cfg, force, tag)?;
    if res.ok {
        if state::is_running(env) {
            reload(env)?;
        }
        Ok(res)
    } else {
        let detail = res
            .failed_tags
            .iter()
            .map(|(t, e)| format!("{t}: {e}"))
            .collect::<Vec<_>>()
            .join("; ");
        Err(OpenSplitError::Exit {
            code: 1,
            message: if detail.is_empty() {
                "GeoIP/GeoSite update failed".to_string()
            } else {
                format!("GeoIP/GeoSite update failed ({detail})")
            },
        })
    }
}

pub fn check_nss_report(env: &mut AppEnv, json: bool) -> Result<(String, bool)> {
    let mut cfg = load_env_and_cfg(env)?;
    let _ = route::load_gateway_auto_v6(env, &mut cfg, false);
    let report = nss::check_nss(env, &cfg);
    let is_err = report.status == "error";
    let rendered = if json {
        serde_json::to_string(&report)?
    } else {
        nss::format_check_nss_human(&report)
    };
    Ok((rendered, is_err))
}

pub fn resolve_gw_v6(
    env: &mut AppEnv,
    ipv4: &str,
    iface: Option<&str>,
    mac: Option<&str>,
    no_probe: bool,
    json: bool,
) -> Result<(String, i32)> {
    let cfg = load_env_and_cfg(env)?;

    if ipv4.trim().is_empty() || !is_valid_ipv4(ipv4.trim()) {
        if json {
            return Ok((
                "{\"ok\":false,\"error\":\"Invalid or missing IPv4 address\"}".to_string(),
                1,
            ));
        }
        return Err(OpenSplitError::Validation(
            "resolve-gw-v6: valid IPv4 address is required".to_string(),
        ));
    }

    if let Some(raw_if) = iface.map(str::trim).filter(|s| !s.is_empty())
        && let Some(dev) = crate::config::resolve_iface_dev(env, &cfg.network_uci, raw_if)
        && !is_valid_iface(&dev)
    {
        if json {
            return Ok((
                "{\"ok\":false,\"error\":\"Invalid interface name\"}".to_string(),
                1,
            ));
        }
        return Err(OpenSplitError::Validation(format!(
            "resolve-gw-v6: invalid --iface '{raw_if}'"
        )));
    }
    if let Some(raw_if) = iface.map(str::trim).filter(|s| !s.is_empty())
        && crate::config::resolve_iface_dev(env, &cfg.network_uci, raw_if).is_none()
        && !is_valid_iface(raw_if)
    {
        if json {
            return Ok((
                "{\"ok\":false,\"error\":\"Invalid interface name\"}".to_string(),
                1,
            ));
        }
        return Err(OpenSplitError::Validation(format!(
            "resolve-gw-v6: invalid --iface '{raw_if}'"
        )));
    }

    if let Some(raw_mac) = mac.map(str::trim).filter(|s| !s.is_empty())
        && !is_valid_mac(raw_mac)
    {
        if json {
            return Ok((
                "{\"ok\":false,\"error\":\"Invalid MAC address\"}".to_string(),
                1,
            ));
        }
        return Err(OpenSplitError::Validation(format!(
            "resolve-gw-v6: invalid --mac '{raw_mac}'"
        )));
    }

    let report = route::resolve_gateway_v6(env, &cfg, ipv4.trim(), iface, mac, no_probe);
    if json {
        let s = serde_json::to_string(&report)?;
        return Ok((s, 0));
    }

    if report.ok {
        let scope = if report.scope.is_empty() {
            "unknown"
        } else {
            report.scope.as_str()
        };
        let iface_disp = if report.iface.is_empty() {
            "n/a"
        } else {
            report.iface.as_str()
        };
        let mac_disp = if report.mac.is_empty() {
            "n/a"
        } else {
            report.mac.as_str()
        };
        let text = format!(
            "IPv4       : {}\nIPv6       : {} ({})\nInterface  : {}\nMAC        : {}\n",
            report.ipv4, report.ipv6, scope, iface_disp, mac_disp
        );
        Ok((text, 0))
    } else {
        log::warn(&format!(
            "Could not resolve IPv6 address for gateway IPv4 '{}'",
            ipv4.trim()
        ));
        Ok((String::new(), 1))
    }
}

pub fn refresh_local_v6(env: &mut AppEnv) -> Result<()> {
    if !state::is_running(env) {
        return Ok(());
    }
    let mut cfg = load_env_and_cfg(env)?;
    let pds = route::collect_lan_ipv6_pds(env, &cfg);
    nft::apply_local_v6_refresh(env, &pds)?;
    let auto_v6_changed = route::route_verify_routes(env, &mut cfg)?;
    if auto_v6_changed
        && let Err(err) = nft::apply_ruleset(env, &cfg, &pds)
    {
        log::warn(&format!(
            "Failed to refresh nftables after auto-resolved gateway IPv6 update: {err}"
        ));
    }
    let _ = state::build_and_write_state_json_with_options(
        env,
        &cfg,
        true,
        None,
        None,
        None,
        Some(&pds),
    )?;
    Ok(())
}

pub fn apply_failover(
    env: &mut AppEnv,
    gw_id: &str,
    fam_str: &str,
    state_str: &str,
    eff_hint: Option<&str>,
) -> Result<()> {
    if !is_valid_gw_id(gw_id) {
        return Err(OpenSplitError::Validation(format!(
            "apply_failover: invalid gw_id '{gw_id}'"
        )));
    }
    let fam = match fam_str {
        "v4" => IpFamily::V4,
        "v6" => IpFamily::V6,
        _ => {
            return Err(OpenSplitError::Validation(format!(
                "apply_failover: invalid family '{fam_str}'"
            )));
        }
    };
    let new_state = match state_str {
        "up" => GwStatus::Up,
        "down" => GwStatus::Down,
        _ => {
            return Err(OpenSplitError::Validation(format!(
                "apply_failover: invalid state '{state_str}'"
            )));
        }
    };

    let _guard = lock::acquire_lock(env, "failover", 10)?;
    let mut cfg = load_env_and_cfg(env)?;
    let _ = route::load_gateway_auto_v6(env, &mut cfg, false);

    write_gw_status(env, gw_id, fam, new_state)?;
    let eff = eff_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| resolve_effective_gateway(env, &cfg, gw_id, fam));

    state::sync_watchdog_state_on_failover(
        env,
        gw_id,
        fam,
        new_state,
        &eff,
        platform::now_epoch(),
    );

    let gw_mark = cfg.gateway(gw_id).map(|g| g.fwmark).unwrap_or(0);
    if new_state == GwStatus::Down {
        log::warn(&format!(
            "Failover triggered: gateway={gw_id} family={} -> down (effective={eff})",
            fam.as_str()
        ));
    } else {
        log::info(&format!(
            "Failback triggered: gateway={gw_id} family={} -> up",
            fam.as_str()
        ));
    }

    // Strict ordering:
    // 1. Update ip rule & default route
    route::route_apply_failover(env, &cfg, gw_id, fam, new_state, &eff)?;
    // 2. Atomically swap ONLY mark_gw_* and restore_marks chains (never flush Geo sets)
    nft::apply_failover(env, &cfg)?;
    // 3. Conditional targeted conntrack teardown
    let should_defunct = match new_state {
        GwStatus::Down => cfg.global.defunct_on_failover,
        GwStatus::Up => cfg.global.defunct_on_failback,
    };
    if should_defunct && gw_mark != 0 {
        if env.state_path("conntrack_acct.json").exists() {
            let _ = nft::poll_conntrack_acct(env, &cfg);
        }
        nss::defunct_gateway(env, &cfg, fam, gw_mark, cfg.global.mark_mask)?;
    }
    // 4. Sync DNS split-routing upstream targets
    if let Err(err) = dnsmasq::update_dns_conf_only(env, &cfg, true) {
        log::warn(&format!(
            "DNS split-routing update reported warnings during failover: {err}"
        ));
    }
    // 5. Update state.json
    let _ = state::build_and_write_state_json(env, &cfg, true)?;

    Ok(())
}

pub fn hotplug_iface(env: &mut AppEnv, action: &str, iface: &str) -> Result<()> {
    let cfg = load_env_and_cfg(env)?;
    if !cfg.global.enabled || !state::is_running(env) {
        return Ok(());
    }
    if !matches!(action, "ifup" | "ifupdate") {
        return Ok(());
    }

    log::info(&format!(
        "Hotplug iface event: action={action} iface={iface}; refreshing LAN IPv6 PD, gateway routes & DNS split"
    ));
    refresh_local_v6(env)?;
    let _ = dnsmasq::update_dns_conf_only(env, &cfg, true);
    Ok(())
}

pub fn hotplug_fw(env: &mut AppEnv) -> Result<()> {
    let mut cfg = load_env_and_cfg(env)?;
    if !cfg.global.enabled {
        return Ok(());
    }

    log::info(
        "Hotplug firewall event: verifying table inet opensplit isolation (never modifying fw4)",
    );
    if !nft::table_exists(env) {
        log::warn("table inet opensplit missing after firewall reload; restoring atomically");
        let _ = route::load_gateway_auto_v6(env, &mut cfg, false);
        nss::apply_single_arm_sysctls(env, &cfg)?;
        let pds = route::collect_lan_ipv6_pds(env, &cfg);
        nft::apply_ruleset(env, &cfg, &pds)?;
        let _ = dnsmasq::generate_and_apply_dnsmasq(env, &cfg, true);
        let _ = state::build_and_write_state_json_with_options(
            env,
            &cfg,
            true,
            None,
            None,
            None,
            Some(&pds),
        )?;
    } else {
        let _ = state::build_and_write_state_json(env, &cfg, true)?;
    }
    Ok(())
}

pub fn defunct_gateway_cmd(
    env: &mut AppEnv,
    fam_str: &str,
    gw_mark_str: &str,
    mark_mask_str: Option<&str>,
) -> Result<()> {
    let cfg = load_env_and_cfg(env)?;
    let fam = match fam_str {
        "v4" => IpFamily::V4,
        "v6" => IpFamily::V6,
        _ => {
            return Err(OpenSplitError::Validation(format!(
                "defunct-gateway: invalid family '{fam_str}'"
            )));
        }
    };
    let gw_mark = parse_hex32(gw_mark_str).ok_or_else(|| {
        OpenSplitError::Validation(format!(
            "defunct-gateway: invalid hex32 gw_mark '{gw_mark_str}'"
        ))
    })?;
    let mark_mask = match mark_mask_str {
        Some(s) if !s.trim().is_empty() => parse_hex32(s.trim()).ok_or_else(|| {
            OpenSplitError::Validation(format!(
                "defunct-gateway: invalid hex32 mark_mask '{s}'"
            ))
        })?,
        _ => cfg.global.mark_mask,
    };

    nss::defunct_gateway(env, &cfg, fam, gw_mark, mark_mask)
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
            "opensplit_core_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_mock(dir: &std::path::Path, name: &str, body: &str) {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        platform::set_file_mode(&p, 0o755).unwrap();
    }

    fn setup_env(label: &str) -> (PathBuf, AppEnv) {
        let tmp = make_temp_dir(label);
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        let geo_dir = tmp.join("geo");
        let sys_root = tmp.join("sysroot");
        let dns_dir = tmp.join("dnsmasq");
        let mock_bin = tmp.join("bin");
        let mock_log = tmp.join("mock.log");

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

        let log_posix = mock_log.to_string_lossy().replace('\\', "/");
        write_mock(
            &mock_bin,
            "ip",
            &format!("#!/bin/sh\necho \"ip $*\" >> \"{log_posix}\"\nexit 0\n"),
        );
        let tbl_marker = tmp.join("nft_active");
        let tbl_posix = tbl_marker.to_string_lossy().replace('\\', "/");
        write_mock(
            &mock_bin,
            "nft",
            &format!(
                "#!/bin/sh\necho \"nft $*\" >> \"{log_posix}\"\nif [ \"$1\" = \"-f\" ]; then\n  : > \"{tbl_posix}\"\n  exit 0\nfi\nif [ \"$1\" = \"delete\" ] && [ \"$2\" = \"table\" ]; then\n  rm -f \"{tbl_posix}\"\n  exit 0\nfi\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"table\" ]; then\n  [ -f \"{tbl_posix}\" ] && echo \"table inet opensplit {{}}\" && exit 0\n  exit 1\nfi\nexit 0\n"
            ),
        );
        write_mock(
            &mock_bin,
            "conntrack",
            &format!("#!/bin/sh\necho \"conntrack $*\" >> \"{log_posix}\"\nexit 0\n"),
        );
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
    fn start_failover_status_and_stop_lifecycle() {
        let (tmp, mut env) = setup_env("lifecycle");
        let uci_file = env.uci_path("opensplit");
        let uci_txt = fs::read_to_string(&uci_file)
            .unwrap()
            .replace("\toption auto_update '0'\n", "\toption auto_update '1'\n");
        fs::write(&uci_file, uci_txt).unwrap();

        start(&mut env).unwrap();
        assert!(state::is_running(&env));
        assert!(env.state_path("opensplit.nft").is_file());
        assert!(env.state_path(state::STATE_JSON_FILE).is_file());
        assert!(env.sys_path("/etc/crontabs/root").is_file());

        // apply-failover down -> updates gw_status, routes, nft, dns, state.json
        apply_failover(&mut env, "gw_main", "v4", "down", None).unwrap();
        assert_eq!(
            read_gw_status(&env, "gw_main", IpFamily::V4),
            GwStatus::Down
        );
        let st_json = status(&mut env, true).unwrap();
        let st: crate::types::StateJson = serde_json::from_str(&st_json).unwrap();
        assert_eq!(st.gateways["gw_main"].v4.status, "down");
        assert_eq!(st.gateways["gw_main"].status, "degraded");
        assert_eq!(st.gateways["gw_main"].effective_target_v4, "gw_backup");

        // resolve-gw-v6 --json returns rc=0 even when unresolved for valid IPv4
        let (res_json, rc) = resolve_gw_v6(&mut env, "10.99.99.99", None, None, true, true).unwrap();
        assert_eq!(rc, 0);
        let rep: crate::types::ResolveGwV6Report = serde_json::from_str(&res_json).unwrap();
        assert!(!rep.ok);

        // Invalid IPv4 returns rc=1
        let (_, bad_rc) = resolve_gw_v6(&mut env, "not-an-ip", None, None, true, true).unwrap();
        assert_eq!(bad_rc, 1);

        stop(&mut env).unwrap();
        assert!(!state::is_running(&env));
        let st_stopped: crate::types::StateJson =
            serde_json::from_str(&status(&mut env, true).unwrap()).unwrap();
        assert!(!st_stopped.running);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn update_geo_partial_failure_updates_other_tags_and_returns_exit_1() {
        let (tmp, mut env) = setup_env("partial_geo");
        let custom_ok = tmp.join("ok_ips.txt");
        fs::write(&custom_ok, "198.51.100.0/24\n").unwrap();

        let uci_file = env.uci_path("opensplit");
        let ok_posix = custom_ok.to_string_lossy().replace('\\', "/");
        let extra = format!(
            "\nconfig rule 'partial_test'\n\
             \toption enabled '1'\n\
             \toption action 'direct'\n\
             \tlist geoip 'file:/nonexistent/missing.txt'\n\
             \tlist geoip 'file:{ok_posix}'\n"
        );
        let mut cur = fs::read_to_string(&uci_file).unwrap();
        cur.push_str(&extra);
        // Restrict rules to only our custom file rule by disabling cn_direct/overseas_proxy or leaving mirror unreachable
        // Use a failing curl mock for remote tags while file:ok_ips succeeds
        write_mock(
            &env.bin_path.clone().unwrap(),
            "curl",
            "#!/bin/sh\necho 'curl: (22) 404' >&2\nexit 22\n",
        );
        fs::write(&uci_file, cur).unwrap();

        let err = update_geo(&mut env, false, None).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        // Succeeded file: tag MUST still be persisted and reflected in meta.json!
        assert!(env.geo_path("meta.json").is_file());
        let ok_tag = crate::net::sanitize_tag(&format!("file:{ok_posix}"));
        assert!(env.geo_path(&format!("geoip_{ok_tag}.v4")).is_file());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn hotplug_and_check_nss_behave_correctly() {
        let (tmp, mut env) = setup_env("hotplug");
        start(&mut env).unwrap();

        // Simulate fw4 flush removing opensplit table -> hotplug_fw restores it
        let tbl_marker = tmp.join("nft_active");
        let _ = fs::remove_file(&tbl_marker);
        assert!(!nft::table_exists(&env));
        hotplug_fw(&mut env).unwrap();
        assert!(nft::table_exists(&env));

        // hotplug_iface ignores unrelated actions and processes ifup
        hotplug_iface(&mut env, "ifdown", "wan6").unwrap();
        hotplug_iface(&mut env, "ifup", "wan6").unwrap();

        let (nss_json, is_err) = check_nss_report(&mut env, true).unwrap();
        let v: serde_json::Value = serde_json::from_str(&nss_json).unwrap();
        assert!(v.get("checks").is_some());
        let _ = is_err;

        defunct_gateway_cmd(&mut env, "v4", "0x00010000", None).unwrap();

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn status_polls_conntrack_acct_deltas_without_watchdog() {
        let (tmp, mut env) = setup_env("ct_status_poll");
        let ct_path = env.sys_path("/proc/net/nf_conntrack");

        // Pre-existing flow before start MUST be baselined (not counted as new traffic)
        fs::write(
            &ct_path,
            "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.99 dst=1.2.3.4 sport=40000 dport=443 packets=500 bytes=500000 src=1.2.3.4 dst=198.51.100.10 sport=443 dport=40000 packets=5000 bytes=7000000 [HW_OFFLOAD] mark=16646144 zone=0 use=2\n",
        )
        .unwrap();

        start(&mut env).unwrap();
        let st0: crate::types::StateJson =
            serde_json::from_str(&status(&mut env, true).unwrap()).unwrap();
        assert_eq!(st0.stats.direct_bytes, 0);

        // Flow grows by +1000 bytes and a new >4GiB direct flow appears
        fs::write(
            &ct_path,
            concat!(
                "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.99 dst=1.2.3.4 sport=40000 dport=443 packets=501 bytes=500100 src=1.2.3.4 dst=198.51.100.10 sport=443 dport=40000 packets=5002 bytes=7000900 [HW_OFFLOAD] mark=16646144 zone=0 use=2\n",
                "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.50 dst=114.114.114.114 sport=54321 dport=443 packets=100000 bytes=6000000 src=114.114.114.114 dst=198.51.100.10 sport=443 dport=54321 packets=3500000 bytes=5000000000 [HW_OFFLOAD] mark=16646400 zone=0 use=2\n"
            ),
        )
        .unwrap();

        let st1: crate::types::StateJson =
            serde_json::from_str(&status(&mut env, true).unwrap()).unwrap();
        assert_eq!(st1.stats.direct_bytes, 5_006_001_000);
        assert_eq!(st1.stats.direct_packets, 3_600_003);

        let _ = fs::remove_dir_all(&tmp);
    }
}
