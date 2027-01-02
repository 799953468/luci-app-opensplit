use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::config::{IpFamily, OpenSplitConfig};
use crate::env::{AppEnv, atomic_write};
use crate::error::Result;
use crate::log;
use crate::net::{
    format_hex32, is_ipv6_link_local, is_valid_iface, is_valid_ipv4, normalize_mac,
    parse_strict_ipv6,
};
use crate::platform;
use crate::types::{NssCheckCounts, NssCheckItem, NssCheckReport, NssSummary};

/// Detect the active Qualcomm offload stack (`ppe-nss`, `nss-ecm`, `generic`, or `off`).
pub fn detect_stack(env: &AppEnv, cfg: &OpenSplitConfig) -> String {
    let mode = cfg.global.nss_mode.trim();
    if matches!(mode, "ppe-nss" | "nss-ecm" | "generic" | "off") {
        return mode.to_string();
    }

    let debug_dir = env.sys_path("/sys/kernel/debug");
    if has_debug_entry(&debug_dir, ".ppe", "offload")
        || env.sys_path("/sys/module/nss_wifi_drv").is_dir()
        || env.sys_path("/sys/module/qca_ppe").is_dir()
        || has_debug_entry(&debug_dir, ".nss", "boot")
    {
        return "ppe-nss".to_string();
    }

    if env.sys_path("/sys/kernel/debug/ecm").is_dir()
        || env.sys_path("/sys/module/ecm").is_dir()
        || env.sys_path("/sys/module/qca_nss_drv").is_dir()
    {
        return "nss-ecm".to_string();
    }

    "generic".to_string()
}

/// Check whether Wi-Fi NSS hardware offload is active for the detected stack.
pub fn is_wifi_nss_active(env: &AppEnv, stack: &str) -> bool {
    match stack {
        "ppe-nss" => {
            let ath_param = read_trimmed_file(&env.sys_path("/sys/module/ath11k/parameters/nss_offload"))
                .unwrap_or_default();
            if !is_kernel_bool_true(&ath_param) {
                return false;
            }
            if is_nss_wifi_pending_stale(env) {
                return false;
            }

            let boot_values = read_nss_boot_values(env);
            if boot_values.iter().any(|v| v == "1") {
                return true;
            }
            if boot_values.is_empty() && env.sys_path("/sys/module/nss_wifi_drv").is_dir() {
                return true;
            }
            false
        }
        "nss-ecm" => {
            let ath_param = read_trimmed_file(&env.sys_path("/sys/module/ath11k/parameters/nss_offload"))
                .unwrap_or_default();
            is_kernel_bool_true(&ath_param)
                || env.sys_path("/sys/kernel/debug/qca-nss-drv/stats/wifi").exists()
        }
        _ => false,
    }
}

/// Count active hardware-offloaded flows for the detected stack.
pub fn get_hw_offload_flows(env: &AppEnv, stack: &str) -> u64 {
    match stack {
        "nss-ecm" => {
            let path = env.sys_path("/sys/kernel/debug/ecm/ecm_db/connection_count");
            let Ok(raw) = fs::read_to_string(path) else {
                return 0;
            };
            let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
            digits.parse::<u64>().unwrap_or(0)
        }
        _ => {
            let needle = if stack == "ppe-nss" {
                "HW_OFFLOAD"
            } else {
                "OFFLOAD"
            };
            let ct_path = env.sys_path("/proc/net/nf_conntrack");
            if let Ok(content) = fs::read_to_string(&ct_path) {
                return count_lines_containing(&content, needle);
            }
            if !env.has_sys_root()
                && platform::command_exists(env, "conntrack")
                && let Ok(out) = platform::run_command_output(env, "conntrack", &["-L"])
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                return count_lines_containing(&text, needle);
            }
            0
        }
    }
}

/// Run the full Qualcomm PPE+NSS / NSS-ECM / generic compatibility audit.
pub fn check_nss(env: &AppEnv, cfg: &OpenSplitConfig) -> NssCheckReport {
    let configured_mode = cfg.global.nss_mode.clone();
    let detected_stack = detect_stack(env, cfg);
    let wifi_nss_active = is_wifi_nss_active(env, &detected_stack);
    let hw_offload_flows = get_hw_offload_flows(env, &detected_stack);

    let mut report = NssCheckReport {
        configured_mode,
        detected_stack: detected_stack.clone(),
        status: "ok".to_string(),
        wifi_nss_active,
        hw_offload_flows,
        summary: NssCheckCounts::default(),
        checks: Vec::new(),
    };

    if detected_stack == "off" {
        add_check(
            &mut report,
            "nss_mode_off",
            "info",
            "NSS audit disabled (nss_mode=off)",
            "",
        );
        report.status = "ok".to_string();
        return report;
    }

    // 1. debugfs_mounted (ppe-nss, nss-ecm)
    if detected_stack == "ppe-nss" || detected_stack == "nss-ecm" {
        let dbg_dir = env.sys_path("/sys/kernel/debug");
        if dir_has_entries(&dbg_dir) {
            add_check(
                &mut report,
                "debugfs_mounted",
                "ok",
                "debugfs is mounted and readable at /sys/kernel/debug",
                "",
            );
        } else {
            add_check(
                &mut report,
                "debugfs_mounted",
                "info",
                "debugfs is not mounted or empty at /sys/kernel/debug",
                "Run: mount -t debugfs none /sys/kernel/debug",
            );
        }
    }

    // 2. fw4 flow_offloading & flow_offloading_hw (opposite expectations for ppe-nss vs nss-ecm)
    let fw_off = cfg.fw_flow_offloading.unwrap_or(false);
    let fw_hw = cfg.fw_flow_offloading_hw.unwrap_or(false);
    let fw_off_num = u8::from(fw_off);
    let fw_hw_num = u8::from(fw_hw);

    if detected_stack == "ppe-nss" {
        if fw_off && fw_hw {
            add_check(
                &mut report,
                "fw4_flow_offloading",
                "ok",
                "fw4 hardware flow offloading is enabled (flow_offloading=1, flow_offloading_hw=1)",
                "",
            );
        } else {
            add_check(
                &mut report,
                "fw4_flow_offloading",
                "error",
                &format!(
                    "fw4 hardware flow offloading is disabled (flow_offloading={fw_off_num}, flow_offloading_hw={fw_hw_num}); PPE & Wi-Fi NSS route offload require both=1 on ppe-nss"
                ),
                "Run: uci set firewall.@defaults[0].flow_offloading='1' && uci set firewall.@defaults[0].flow_offloading_hw='1' && uci commit firewall && /etc/init.d/firewall restart",
            );
        }
    } else if detected_stack == "nss-ecm" {
        if !fw_off && !fw_hw {
            add_check(
                &mut report,
                "fw4_flow_offloading_conflict",
                "ok",
                "fw4 flow offloading is disabled (no nf_flow_table conflict with qca-nss-ecm)",
                "",
            );
        } else {
            add_check(
                &mut report,
                "fw4_flow_offloading_conflict",
                "error",
                &format!(
                    "fw4 flow offloading is enabled (flow_offloading={fw_off_num}, flow_offloading_hw={fw_hw_num}), which conflicts with qca-nss-ecm!"
                ),
                "Run: uci set firewall.@defaults[0].flow_offloading='0' && uci set firewall.@defaults[0].flow_offloading_hw='0' && uci commit firewall && /etc/init.d/firewall restart",
            );
        }
    }

    // 3. Wi-Fi NSS driver checks
    if detected_stack == "ppe-nss" {
        let ath_off = read_trimmed_file(&env.sys_path("/sys/module/ath11k/parameters/nss_offload"))
            .unwrap_or_else(|| "missing".to_string());
        let boot_values = read_nss_boot_values(env);
        let nss_boot = boot_values
            .first()
            .cloned()
            .unwrap_or_else(|| "missing".to_string());
        let pending_warn = is_nss_wifi_pending_stale(env);

        if pending_warn {
            add_check(
                &mut report,
                "wifi_nss_ppe",
                "warn",
                "Stale /etc/nss-wifi.pending detected (uptime > 120s): Wi-Fi NSS hang guard tripped; Wi-Fi fell back to host path",
                "Inspect 'logread -e nss-wifi'; remove /etc/nss-wifi.pending only after fixing firmware/driver and rebooting (NEVER restart nss-wifi live)",
            );
        } else if is_kernel_bool_true(&ath_off) && (nss_boot == "1" || nss_boot == "missing") {
            add_check(
                &mut report,
                "wifi_nss_ppe",
                "ok",
                &format!(
                    "Wi-Fi NSS offload active (ath11k nss_offload={ath_off}, nss boot={nss_boot}, hw_offload_flows={hw_offload_flows})"
                ),
                "",
            );
        } else {
            add_check(
                &mut report,
                "wifi_nss_ppe",
                "warn",
                &format!(
                    "Wi-Fi NSS offload inactive (ath11k nss_offload={ath_off}, nss boot={nss_boot})"
                ),
                "Verify kmod-nss-wifi-drv and /etc/init.d/nss-wifi boot logs",
            );
        }
    } else if detected_stack == "nss-ecm" {
        if wifi_nss_active {
            add_check(
                &mut report,
                "wifi_nss_ecm",
                "ok",
                &format!(
                    "NSS-ECM Wi-Fi offload detected (active ECM connections={hw_offload_flows})"
                ),
                "",
            );
        } else {
            add_check(
                &mut report,
                "wifi_nss_ecm",
                "info",
                "Wi-Fi NSS offload indicator not detected (ath11k nss_offload!=1 and no qca-nss-drv wifi stats)",
                "Verify firmware includes ath11k NSS Wi-Fi offload support if needed",
            );
        }
    }

    // 4. bridge-nf-call-iptables / ip6tables (ALL stacks)
    let bnf4 = read_sysctl(env, "net.bridge.bridge-nf-call-iptables");
    let bnf6 = read_sysctl(env, "net.bridge.bridge-nf-call-ip6tables");
    if bnf4.is_none() && bnf6.is_none() {
        add_check(
            &mut report,
            "bridge_nf_call",
            "ok",
            "br_netfilter bridge-nf-call sysctls not present (L2 bridge frames stay out of L3 netfilter)",
            "",
        );
    } else if bnf4.as_deref().unwrap_or("0") == "0" && bnf6.as_deref().unwrap_or("0") == "0" {
        add_check(
            &mut report,
            "bridge_nf_call",
            "ok",
            "bridge-nf-call-iptables=0 and bridge-nf-call-ip6tables=0 (PPE/NSS bridge isolation preserved)",
            "",
        );
    } else {
        let lvl = if detected_stack == "ppe-nss" {
            "error"
        } else {
            "warn"
        };
        add_check(
            &mut report,
            "bridge_nf_call",
            lvl,
            &format!(
                "bridge-nf-call is enabled (iptables={}, ip6tables={}), breaking NSS bridge zone isolation and PPE switchdev",
                bnf4.as_deref().unwrap_or("unset"),
                bnf6.as_deref().unwrap_or("unset")
            ),
            "Set net.bridge.bridge-nf-call-iptables=0 and net.bridge.bridge-nf-call-ip6tables=0 in /etc/sysctl.conf",
        );
    }

    // 5. NAT66 conflict check (ppe-nss)
    if detected_stack == "ppe-nss" && platform::command_exists(env, "nft") {
        let fw4_rules = platform::run_command_output(env, "nft", &["list", "table", "inet", "fw4"])
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        if has_nat66_masquerade(&fw4_rules) {
            add_check(
                &mut report,
                "nat66_conflict",
                "warn",
                "IPv6 masquerade (NAT66) detected in table inet fw4; nss_flow.c rejects NAT66 Wi-Fi offload on ppe-nss",
                "Disable IPv6 masquerading (masq6) in firewall zones and use native IPv6 PD routing",
            );
        } else {
            add_check(
                &mut report,
                "nat66_conflict",
                "ok",
                "No IPv6 NAT66 masquerade detected in table inet fw4",
                "",
            );
        }
    }

    // 6. Single-arm sysctls & IPv6 nd-redirect drop check (when single-arm gw active)
    if !cfg.single_arm_devs.is_empty() {
        let mut bad: Vec<String> = Vec::new();
        for dev in &cfg.single_arm_devs {
            let sr = read_sysctl(env, &format!("net.ipv4.conf.{dev}.send_redirects"));
            let ar4 = read_sysctl(env, &format!("net.ipv4.conf.{dev}.accept_redirects"));
            let ar6 = read_sysctl(env, &format!("net.ipv6.conf.{dev}.accept_redirects"));
            let rpf = read_sysctl(env, &format!("net.ipv4.conf.{dev}.rp_filter"));
            let svm = read_sysctl(env, &format!("net.ipv4.conf.{dev}.src_valid_mark"));

            if sr.as_deref() != Some("0") {
                bad.push(format!(
                    "{dev}.send_redirects={}",
                    sr.as_deref().unwrap_or("unset")
                ));
            }
            if ar4.as_deref() != Some("0") {
                bad.push(format!(
                    "{dev}.accept_redirects(v4)={}",
                    ar4.as_deref().unwrap_or("unset")
                ));
            }
            if ar6.as_deref() != Some("0") {
                bad.push(format!(
                    "{dev}.accept_redirects(v6)={}",
                    ar6.as_deref().unwrap_or("unset")
                ));
            }
            if !matches!(rpf.as_deref(), Some("2" | "0")) {
                bad.push(format!(
                    "{dev}.rp_filter={}",
                    rpf.as_deref().unwrap_or("unset")
                ));
            }
            if svm.as_deref() != Some("1") {
                bad.push(format!(
                    "{dev}.src_valid_mark={}",
                    svm.as_deref().unwrap_or("unset")
                ));
            }
        }

        if platform::command_exists(env, "nft") {
            let mut os_tbl = platform::run_command_output(
                env,
                "nft",
                &["list", "chain", "inet", "opensplit", "output"],
            )
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();

            if os_tbl.trim().is_empty() {
                os_tbl = platform::run_command_output(
                    env,
                    "nft",
                    &["list", "table", "inet", "opensplit"],
                )
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            }

            if !os_tbl.trim().is_empty() && !os_tbl.contains("nd-redirect") {
                bad.push("missing_icmpv6_nd_redirect_drop".to_string());
            }
        }

        if bad.is_empty() {
            add_check(
                &mut report,
                "single_arm_sysctl",
                "ok",
                &format!(
                    "Single-arm sysctls and IPv6 nd-redirect drop verified for: {}",
                    cfg.single_arm_devs.join(" ")
                ),
                "",
            );
        } else {
            add_check(
                &mut report,
                "single_arm_sysctl",
                "error",
                &format!("Single-arm sysctl/redirect guard incomplete: {}", bad.join(" ")),
                "Run 'opensplit reload' to apply /etc/sysctl.d/90-opensplit.conf and table inet opensplit output chain",
            );
        }
    }

    // 7. conntrack CLI availability
    if platform::command_exists(env, "conntrack") {
        add_check(
            &mut report,
            "conntrack_cli",
            "ok",
            "conntrack CLI is installed (targeted per-gateway mark teardown enabled)",
            "",
        );
    } else {
        add_check(
            &mut report,
            "conntrack_cli",
            "warn",
            "conntrack CLI is not installed; failover cannot immediately tear down stale [OFFLOAD] gateway flows",
            "Install package 'conntrack' (apk add conntrack or opkg install conntrack)",
        );
    }

    // 8. dnsmasq nftset support (when GeoSite/domain rules exist)
    if has_domain_rules(cfg) {
        let dnsmasq_ok = platform::command_exists(env, "dnsmasq")
            && platform::run_command_output(env, "dnsmasq", &["--version"])
                .ok()
                .map(|o| {
                    let combined = format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    );
                    combined.to_ascii_lowercase().contains("nftset")
                })
                .unwrap_or(false);
        if dnsmasq_ok {
            add_check(
                &mut report,
                "dnsmasq_nftset",
                "ok",
                "dnsmasq-full with nftset support is available",
                "",
            );
        } else {
            add_check(
                &mut report,
                "dnsmasq_nftset",
                "warn",
                "dnsmasq lacks nftset support; GeoSite and inline domain rules will be inactive",
                "Replace dnsmasq with dnsmasq-full (apk add dnsmasq-full or opkg install dnsmasq-full)",
            );
        }
    }

    report.status = if report.summary.error > 0 {
        "error".to_string()
    } else if report.summary.warn > 0 {
        "warn".to_string()
    } else {
        "ok".to_string()
    };

    report
}

/// Convert an `NssCheckReport` into the compact `NssSummary` used inside `state.json`.
pub fn nss_summary_from_report(report: &NssCheckReport) -> NssSummary {
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    for item in &report.checks {
        if item.level == "warn" {
            warnings.push(item.message.clone());
        } else if item.level == "error" {
            errors.push(item.message.clone());
        }
    }
    NssSummary {
        configured_mode: report.configured_mode.clone(),
        detected_stack: report.detected_stack.clone(),
        status: report.status.clone(),
        wifi_nss_active: report.wifi_nss_active,
        hw_offload_flows: report.hw_offload_flows,
        warnings,
        errors,
    }
}

/// Format a human-readable `check-nss` report matching `nss.sh`.
pub fn format_check_nss_human(report: &NssCheckReport) -> String {
    let mut out = String::new();
    out.push_str("OpenSplit Qualcomm PPE/NSS Compatibility Doctor\n");
    out.push_str("===============================================\n");
    out.push_str(&format!("Configured Mode : {}\n", report.configured_mode));
    out.push_str(&format!("Detected Stack  : {}\n", report.detected_stack));
    out.push_str(&format!("Overall Status  : {}\n", report.status));
    out.push_str(&format!("Wi-Fi NSS Active: {}\n", report.wifi_nss_active));
    out.push_str(&format!("HW Offload Flows: {}\n", report.hw_offload_flows));
    out.push_str(&format!(
        "Summary         : ok={} info={} warn={} error={}\n",
        report.summary.ok, report.summary.info, report.summary.warn, report.summary.error
    ));
    out.push_str("\nChecks:\n");
    for item in &report.checks {
        let lvl = item.level.to_ascii_uppercase();
        out.push_str(&format!(
            "  [{lvl:<5}] {:<28} {}\n",
            item.id, item.message
        ));
        if !item.remediation.is_empty() {
            out.push_str(&format!("          Remediation: {}\n", item.remediation));
        }
    }
    out
}

/// Write `${SYS_ROOT}/etc/sysctl.d/90-opensplit.conf` when single-arm gateways are active
/// (and remove it otherwise). Applies live via `sysctl` only when `SYS_ROOT` is empty.
pub fn apply_single_arm_sysctls(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    if cfg.single_arm_devs.is_empty() {
        return remove_single_arm_sysctls(env);
    }

    let sysctl_file = env.sys_path("/etc/sysctl.d/90-opensplit.conf");
    let mut buf = String::from(
        "# Auto-generated by OpenSplit for single-arm bypass gateway topology\n\
         # NOTE: OpenSplit NEVER sets net.bridge.bridge-nf-call-* or modifies fw4 offload.\n\
         net.ipv4.conf.all.send_redirects = 0\n\
         net.ipv4.conf.default.send_redirects = 0\n\
         net.ipv4.conf.all.accept_redirects = 0\n\
         net.ipv6.conf.all.accept_redirects = 0\n\
         net.ipv4.conf.all.rp_filter = 2\n\
         net.ipv4.conf.all.src_valid_mark = 1\n\
         net.netfilter.nf_conntrack_tcp_be_liberal = 1\n",
    );

    for dev in &cfg.single_arm_devs {
        if !is_valid_iface(dev) {
            log::warn(&format!(
                "Skipping invalid single-arm device name for sysctl: {dev}"
            ));
            continue;
        }
        buf.push_str(&format!(
            "net.ipv4.conf.{dev}.send_redirects = 0\n\
             net.ipv4.conf.{dev}.accept_redirects = 0\n\
             net.ipv6.conf.{dev}.accept_redirects = 0\n\
             net.ipv4.conf.{dev}.rp_filter = 2\n\
             net.ipv4.conf.{dev}.src_valid_mark = 1\n"
        ));
    }

    if env.dry_run {
        log::info(&format!(
            "[dry-run] Would write {} for single-arm devs: {}",
            sysctl_file.display(),
            cfg.single_arm_devs.join(" ")
        ));
        return Ok(());
    }

    atomic_write(&sysctl_file, buf.as_bytes())?;
    log::info(&format!(
        "Wrote single-arm sysctl config: {} (devs: {})",
        sysctl_file.display(),
        cfg.single_arm_devs.join(" ")
    ));

    if !env.has_sys_root() && platform::command_exists(env, "sysctl") {
        let file_arg = sysctl_file.to_string_lossy().into_owned();
        let applied_file = platform::run_command_output(env, "sysctl", &["-p", &file_arg])
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !applied_file {
            for line in buf.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once('=') {
                    let kv = format!("{}={}", k.trim(), v.trim());
                    let _ = platform::run_command_output(env, "sysctl", &["-w", &kv]);
                }
            }
        }
    }

    Ok(())
}

/// Remove `${SYS_ROOT}/etc/sysctl.d/90-opensplit.conf` when present.
pub fn remove_single_arm_sysctls(env: &AppEnv) -> Result<()> {
    if env.dry_run {
        return Ok(());
    }
    let sysctl_file = env.sys_path("/etc/sysctl.d/90-opensplit.conf");
    if sysctl_file.exists() {
        if let Err(err) = fs::remove_file(&sysctl_file) {
            if err.kind() != std::io::ErrorKind::NotFound {
                log::warn(&format!(
                    "Failed to remove {}: {err}",
                    sysctl_file.display()
                ));
            }
        } else {
            log::info(&format!(
                "Removed single-arm sysctl config: {}",
                sysctl_file.display()
            ));
        }
    }
    Ok(())
}

/// Enable live conntrack flow accounting (`net.netfilter.nf_conntrack_acct=1`) so
/// offloaded flows report accurate counters. Never modifies `fw4` or `90-opensplit.conf`.
pub fn enable_conntrack_acct(env: &AppEnv) -> Result<()> {
    if env.dry_run || env.has_sys_root() {
        return Ok(());
    }
    let acct_proc = Path::new("/proc/sys/net/netfilter/nf_conntrack_acct");
    if acct_proc.exists() {
        let cur = read_trimmed_file(acct_proc).unwrap_or_default();
        if cur != "1" {
            if platform::command_exists(env, "sysctl") {
                let _ = platform::run_command_output(
                    env,
                    "sysctl",
                    &["-w", "net.netfilter.nf_conntrack_acct=1"],
                );
            } else {
                let _ = fs::write(acct_proc, b"1\n");
            }
        }
    }
    Ok(())
}

/// Tear down stale conntrack entries carrying `<gw_mark>/<mark_mask>` on failover.
/// Falls back ONLY when `conntrack` CLI is unavailable.
pub fn defunct_gateway(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    fam: IpFamily,
    gw_mark: u32,
    mark_mask: u32,
) -> Result<()> {
    let stack = detect_stack(env, cfg);
    let ct_fam = match fam {
        IpFamily::V4 => "ipv4",
        IpFamily::V6 => "ipv6",
    };
    let gw_mark_hex = format_hex32(gw_mark);
    let mark_mask_hex = format_hex32(mark_mask);
    let mark_arg = format!("{gw_mark_hex}/{mark_mask_hex}");

    if env.dry_run {
        log::info(&format!(
            "[dry-run] Would flush {ct_fam} conntrack mark {mark_arg} (stack={stack})"
        ));
        return Ok(());
    }

    if platform::command_exists(env, "conntrack") {
        log::info(&format!(
            "Flushing {ct_fam} conntrack entries with mark {mark_arg}"
        ));
        let _ = platform::run_command_output(
            env,
            "conntrack",
            &["-f", ct_fam, "-D", "--mark", &mark_arg],
        );
        return Ok(());
    }

    match stack.as_str() {
        "nss-ecm" => {
            let defunct_path = env.sys_path("/sys/kernel/debug/ecm/ecm_db/defunct_all");
            if defunct_path.exists() {
                log::warn("conntrack CLI not installed; falling back to NSS-ECM defunct_all");
                if let Err(err) = fs::write(&defunct_path, b"1\n") {
                    log::warn(&format!(
                        "Failed to write {}: {err}",
                        defunct_path.display()
                    ));
                }
            } else {
                log::warn(&format!(
                    "conntrack CLI not installed and {} unavailable; stale ECM flows will age out naturally",
                    defunct_path.display()
                ));
            }
        }
        "ppe-nss" => {
            log::warn(
                "conntrack CLI not installed on ppe-nss; install 'conntrack' for instant failover teardown (flows will idle-timeout in ~30s)",
            );
        }
        _ => {
            log::warn("conntrack CLI not installed; stale failover flows will time out naturally");
        }
    }

    Ok(())
}

/// Flush stale proxy-marked conntrack flows for all enabled `bypass_device` entries.
pub fn defunct_bypass_devices(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    let gw_marks: Vec<String> = cfg
        .enabled_gateways()
        .into_iter()
        .filter(|g| g.fwmark != 0)
        .map(|g| format_hex32(g.fwmark))
        .collect();
    if gw_marks.is_empty() || !platform::command_exists(env, "conntrack") {
        return Ok(());
    }

    let mut bd_v4: BTreeSet<String> = BTreeSet::new();
    let mut bd_v6: BTreeSet<String> = BTreeSet::new();
    let mut bd_macs: BTreeSet<String> = BTreeSet::new();

    for bd in &cfg.bypass_devices {
        if !bd.enabled {
            continue;
        }
        if !bd.mac.is_empty()
            && let Some(m) = normalize_mac(&bd.mac)
        {
            bd_macs.insert(m);
        }
        if !bd.ipv4.is_empty() {
            if let Some(ip) = bd.ipv4.strip_suffix("/32") {
                if is_valid_ipv4(ip) {
                    bd_v4.insert(ip.to_string());
                }
            } else if !bd.ipv4.contains('/') && is_valid_ipv4(&bd.ipv4) {
                bd_v4.insert(bd.ipv4.clone());
            }
        }
        if !bd.ipv6.is_empty() {
            if let Some(ip) = bd.ipv6.strip_suffix("/128") {
                if let Some(addr) = parse_strict_ipv6(ip) {
                    bd_v6.insert(addr.to_string());
                }
            } else if !bd.ipv6.contains('/')
                && let Some(addr) = parse_strict_ipv6(&bd.ipv6)
            {
                bd_v6.insert(addr.to_string());
            }
        }
    }

    if !bd_macs.is_empty() && platform::command_exists(env, "ip") {
        if let Ok(out4) = platform::run_command_output(env, "ip", &["-4", "neigh", "show"])
            && out4.status.success()
        {
            let text4 = String::from_utf8_lossy(&out4.stdout);
            for line in text4.lines() {
                if let Some((ip_tok, mac)) = parse_neigh_ip_and_mac(line)
                    && bd_macs.contains(&mac)
                    && is_valid_ipv4(&ip_tok)
                {
                    bd_v4.insert(ip_tok);
                }
            }
        }

        if let Ok(out6) = platform::run_command_output(env, "ip", &["-6", "neigh", "show"])
            && out6.status.success()
        {
            let text6 = String::from_utf8_lossy(&out6.stdout);
            for line in text6.lines() {
                if let Some((ip_tok, mac)) = parse_neigh_ip_and_mac(line)
                    && bd_macs.contains(&mac)
                {
                    let bare = ip_tok.split('%').next().unwrap_or("");
                    if let Some(addr) = parse_strict_ipv6(bare)
                        && !is_ipv6_link_local(addr)
                    {
                        bd_v6.insert(addr.to_string());
                    }
                }
            }
        }
    }

    if bd_v4.is_empty() && bd_v6.is_empty() {
        return Ok(());
    }

    if env.dry_run {
        log::info("[dry-run] Would flush stale proxy conntrack entries for bypass devices");
        return Ok(());
    }

    let mask_hex = &cfg.global.mark_mask_hex;
    for gw_mark_hex in &gw_marks {
        let mark_arg = format!("{gw_mark_hex}/{mask_hex}");
        for ip in &bd_v4 {
            let _ = platform::run_command_output(
                env,
                "conntrack",
                &["-f", "ipv4", "-D", "-s", ip, "--mark", &mark_arg],
            );
        }
        for ip in &bd_v6 {
            let _ = platform::run_command_output(
                env,
                "conntrack",
                &["-f", "ipv6", "-D", "-s", ip, "--mark", &mark_arg],
            );
        }
    }

    Ok(())
}

/// Read a sysctl value from `${SYS_ROOT}/proc/sys/...`.
/// Falls back to `sysctl -n` ONLY when `OPENSPLIT_SYS_ROOT` is empty/unset/`/`.
fn read_sysctl(env: &AppEnv, key: &str) -> Option<String> {
    let proc_path = env.sys_path(&format!("/proc/sys/{}", key.replace('.', "/")));
    if let Some(val) = read_trimmed_file(&proc_path) {
        return Some(val);
    }

    if !env.has_sys_root()
        && platform::command_exists(env, "sysctl")
        && let Ok(out) = platform::run_command_output(env, "sysctl", &["-n", key])
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(first_line) = stdout.lines().next() {
            let trimmed: String = first_line
                .chars()
                .filter(|c| !matches!(c, ' ' | '\t' | '\r'))
                .collect();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }

    None
}

fn read_trimmed_file(path: &Path) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let first_line = content.lines().next().unwrap_or("");
    let trimmed: String = first_line
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
        .collect();
    Some(trimmed)
}

fn is_kernel_bool_true(val: &str) -> bool {
    matches!(val.trim(), "1" | "Y" | "y" | "true" | "TRUE")
}

fn is_nss_wifi_pending_stale(env: &AppEnv) -> bool {
    if !env.sys_path("/etc/nss-wifi.pending").exists() {
        return false;
    }
    platform::uptime_secs(env).unwrap_or(999) > 120
}

fn has_debug_entry(debug_dir: &Path, suffix: &str, child: &str) -> bool {
    let Ok(entries) = fs::read_dir(debug_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(name_str) = name.to_str()
            && name_str.ends_with(suffix)
            && entry.path().join(child).exists()
        {
            return true;
        }
    }
    false
}

fn read_nss_boot_values(env: &AppEnv) -> Vec<String> {
    let mut vals = Vec::new();
    let debug_dir = env.sys_path("/sys/kernel/debug");
    let Ok(entries) = fs::read_dir(debug_dir) else {
        return vals;
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(name_str) = name.to_str()
            && name_str.ends_with(".nss")
        {
            let boot_path = entry.path().join("boot");
            if boot_path.exists() {
                paths.push(boot_path);
            }
        }
    }
    paths.sort();
    for p in paths {
        if let Some(v) = read_trimmed_file(&p) {
            vals.push(v);
        }
    }
    vals
}

fn dir_has_entries(dir: &Path) -> bool {
    let Ok(mut entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.next().is_some()
}

fn count_lines_containing(content: &str, needle: &str) -> u64 {
    content
        .lines()
        .filter(|line| line.contains(needle))
        .count() as u64
}

fn has_nat66_masquerade(fw4_output: &str) -> bool {
    for line in fw4_output.lines() {
        if !line.contains("masquerade") {
            continue;
        }
        if line.contains("ip6") || line.contains("meta nfproto ipv6") {
            return true;
        }
    }
    false
}

fn has_domain_rules(cfg: &OpenSplitConfig) -> bool {
    for r in cfg.opensplit_uci.list_sections("rule") {
        if !cfg.opensplit_uci.get_bool(&r, "enabled", true) {
            continue;
        }
        if !cfg.opensplit_uci.get_list(&r, "geosite").is_empty()
            || !cfg.opensplit_uci.get_list(&r, "domain").is_empty()
        {
            return true;
        }
    }
    false
}

fn add_check(
    report: &mut NssCheckReport,
    id: &str,
    level: &str,
    message: &str,
    remediation: &str,
) {
    match level {
        "ok" => report.summary.ok += 1,
        "info" => report.summary.info += 1,
        "warn" => report.summary.warn += 1,
        "error" => report.summary.error += 1,
        _ => {}
    }
    report.checks.push(NssCheckItem {
        id: id.to_string(),
        level: level.to_string(),
        message: message.to_string(),
        remediation: remediation.to_string(),
    });
}

fn parse_neigh_ip_and_mac(line: &str) -> Option<(String, String)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 {
        return None;
    }
    let ip_tok = tokens[0].to_string();
    for i in 1..tokens.len().saturating_sub(1) {
        if tokens[i] == "lladdr"
            && let Some(mac) = normalize_mac(tokens[i + 1])
        {
            return Some((ip_tok, mac));
        }
    }
    None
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
            "opensplit_nss_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap().flatten() {
            let src_path = entry.path();
            let dst_path = dst.join(entry.file_name());
            if src_path.is_dir() {
                copy_dir_recursive(&src_path, &dst_path);
            } else {
                fs::copy(&src_path, &dst_path).unwrap();
            }
        }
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

    fn write_sysctl_proc(sys_root: &Path, key: &str, val: &str) {
        let path = sys_root.join("proc").join("sys").join(key.replace('.', "/"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, format!("{val}\n")).unwrap();
    }

    fn setup_sandbox(
        label: &str,
        sys_fixture: Option<&str>,
        opensplit_uci: &str,
        firewall_uci: &str,
    ) -> (PathBuf, AppEnv) {
        let tmp = make_temp_dir(label);
        let sys_root = tmp.join("sysroot");
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        let bin_dir = tmp.join("bin");
        fs::create_dir_all(&sys_root).unwrap();
        fs::create_dir_all(&uci_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        if let Some(fix) = sys_fixture {
            copy_dir_recursive(&fixtures_dir().join(fix), &sys_root);
        }
        fs::copy(
            fixtures_dir().join("uci").join(opensplit_uci),
            uci_dir.join("opensplit"),
        )
        .unwrap();
        fs::copy(
            fixtures_dir().join("uci").join(firewall_uci),
            uci_dir.join("firewall"),
        )
        .unwrap();
        fs::copy(
            fixtures_dir().join("uci").join("dhcp_default"),
            uci_dir.join("dhcp"),
        )
        .unwrap();

        // Install default healthy mock tools
        write_mock_script(&bin_dir, "conntrack", "#!/bin/sh\nexit 0\n");
        write_mock_script(
            &bin_dir,
            "dnsmasq",
            "#!/bin/sh\necho 'Dnsmasq version 2.90  Compile time options: IPv6 GNU-getopt no-DBus no-i18n IDN2 DHCP DHCPv6 no-Lua TFTP conntrack ipset nftset auth DNSSEC loop-detect inotify dumpfile'\n",
        );
        write_mock_script(
            &bin_dir,
            "nft",
            "#!/bin/sh\ncase \"$*\" in\n*\"list table inet fw4\"*) echo 'table inet fw4 { }' ;;\n*\"list chain inet opensplit output\"*) echo 'table inet opensplit { chain output { icmpv6 type nd-redirect drop } }' ;;\nesac\nexit 0\n",
        );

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

        (tmp, AppEnv::from_map(&map))
    }

    fn find_check<'a>(report: &'a NssCheckReport, id: &str) -> Option<&'a NssCheckItem> {
        report.checks.iter().find(|c| c.id == id)
    }

    #[test]
    fn detects_all_offload_stacks_and_checks_healthy_ppe_nss() {
        let (tmp, env) = setup_sandbox(
            "ppe_ok",
            Some("sys_ppe_nss_ok"),
            "opensplit_dedicated",
            "firewall_ppe_ok",
        );
        write_sysctl_proc(&env.sys_root.clone().unwrap(), "net.bridge.bridge-nf-call-iptables", "0");
        write_sysctl_proc(
            &env.sys_root.clone().unwrap(),
            "net.bridge.bridge-nf-call-ip6tables",
            "0",
        );

        let cfg = OpenSplitConfig::load(&env).unwrap();
        assert_eq!(detect_stack(&env, &cfg), "ppe-nss");

        let report = check_nss(&env, &cfg);
        assert_eq!(report.detected_stack, "ppe-nss");
        assert_eq!(report.status, "ok");
        assert!(report.wifi_nss_active);
        assert_eq!(report.hw_offload_flows, 3);
        assert_eq!(report.summary.error, 0);
        assert_eq!(report.summary.warn, 0);
        assert_eq!(
            find_check(&report, "fw4_flow_offloading").unwrap().level,
            "ok"
        );
        assert_eq!(find_check(&report, "wifi_nss_ppe").unwrap().level, "ok");
        assert_eq!(find_check(&report, "bridge_nf_call").unwrap().level, "ok");
        assert_eq!(find_check(&report, "dnsmasq_nftset").unwrap().level, "ok");

        // Verify ath11k nss_offload='Y' also registers active/ok
        let ath_param = env
            .sys_path("/sys/module/ath11k/parameters/nss_offload");
        fs::write(&ath_param, "Y\n").unwrap();
        let report_y = check_nss(&env, &cfg);
        assert_eq!(report_y.status, "ok");
        assert!(report_y.wifi_nss_active);
        assert!(
            find_check(&report_y, "wifi_nss_ppe")
                .unwrap()
                .message
                .contains("nss_offload=Y")
        );

        // Verify nss_mode='off' override
        let mut off_cfg = cfg.clone();
        off_cfg.global.nss_mode = "off".to_string();
        assert_eq!(detect_stack(&env, &off_cfg), "off");
        let off_rep = check_nss(&env, &off_cfg);
        assert_eq!(off_rep.status, "ok");
        assert_eq!(off_rep.checks.len(), 1);
        assert_eq!(off_rep.checks[0].id, "nss_mode_off");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ppe_nss_reports_errors_and_warnings_properly() {
        let (tmp, env) = setup_sandbox(
            "ppe_err",
            Some("sys_ppe_nss_ok"),
            "opensplit_dedicated",
            "firewall_ppe_bad",
        );
        let sys_root = env.sys_root.clone().unwrap();
        write_sysctl_proc(&sys_root, "net.bridge.bridge-nf-call-iptables", "1");
        write_sysctl_proc(&sys_root, "net.bridge.bridge-nf-call-ip6tables", "0");
        fs::create_dir_all(sys_root.join("etc")).unwrap();
        fs::write(sys_root.join("etc/nss-wifi.pending"), "pending\n").unwrap();

        let bin_dir = env.bin_path.clone().unwrap();
        write_mock_script(
            &bin_dir,
            "nft",
            "#!/bin/sh\necho 'table inet fw4 { chain srcnat { meta nfproto ipv6 masquerade } }'\n",
        );

        let cfg = OpenSplitConfig::load(&env).unwrap();
        let report = check_nss(&env, &cfg);
        assert_eq!(report.status, "error");
        assert_eq!(
            find_check(&report, "fw4_flow_offloading").unwrap().level,
            "error"
        );
        assert_eq!(
            find_check(&report, "bridge_nf_call").unwrap().level,
            "error"
        );
        assert_eq!(find_check(&report, "wifi_nss_ppe").unwrap().level, "warn");
        assert_eq!(find_check(&report, "nat66_conflict").unwrap().level, "warn");

        let summary = nss_summary_from_report(&report);
        assert_eq!(summary.errors.len(), 2);
        assert_eq!(summary.warnings.len(), 2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn nss_ecm_and_generic_stack_checks_match_semantics() {
        let (tmp, env) = setup_sandbox(
            "ecm_ok",
            Some("sys_nss_ecm_ok"),
            "opensplit_dedicated",
            "firewall_ecm_ok",
        );
        let cfg = OpenSplitConfig::load(&env).unwrap();
        assert_eq!(detect_stack(&env, &cfg), "nss-ecm");
        let rep_ok = check_nss(&env, &cfg);
        assert_eq!(rep_ok.status, "ok");
        assert_eq!(
            find_check(&rep_ok, "fw4_flow_offloading_conflict")
                .unwrap()
                .level,
            "ok"
        );

        // Bad fw4 offloading on nss-ecm errors
        fs::copy(
            fixtures_dir().join("uci").join("firewall_ecm_bad"),
            env.uci_path("firewall"),
        )
        .unwrap();
        let cfg_bad = OpenSplitConfig::load(&env).unwrap();
        let rep_bad = check_nss(&env, &cfg_bad);
        assert_eq!(rep_bad.status, "error");
        assert_eq!(
            find_check(&rep_bad, "fw4_flow_offloading_conflict")
                .unwrap()
                .level,
            "error"
        );

        // Generic stack when sysroot has neither ppe nor ecm
        let (tmp_gen, env_gen) =
            setup_sandbox("generic", None, "opensplit_dedicated", "firewall_ecm_ok");
        let cfg_gen = OpenSplitConfig::load(&env_gen).unwrap();
        assert_eq!(detect_stack(&env_gen, &cfg_gen), "generic");

        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&tmp_gen);
    }

    #[test]
    fn read_sysctl_never_falls_back_to_sysctl_cli_when_sys_root_non_empty() {
        let (tmp, env) = setup_sandbox(
            "sysctl_isolation",
            Some("sys_ppe_nss_ok"),
            "opensplit_dedicated",
            "firewall_ppe_ok",
        );
        // Mock sysctl CLI returns "1" for everything, but SYS_ROOT is non-empty and
        // /proc/sys/net/bridge/* does not exist inside SYS_ROOT -> must NOT call sysctl -n!
        let bin_dir = env.bin_path.clone().unwrap();
        let sysctl_log = tmp.join("sysctl_calls.log");
        write_mock_script(
            &bin_dir,
            "sysctl",
            &format!(
                "#!/bin/sh\necho \"$*\" >> \"{}\"\necho 1\n",
                sysctl_log.to_string_lossy().replace('\\', "/")
            ),
        );

        assert_eq!(read_sysctl(&env, "net.bridge.bridge-nf-call-iptables"), None);
        assert!(!sysctl_log.exists());

        let cfg = OpenSplitConfig::load(&env).unwrap();
        let report = check_nss(&env, &cfg);
        assert_eq!(find_check(&report, "bridge_nf_call").unwrap().level, "ok");
        assert!(!sysctl_log.exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn single_arm_sysctls_write_check_and_remove() {
        let (tmp, env) = setup_sandbox(
            "single_arm",
            Some("sys_ppe_nss_ok"),
            "opensplit_single_arm",
            "firewall_ppe_ok",
        );
        let cfg = OpenSplitConfig::load(&env).unwrap();
        assert_eq!(cfg.single_arm_devs, vec!["br-lan"]);

        apply_single_arm_sysctls(&env, &cfg).unwrap();
        let conf_path = env.sys_path("/etc/sysctl.d/90-opensplit.conf");
        assert!(conf_path.is_file());
        let txt = fs::read_to_string(&conf_path).unwrap();
        assert!(txt.contains("net.ipv4.conf.br-lan.send_redirects = 0"));
        assert!(txt.contains("net.ipv4.conf.br-lan.rp_filter = 2"));
        assert!(txt.contains("net.ipv4.conf.br-lan.src_valid_mark = 1"));
        assert!(txt.contains("net.netfilter.nf_conntrack_tcp_be_liberal = 1"));

        // Populate matching sysctls in SYS_ROOT -> single_arm_sysctl check passes
        let sys_root = env.sys_root.clone().unwrap();
        write_sysctl_proc(&sys_root, "net.ipv4.conf.br-lan.send_redirects", "0");
        write_sysctl_proc(&sys_root, "net.ipv4.conf.br-lan.accept_redirects", "0");
        write_sysctl_proc(&sys_root, "net.ipv6.conf.br-lan.accept_redirects", "0");
        write_sysctl_proc(&sys_root, "net.ipv4.conf.br-lan.rp_filter", "2");
        write_sysctl_proc(&sys_root, "net.ipv4.conf.br-lan.src_valid_mark", "1");
        let rep = check_nss(&env, &cfg);
        assert_eq!(find_check(&rep, "single_arm_sysctl").unwrap().level, "ok");

        remove_single_arm_sysctls(&env).unwrap();
        assert!(!conf_path.exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn defunct_gateway_and_bypass_devices_respect_conntrack_and_fallbacks() {
        // 1. With conntrack available
        let (tmp1, env1) = setup_sandbox(
            "defunct_ct",
            Some("sys_ppe_nss_ok"),
            "opensplit_dedicated",
            "firewall_ppe_ok",
        );
        let ct_log = tmp1.join("ct.log");
        let bin_dir = env1.bin_path.clone().unwrap();
        write_mock_script(
            &bin_dir,
            "conntrack",
            &format!(
                "#!/bin/sh\necho \"conntrack $*\" >> \"{}\"\n",
                ct_log.to_string_lossy().replace('\\', "/")
            ),
        );
        write_mock_script(
            &bin_dir,
            "ip",
            "#!/bin/sh\ncase \"$*\" in\n*\"-4 neigh\"*) echo '192.168.1.201 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE' ;;\n*\"-6 neigh\"*) echo '240e:3b4:1234:5600::201 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE' ; echo 'fe80::1 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE' ;;\nesac\n",
        );
        let cfg1 = OpenSplitConfig::load(&env1).unwrap();
        defunct_gateway(&env1, &cfg1, IpFamily::V4, 0x0001_0000, 0x00ff_0000).unwrap();
        defunct_gateway(&env1, &cfg1, IpFamily::V6, 0x0001_0000, 0x00ff_0000).unwrap();
        defunct_bypass_devices(&env1, &cfg1).unwrap();

        let log_txt = fs::read_to_string(&ct_log).unwrap();
        assert!(log_txt.contains("conntrack -f ipv4 -D --mark 0x00010000/0x00ff0000"));
        assert!(log_txt.contains("conntrack -f ipv6 -D --mark 0x00010000/0x00ff0000"));
        assert!(log_txt.contains("conntrack -f ipv4 -D -s 192.168.1.100 --mark 0x00010000/0x00ff0000"));
        assert!(log_txt.contains("conntrack -f ipv4 -D -s 192.168.1.201 --mark 0x00010000/0x00ff0000"));
        assert!(log_txt.contains("conntrack -f ipv6 -D -s fd00:1::200 --mark 0x00010000/0x00ff0000"));
        assert!(log_txt.contains("conntrack -f ipv6 -D -s 240e:3b4:1234:5600::201 --mark 0x00010000/0x00ff0000"));
        assert!(!log_txt.contains("fe80::1"));

        // 2. Without conntrack on nss-ecm -> writes 1 to defunct_all
        let (tmp2, mut env2) = setup_sandbox(
            "defunct_ecm",
            Some("sys_nss_ecm_ok"),
            "opensplit_dedicated",
            "firewall_ecm_ok",
        );
        fs::remove_file(env2.bin_path.as_ref().unwrap().join("conntrack")).unwrap();
        // Ensure no host conntrack interferes if absent, or only test when conntrack absent in bin_path
        // Note: on Windows host, conntrack is absent; on Linux, skip if host conntrack exists in PATH
        if !platform::command_exists(&env2, "conntrack") {
            let cfg2 = OpenSplitConfig::load(&env2).unwrap();
            let defunct_file = env2.sys_path("/sys/kernel/debug/ecm/ecm_db/defunct_all");
            assert_eq!(fs::read_to_string(&defunct_file).unwrap().trim(), "0");
            defunct_gateway(&env2, &cfg2, IpFamily::V4, 0x0001_0000, 0x00ff_0000).unwrap();
            assert_eq!(fs::read_to_string(&defunct_file).unwrap().trim(), "1");
        }
        env2.dry_run = true;
        let cfg2 = OpenSplitConfig::load(&env2).unwrap();
        defunct_gateway(&env2, &cfg2, IpFamily::V4, 0x0001_0000, 0x00ff_0000).unwrap();

        let _ = fs::remove_dir_all(&tmp1);
        let _ = fs::remove_dir_all(&tmp2);
    }
}
