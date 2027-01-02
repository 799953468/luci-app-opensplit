use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::config::{IpFamily, OpenSplitConfig, RuleConfig, resolve_effective_gateway};
use crate::env::{AppEnv, atomic_write_mode, ensure_dir};
use crate::error::Result;
use crate::geo::{
    clean_geosite_lines, effective_geo_dir, geo_file_domains, geo_sanitize_tag,
    load_geosite_domains, resolve_direct_dns_servers,
};
use crate::log;
use crate::net::{dns_server_family, normalize_dns_server};
use crate::platform;
use crate::types::DnsState;

const NFTSET_CONF_NAME: &str = "90-opensplit-geosite.conf";
const DNS_CONF_NAME: &str = "91-opensplit-dns.conf";
const MAX_DOMAINS_PER_LINE: usize = 8;
const MAX_LINE_BYTES: usize = 400;

/// Detect the active dnsmasq drop-in configuration directory.
/// Priority:
/// 1. `OPENSPLIT_DNSMASQ_DIR`
/// 2. `cfg.global.dnsmasq_conf_dir` (when non-empty and `!= "auto"`)
/// 3. UCI `dhcp.@dnsmasq[0].confdir`
/// 4. `${SYS_ROOT}/var/etc/dnsmasq.conf.*` (`conf-dir=...`)
/// 5. `${SYS_ROOT}/tmp/dnsmasq.d`
pub fn detect_dnsmasq_dir(env: &AppEnv, cfg: &OpenSplitConfig) -> PathBuf {
    if let Some(ref explicit) = env.dnsmasq_dir
        && !explicit.as_os_str().is_empty()
    {
        return explicit.clone();
    }

    let uci_dir = cfg.global.dnsmasq_conf_dir.trim();
    if !uci_dir.is_empty() && uci_dir != "auto" {
        return platform::normalize_path(uci_dir);
    }

    if let Some(ref dhcp_dir) = cfg.dhcp_confdir
        && !dhcp_dir.trim().is_empty()
    {
        return platform::normalize_path(dhcp_dir.trim());
    }

    let var_etc = env.sys_path("/var/etc");
    if let Ok(entries) = fs::read_dir(&var_etc) {
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("dnsmasq.conf."))
            })
            .collect();
        candidates.sort();

        for conf in candidates {
            if let Ok(content) = fs::read_to_string(&conf) {
                for line in content.lines() {
                    let trimmed = line.trim_end_matches('\r').trim();
                    if let Some(val) = trimmed.strip_prefix("conf-dir=") {
                        let dir = val.split(',').next().unwrap_or("").trim();
                        if !dir.is_empty() {
                            return platform::normalize_path(dir);
                        }
                    }
                }
            }
        }
    }

    env.sys_path("/tmp/dnsmasq.d")
}

/// Check whether system `dnsmasq --version` reports `nftset` compile-time support.
pub fn dnsmasq_supports_nftset(env: &AppEnv) -> bool {
    if !platform::command_exists(env, "dnsmasq") {
        return false;
    }
    let Ok(out) = platform::run_command_output(env, "dnsmasq", &["--version"]) else {
        return false;
    };
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    combined.to_ascii_lowercase().contains("nftset")
}

fn rule_applies_to_dns(rule: &RuleConfig) -> bool {
    if rule.geosite.is_empty() && rule.domain.is_empty() {
        return false;
    }
    if rule.proto == "icmp" {
        return false;
    }
    if !rule.dst_port.is_empty()
        || !rule.src_mac.is_empty()
        || !rule.src_ip.is_empty()
        || !rule.src_ip6.is_empty()
    {
        return false;
    }
    true
}

/// Resolve the effective active gateway and DNS server (`<ip>[%<dev>]#<port>`) for `target_gw`.
/// Returns `("direct", "")` if `target_gw` is `"direct"` or all fallback gateways are down.
pub fn resolve_gw_dns(env: &AppEnv, cfg: &OpenSplitConfig, target_gw: &str) -> (String, String) {
    if target_gw.is_empty() || target_gw == "direct" {
        return ("direct".to_string(), String::new());
    }

    let eff4 = resolve_effective_gateway(env, cfg, target_gw, IpFamily::V4);
    let eff6 = resolve_effective_gateway(env, cfg, target_gw, IpFamily::V6);

    if eff4 != "direct"
        && let Some(gw) = cfg.gateway(&eff4)
    {
        let dev_hint = (!gw.iface_dev.is_empty()).then_some(gw.iface_dev.as_str());
        if !gw.dns_server.is_empty()
            && let Some(fam) = dns_server_family(&gw.dns_server, dev_hint)
            && (fam == "v4" || (fam == "v6" && eff6 == eff4))
        {
            return (eff4, gw.dns_server.clone());
        }
        if !gw.ipv4.is_empty() {
            return (eff4, format!("{}#53", gw.ipv4));
        }
    }

    if eff6 != "direct"
        && let Some(gw) = cfg.gateway(&eff6)
    {
        let dev_hint = (!gw.iface_dev.is_empty()).then_some(gw.iface_dev.as_str());
        if !gw.dns_server.is_empty()
            && dns_server_family(&gw.dns_server, dev_hint) == Some("v6")
        {
            return (eff6, gw.dns_server.clone());
        }
        if !gw.ipv6.is_empty()
            && let Some(norm6) = normalize_dns_server(&gw.ipv6, dev_hint)
        {
            return (eff6, norm6);
        }
    }

    ("direct".to_string(), String::new())
}

fn emit_nftset_lines_with_suffix(out: &mut String, domains: &[String], suffix: &str) {
    let prefix = "nftset=";
    let mut buf = String::new();
    let mut count = 0usize;

    for d in domains {
        if d.is_empty() {
            continue;
        }
        let cand_len = buf.len() + 1 + d.len();
        let total_len = prefix.len() + cand_len + suffix.len();
        if count > 0 && (count >= MAX_DOMAINS_PER_LINE || total_len > MAX_LINE_BYTES) {
            out.push_str(prefix);
            out.push_str(&buf);
            out.push_str(suffix);
            out.push('\n');
            buf.clear();
            buf.push('/');
            buf.push_str(d);
            count = 1;
        } else {
            buf.push('/');
            buf.push_str(d);
            count += 1;
        }
    }

    if count > 0 {
        out.push_str(prefix);
        out.push_str(&buf);
        out.push_str(suffix);
        out.push('\n');
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum NftTargetList {
    One(usize),
    Many(Vec<usize>),
}

impl NftTargetList {
    fn push_unique(&mut self, tid: usize) {
        match self {
            Self::One(existing) => {
                if *existing != tid {
                    *self = Self::Many(vec![*existing, tid]);
                }
            }
            Self::Many(list) => {
                if !list.contains(&tid) {
                    list.push(tid);
                }
            }
        }
    }

    fn format_suffix(&self, targets: &[(String, String)]) -> String {
        let mut suffix = String::from("/");
        let tids: &[usize] = match self {
            Self::One(t) => std::slice::from_ref(t),
            Self::Many(v) => v.as_slice(),
        };
        for (idx, &tid) in tids.iter().enumerate() {
            if idx > 0 {
                suffix.push(',');
            }
            let (ref set4, ref set6) = targets[tid];
            suffix.push_str(&format!("4#inet#opensplit#{set4},6#inet#opensplit#{set6}"));
        }
        suffix
    }
}

fn register_nft_target(
    targets: &mut Vec<(String, String)>,
    target_idx: &mut HashMap<(String, String), usize>,
    set4: String,
    set6: String,
) -> usize {
    let key = (set4, set6);
    if let Some(&id) = target_idx.get(&key) {
        return id;
    }
    let id = targets.len();
    target_idx.insert(key.clone(), id);
    targets.push(key);
    id
}

fn attach_domains_to_target(
    domain_targets: &mut HashMap<String, NftTargetList>,
    ordered_domains: &mut Vec<String>,
    domains: &[String],
    tid: usize,
) {
    for dom in domains {
        if dom.is_empty() {
            continue;
        }
        if let Some(existing) = domain_targets.get_mut(dom) {
            existing.push_unique(tid);
        } else {
            ordered_domains.push(dom.clone());
            domain_targets.insert(dom.clone(), NftTargetList::One(tid));
        }
    }
}

fn render_nftset_conf(env: &AppEnv, cfg: &OpenSplitConfig) -> String {
    let mut out = String::from("# Auto-generated by OpenSplit - DO NOT EDIT\n");
    let mut targets: Vec<(String, String)> = Vec::new();
    let mut target_idx: HashMap<(String, String), usize> = HashMap::new();
    let mut domain_targets: HashMap<String, NftTargetList> = HashMap::new();
    let mut ordered_domains: Vec<String> = Vec::new();
    let mut geosite_cache: HashMap<String, Vec<String>> = HashMap::new();

    // Traverse enabled rules in ascending priority order so custom rule.domain and
    // higher-priority rules always register first; domains shared across multiple sets
    // receive all target sets on one comma-separated dnsmasq nftset line.
    for rule in &cfg.rules {
        if !rule.enabled {
            continue;
        }

        if !rule.domain.is_empty() {
            let safe_rule = geo_sanitize_tag(&rule.id);
            let inline_raw = rule.domain.join("\n");
            let doms = clean_geosite_lines(&inline_raw);
            if !doms.is_empty() {
                let tid = register_nft_target(
                    &mut targets,
                    &mut target_idx,
                    format!("rule_{safe_rule}_dom_v4"),
                    format!("rule_{safe_rule}_dom_v6"),
                );
                attach_domains_to_target(&mut domain_targets, &mut ordered_domains, &doms, tid);
            }
        }

        for raw_tag in &rule.geosite {
            let tag = raw_tag.trim();
            if tag.is_empty() {
                continue;
            }
            let safe = geo_sanitize_tag(tag);
            let doms = geosite_cache
                .entry(tag.to_string())
                .or_insert_with(|| load_geosite_domains(env, cfg, tag));
            if !doms.is_empty() {
                let tid = register_nft_target(
                    &mut targets,
                    &mut target_idx,
                    format!("geosite_{safe}_v4"),
                    format!("geosite_{safe}_v6"),
                );
                attach_domains_to_target(&mut domain_targets, &mut ordered_domains, doms, tid);
            }
        }
    }

    let mut group_idx: HashMap<NftTargetList, usize> = HashMap::new();
    let mut groups: Vec<(NftTargetList, Vec<String>)> = Vec::new();

    for dom in ordered_domains {
        let Some(tlist) = domain_targets.remove(&dom) else {
            continue;
        };
        if let Some(&gid) = group_idx.get(&tlist) {
            groups[gid].1.push(dom);
        } else {
            let gid = groups.len();
            group_idx.insert(tlist.clone(), gid);
            groups.push((tlist, vec![dom]));
        }
    }

    for (tlist, doms) in &groups {
        let suffix = tlist.format_suffix(&targets);
        emit_nftset_lines_with_suffix(&mut out, doms, &suffix);
    }

    out
}

fn collect_rule_domains(env: &AppEnv, cfg: &OpenSplitConfig, rule: &RuleConfig) -> Vec<String> {
    let geo_dir = effective_geo_dir(env, cfg);
    let mut out = Vec::new();

    for raw_tag in &rule.geosite {
        let dom_file = geo_file_domains(geo_dir, raw_tag);
        if let Ok(content) = fs::read_to_string(&dom_file) {
            for line in content.lines() {
                let d = line.trim_end_matches('\r').trim();
                if !d.is_empty() && !d.starts_with('#') {
                    out.push(d.to_ascii_lowercase());
                }
            }
        }
    }

    if !rule.domain.is_empty() {
        let inline_raw = rule.domain.join("\n");
        out.extend(clean_geosite_lines(&inline_raw));
    }

    out
}

fn domain_overlaps_set(dom: &str, gw_doms: &HashSet<String>) -> bool {
    if gw_doms.contains(dom) {
        return true;
    }
    let mut rest = dom;
    while let Some(dot) = rest.find('.') {
        rest = &rest[dot + 1..];
        if gw_doms.contains(rest) {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DnsEmitMode {
    Claim,
    Emit,
    EmitOverlap,
}

fn emit_dns_rule_batches(
    out: &mut String,
    rule_id: &str,
    mode: DnsEmitMode,
    servers: &[String],
    domains: &[String],
    gw_doms: &HashSet<String>,
    seen: &mut HashSet<String>,
) {
    if mode == DnsEmitMode::Claim {
        for d in domains {
            if !d.is_empty() {
                seen.insert(d.clone());
            }
        }
        return;
    }

    let max_srv_len = servers.iter().map(String::len).max().unwrap_or(0);
    if max_srv_len == 0 {
        for d in domains {
            if !d.is_empty() {
                seen.insert(d.clone());
            }
        }
        return;
    }

    let upstreams_label = servers.join(" ");
    let mut hdr_printed = false;
    let mut buf = String::new();
    let mut count = 0usize;

    let flush = |out: &mut String, hdr_printed: &mut bool, buf: &mut String, count: &mut usize| {
        if *count > 0 {
            if !*hdr_printed {
                out.push_str(&format!("# rule: {rule_id} -> {upstreams_label}\n"));
                *hdr_printed = true;
            }
            for srv in servers {
                out.push_str("server=");
                out.push_str(buf);
                out.push('/');
                out.push_str(srv);
                out.push('\n');
            }
            buf.clear();
            *count = 0;
        }
    };

    for d in domains {
        if d.is_empty() || !seen.insert(d.clone()) {
            continue;
        }
        if mode == DnsEmitMode::EmitOverlap && !domain_overlaps_set(d, gw_doms) {
            continue;
        }
        let cand_len = buf.len() + 1 + d.len();
        // "server=" (7) + cand + "/" (1) + max_srv_len
        if count > 0 && (count >= MAX_DOMAINS_PER_LINE || 7 + cand_len + 1 + max_srv_len > MAX_LINE_BYTES) {
            flush(out, &mut hdr_printed, &mut buf, &mut count);
            buf.push('/');
            buf.push_str(d);
            count = 1;
        } else {
            buf.push('/');
            buf.push_str(d);
            count += 1;
        }
    }

    flush(out, &mut hdr_printed, &mut buf, &mut count);
}

fn render_dns_conf(env: &AppEnv, cfg: &OpenSplitConfig) -> String {
    let direct_dns_servers = resolve_direct_dns_servers(env, cfg);

    let mut def_mode = "direct";
    let mut def_eff_gw = "direct".to_string();
    let mut def_srv = String::new();
    if cfg.global.default_policy != "direct" && cfg.is_gateway_enabled(&cfg.global.default_policy) {
        let (eff_gw, srv) = resolve_gw_dns(env, cfg, &cfg.global.default_policy);
        if eff_gw != "direct" && !srv.is_empty() {
            def_mode = "gateway";
            def_eff_gw = eff_gw;
            def_srv = srv;
        }
    }

    let mut gw_doms: HashSet<String> = HashSet::new();
    let mut has_gw_dns_rule = false;

    for rule in &cfg.rules {
        if !rule.enabled || !rule_applies_to_dns(rule) {
            continue;
        }
        if rule.action == "gateway" && !rule.gateway.is_empty() && cfg.is_gateway_enabled(&rule.gateway) {
            let (eff_gw, srv) = resolve_gw_dns(env, cfg, &rule.gateway);
            if eff_gw != "direct" && !srv.is_empty() {
                has_gw_dns_rule = true;
                if def_mode == "direct" {
                    for d in collect_rule_domains(env, cfg, rule) {
                        gw_doms.insert(d);
                    }
                }
            }
        }
    }

    let mut out = String::from("# Auto-generated by OpenSplit DNS Split-Routing - DO NOT EDIT\n");
    if def_mode == "gateway" {
        out.push_str(&format!(
            "# Default DNS policy: {} (effective: {def_eff_gw}) -> {def_srv}\n",
            cfg.global.default_policy
        ));
        out.push_str("no-resolv\n");
        out.push_str(&format!("server={def_srv}\n"));
    } else if !cfg.global.direct_dns.is_empty() && !direct_dns_servers.is_empty() {
        out.push_str("# Default DNS policy: direct (configured direct_dns)\n");
        out.push_str("no-resolv\n");
        for dsrv in &direct_dns_servers {
            out.push_str(&format!("server={dsrv}\n"));
        }
    } else {
        out.push_str("# Default DNS policy: direct (system WAN resolv.conf)\n");
    }

    let mut seen: HashSet<String> = HashSet::new();
    for rule in &cfg.rules {
        if !rule.enabled || !rule_applies_to_dns(rule) {
            continue;
        }
        let mut eff_action = rule.action.as_str();
        let mut mode = DnsEmitMode::Claim;
        let mut servers: Vec<String> = Vec::new();

        if eff_action == "gateway" {
            if rule.gateway.is_empty() || !cfg.is_gateway_enabled(&rule.gateway) {
                continue;
            }
            let (eff_gw, srv) = resolve_gw_dns(env, cfg, &rule.gateway);
            if eff_gw != "direct" && !srv.is_empty() {
                mode = DnsEmitMode::Emit;
                servers.push(srv);
            } else {
                eff_action = "direct";
            }
        }

        if eff_action == "direct" {
            if def_mode == "gateway" {
                if !direct_dns_servers.is_empty() {
                    mode = DnsEmitMode::Emit;
                    servers.clone_from(&direct_dns_servers);
                } else {
                    log::warn(&format!(
                        "No direct WAN DNS found (configure direct_dns or wait for WAN resolv.conf.auto); direct DNS rule '{}' temporarily follows default DNS",
                        rule.id
                    ));
                    mode = DnsEmitMode::Claim;
                }
            } else if has_gw_dns_rule {
                mode = DnsEmitMode::EmitOverlap;
                servers.push("#".to_string());
            } else {
                mode = DnsEmitMode::Claim;
            }
        }

        let domains = collect_rule_domains(env, cfg, rule);
        emit_dns_rule_batches(&mut out, &rule.id, mode, &servers, &domains, &gw_doms, &mut seen);
    }

    out
}

fn ensure_world_readable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o444) == 0o444 {
            return false;
        }
        let _ = platform::set_file_mode(path, 0o644);
        true
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn write_conf_if_changed(conf_file: &Path, content: &str, label: &str) -> Result<bool> {
    let bytes = content.as_bytes();
    if let Ok(existing) = fs::read(conf_file)
        && existing == bytes
    {
        if ensure_world_readable(conf_file) {
            log::info(&format!(
                "Fixed permissions (0644) on {label}: {}",
                conf_file.display()
            ));
            return Ok(true);
        }
        log::debug(&format!("{label} unchanged: {}", conf_file.display()));
        return Ok(false);
    }

    if let Some(parent) = conf_file.parent() {
        ensure_dir(parent)?;
    }
    atomic_write_mode(conf_file, bytes, 0o644)?;
    log::info(&format!("Updated {label}: {}", conf_file.display()));
    Ok(true)
}

fn apply_nftset_conf(env: &AppEnv, cfg: &OpenSplitConfig, conf_dir: &Path) -> Result<bool> {
    let conf_file = conf_dir.join(NFTSET_CONF_NAME);
    if !dnsmasq_supports_nftset(env) {
        log::warn(&format!(
            "dnsmasq does not support nftset (install dnsmasq-full); skipping {}",
            conf_file.display()
        ));
        if !env.dry_run && conf_file.exists() {
            let _ = fs::remove_file(&conf_file);
            return Ok(true);
        }
        return Ok(false);
    }

    let rendered = render_nftset_conf(env, cfg);
    write_conf_if_changed(&conf_file, &rendered, "dnsmasq nftset config")
}

fn apply_dns_conf(env: &AppEnv, cfg: &OpenSplitConfig, conf_dir: &Path) -> Result<bool> {
    let conf_file = conf_dir.join(DNS_CONF_NAME);
    if !cfg.global.dns_split {
        if !env.dry_run && conf_file.exists() {
            let _ = fs::remove_file(&conf_file);
            log::info(&format!(
                "DNS split-routing disabled; removed {}",
                conf_file.display()
            ));
            return Ok(true);
        }
        return Ok(false);
    }

    let rendered = render_dns_conf(env, cfg);
    write_conf_if_changed(&conf_file, &rendered, "dnsmasq DNS split-routing config")
}

/// Restart dnsmasq so drop-in configuration files (90/91) are reloaded.
/// Priority: `OPENSPLIT_DNSMASQ_RELOAD_CMD` > `${SYS_ROOT}/etc/init.d/dnsmasq restart` > `killall -HUP dnsmasq`.
pub fn restart_dnsmasq(env: &AppEnv) {
    if env.dry_run {
        log::debug("OPENSPLIT_DRY_RUN=1: skipping dnsmasq restart");
        return;
    }

    if let Some(ref cmd_str) = env.dnsmasq_reload_cmd {
        if let Ok(mut cmd) = platform::build_command(env, "sh", &["-c", cmd_str]) {
            let _ = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        return;
    }

    let init_script = env.sys_path("/etc/init.d/dnsmasq");
    if is_init_executable(&init_script) {
        let init_str = init_script.to_string_lossy().into_owned();
        if let Ok(mut cmd) = platform::build_command(env, &init_str, &["restart"]) {
            let _ = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        return;
    }

    if !env.has_sys_root() && platform::command_exists(env, "killall") {
        if let Ok(mut cmd) = platform::build_command(env, "killall", &["-HUP", "dnsmasq"]) {
            let _ = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Returns true when at least one enabled rule relies on dnsmasq dynamic nftset population.
pub fn has_dynamic_nftsets(env: &AppEnv, cfg: &OpenSplitConfig) -> bool {
    if !dnsmasq_supports_nftset(env) {
        return false;
    }
    cfg.rules
        .iter()
        .any(|r| r.enabled && (!r.geosite.is_empty() || !r.domain.is_empty()))
}

/// Flush dnsmasq's in-memory DNS cache (via OpenWrt `/etc/init.d/dnsmasq reload` -> ujail-safe
/// SIGHUP) so queries after an nftables table flush immediately re-populate dynamic nftsets.
pub fn flush_dnsmasq_cache(env: &AppEnv) {
    if env.dry_run {
        log::debug("OPENSPLIT_DRY_RUN=1: skipping dnsmasq cache flush");
        return;
    }

    if let Some(ref cmd_str) = env.dnsmasq_reload_cmd {
        if let Ok(mut cmd) = platform::build_command(env, "sh", &["-c", cmd_str]) {
            let _ = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        return;
    }

    let init_script = env.sys_path("/etc/init.d/dnsmasq");
    if is_init_executable(&init_script) {
        let init_str = init_script.to_string_lossy().into_owned();
        if let Ok(mut cmd) = platform::build_command(env, &init_str, &["reload"]) {
            let _ = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        log::debug("Flushed dnsmasq DNS cache via /etc/init.d/dnsmasq reload");
        return;
    }

    if !env.has_sys_root() && platform::command_exists(env, "killall") {
        if let Ok(mut cmd) = platform::build_command(env, "killall", &["-HUP", "dnsmasq"]) {
            let _ = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn is_init_executable(path: &Path) -> bool {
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

/// Generate and apply both `90-opensplit-geosite.conf` and `91-opensplit-dns.conf`,
/// restarting dnsmasq once if either file changed or had permissions repaired.
pub fn generate_and_apply_dnsmasq(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    restart_if_changed: bool,
) -> Result<bool> {
    let conf_dir = detect_dnsmasq_dir(env, cfg);
    let nft_changed = apply_nftset_conf(env, cfg, &conf_dir)?;
    let dns_changed = apply_dns_conf(env, cfg, &conf_dir)?;
    let changed = nft_changed || dns_changed;

    if restart_if_changed && changed {
        restart_dnsmasq(env);
    }

    Ok(changed)
}

/// Update `91-opensplit-dns.conf` only, restarting dnsmasq if changed.
pub fn update_dns_conf_only(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    restart_if_changed: bool,
) -> Result<bool> {
    let conf_dir = detect_dnsmasq_dir(env, cfg);
    let changed = apply_dns_conf(env, cfg, &conf_dir)?;

    if restart_if_changed && changed {
        restart_dnsmasq(env);
    }

    Ok(changed)
}

/// Remove `90-opensplit-geosite.conf` and `91-opensplit-dns.conf` and restart dnsmasq if removed.
pub fn remove_dnsmasq_confs(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    let conf_dir = detect_dnsmasq_dir(env, cfg);
    let mut removed = false;

    for name in [NFTSET_CONF_NAME, DNS_CONF_NAME] {
        let cf = conf_dir.join(name);
        if cf.exists() {
            if !env.dry_run {
                fs::remove_file(&cf)?;
                log::info(&format!("Removed dnsmasq config: {}", cf.display()));
                removed = true;
            } else {
                log::debug(&format!("OPENSPLIT_DRY_RUN=1: would remove {}", cf.display()));
            }
        }
    }

    if removed {
        restart_dnsmasq(env);
    }

    Ok(())
}

/// Build DNS split-routing runtime summary (`DnsState`) for `state.json`.
pub fn dns_status_summary(env: &AppEnv, cfg: &OpenSplitConfig) -> DnsState {
    let conf_file = detect_dnsmasq_dir(env, cfg)
        .join(DNS_CONF_NAME)
        .to_string_lossy()
        .into_owned();

    if !cfg.global.dns_split {
        return DnsState {
            enabled: false,
            default_mode: "direct".to_string(),
            default_gateway: String::new(),
            default_server: String::new(),
            direct_servers: Vec::new(),
            conf_file,
        };
    }

    let mut default_mode = "direct".to_string();
    let mut default_gateway = String::new();
    let mut default_server = String::new();

    if cfg.global.default_policy != "direct" && cfg.is_gateway_enabled(&cfg.global.default_policy) {
        let (eff_gw, srv) = resolve_gw_dns(env, cfg, &cfg.global.default_policy);
        if eff_gw != "direct" && !srv.is_empty() {
            default_mode = "gateway".to_string();
            default_gateway = eff_gw;
            default_server = srv;
        }
    }

    let direct_servers = resolve_direct_dns_servers(env, cfg);

    DnsState {
        enabled: true,
        default_mode,
        default_gateway,
        default_server,
        direct_servers,
        conf_file,
    }
}

/// Resolve which DNS upstream OpenSplit routes queries for `domain` to (for `test-route`).
pub fn resolve_dns_upstream_for_domain(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    domain: &str,
) -> String {
    if !cfg.global.dns_split {
        return "disabled".to_string();
    }

    let dom = domain.trim().to_ascii_lowercase();
    let direct_dns = resolve_direct_dns_servers(env, cfg);
    let direct_disp = if direct_dns.is_empty() {
        "system resolv.conf".to_string()
    } else {
        direct_dns.join(", ")
    };

    for rule in &cfg.rules {
        if !rule.enabled || !rule_applies_to_dns(rule) {
            continue;
        }

        let mut hit = rule.domain.iter().any(|d| {
            let dl = d.trim().to_ascii_lowercase();
            !dl.is_empty() && (dom == dl || dom.ends_with(&format!(".{dl}")))
        });

        if !hit {
            for tag in &rule.geosite {
                let doms = load_geosite_domains(env, cfg, tag);
                if doms
                    .iter()
                    .any(|s| dom == *s || dom.ends_with(&format!(".{s}")))
                {
                    hit = true;
                    break;
                }
            }
        }

        if hit {
            if rule.action == "gateway" && !rule.gateway.is_empty() && cfg.is_gateway_enabled(&rule.gateway) {
                let (eff_gw, srv) = resolve_gw_dns(env, cfg, &rule.gateway);
                if eff_gw != "direct" && !srv.is_empty() {
                    return format!("{srv} ({eff_gw})");
                }
            }
            return format!("direct ({direct_disp})");
        }
    }

    if cfg.global.default_policy != "direct" && cfg.is_gateway_enabled(&cfg.global.default_policy) {
        let (eff_gw, srv) = resolve_gw_dns(env, cfg, &cfg.global.default_policy);
        if eff_gw != "direct" && !srv.is_empty() {
            return format!("{srv} ({eff_gw})");
        }
    }

    format!("direct ({direct_disp})")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::config::{GwStatus, write_gw_status};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "opensplit_dnsmasq_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_mock_dnsmasq(mock_bin: &Path, support_nftset: bool) {
        let opts = if support_nftset {
            "IPv6 ipset nftset auth"
        } else {
            "IPv6 ipset auth"
        };
        let p = mock_bin.join("dnsmasq");
        fs::write(
            &p,
            format!("#!/bin/sh\necho 'Dnsmasq version 2.90'\necho 'Compile time options: {opts}'\n"),
        )
        .unwrap();
        platform::set_file_mode(&p, 0o755).unwrap();
    }

    fn base_env(tmp: &Path, opensplit_uci: &str, dhcp_uci: Option<&str>) -> AppEnv {
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        let geo_dir = tmp.join("geo");
        let dnsmasq_dir = tmp.join("dnsmasq");
        let sys_root = tmp.join("sysroot");
        let mock_bin = tmp.join("mock_bin");
        for d in [&uci_dir, &state_dir, &geo_dir, &dnsmasq_dir, &sys_root, &mock_bin] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(uci_dir.join("opensplit"), opensplit_uci).unwrap();
        if let Some(dhcp) = dhcp_uci {
            fs::write(uci_dir.join("dhcp"), dhcp).unwrap();
        }

        let mut map = BTreeMap::new();
        map.insert("OPENSPLIT_UCI_CONF_DIR".to_string(), uci_dir.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_STATE_DIR".to_string(), state_dir.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_GEO_DIR".to_string(), geo_dir.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_SYS_ROOT".to_string(), sys_root.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_BIN_PATH".to_string(), mock_bin.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_NO_SYSLOG".to_string(), "1".to_string());
        map.insert("OPENSPLIT_LOG_STDERR".to_string(), "0".to_string());
        AppEnv::from_map(&map)
    }

    #[test]
    fn detects_dnsmasq_dir_priority_chain() {
        let tmp = make_temp_dir("detect");
        let uci_cfg = "
config global 'main'
\toption enabled '1'
\toption dnsmasq_conf_dir 'auto'
";
        let dhcp_cfg = "
config dnsmasq
\toption confdir '/tmp/from_dhcp'
";
        let mut env = base_env(&tmp, uci_cfg, Some(dhcp_cfg));

        // 5. Fallback /tmp/dnsmasq.d
        fs::remove_file(env.uci_conf_dir.join("dhcp")).unwrap();
        let cfg = OpenSplitConfig::load(&env).unwrap();
        assert_eq!(detect_dnsmasq_dir(&env, &cfg), env.sys_path("/tmp/dnsmasq.d"));

        // 4. /var/etc/dnsmasq.conf.* conf-dir=
        let var_etc = env.sys_path("/var/etc");
        fs::create_dir_all(&var_etc).unwrap();
        fs::write(var_etc.join("dnsmasq.conf.cfg01411c"), "port=53\nconf-dir=/tmp/from_var_etc,*.conf\n").unwrap();
        assert_eq!(detect_dnsmasq_dir(&env, &cfg), PathBuf::from("/tmp/from_var_etc"));

        // 3. dhcp.@dnsmasq[0].confdir
        fs::write(env.uci_conf_dir.join("dhcp"), dhcp_cfg).unwrap();
        let cfg_dhcp = OpenSplitConfig::load(&env).unwrap();
        assert_eq!(detect_dnsmasq_dir(&env, &cfg_dhcp), PathBuf::from("/tmp/from_dhcp"));

        // 2. UCI opensplit.main.dnsmasq_conf_dir
        fs::write(
            env.uci_conf_dir.join("opensplit"),
            "config global 'main'\n\toption dnsmasq_conf_dir '/tmp/from_uci'\n",
        )
        .unwrap();
        let cfg_uci = OpenSplitConfig::load(&env).unwrap();
        assert_eq!(detect_dnsmasq_dir(&env, &cfg_uci), PathBuf::from("/tmp/from_uci"));

        // 1. OPENSPLIT_DNSMASQ_DIR overrides all
        env.dnsmasq_dir = Some(tmp.join("explicit_dnsmasq"));
        assert_eq!(detect_dnsmasq_dir(&env, &cfg_uci), tmp.join("explicit_dnsmasq"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn generates_90_and_91_with_batching_permissions_and_restart() {
        let tmp = make_temp_dir("gen90_91");
        let uci_cfg = "
config global 'main'
\toption enabled '1'
\toption default_policy 'gw_main'
\toption dns_split '1'
\tlist direct_dns '223.5.5.5'

config gateway 'gw_main'
\toption enabled '1'
\toption ipv4 '10.10.10.2'

config gateway 'gw_backup'
\toption enabled '1'
\toption ipv4 '10.10.20.2'
\toption dns_server '10.10.20.2#1053'

config rule 'cn_direct'
\toption enabled '1'
\toption action 'direct'
\toption priority '10'
\tlist geosite 'cn'

config rule 'overseas_proxy'
\toption enabled '1'
\toption action 'gateway'
\toption gateway 'gw_main'
\toption priority '20'
\tlist geosite 'overseas'
\tlist domain 'openai.com'
\tlist domain 'claude.ai'
";
        let mut env = base_env(&tmp, uci_cfg, None);
        let dnsmasq_dir = tmp.join("dnsmasq");
        env.dnsmasq_dir = Some(dnsmasq_dir.clone());
        write_mock_dnsmasq(env.bin_path.as_deref().unwrap(), true);

        let init_d = env.sys_path("/etc/init.d");
        fs::create_dir_all(&init_d).unwrap();
        let restart_log = tmp.join("restart.log");
        let restart_log_posix = restart_log.to_string_lossy().replace('\\', "/");
        let init_script = init_d.join("dnsmasq");
        fs::write(
            &init_script,
            format!("#!/bin/sh\necho \"$*\" >> \"{restart_log_posix}\"\n"),
        )
        .unwrap();
        platform::set_file_mode(&init_script, 0o755).unwrap();

        // Populate 12 long domains in geosite_cn to exercise BOTH 8-domain and 400-byte batching
        let mut cn_doms = Vec::new();
        for i in 0..12 {
            cn_doms.push(format!("very-long-domain-segment-name-number-{i:02}.example.cn"));
        }
        fs::write(tmp.join("geo/geosite_cn.domains"), cn_doms.join("\n") + "\n").unwrap();
        fs::write(tmp.join("geo/geosite_overseas.domains"), "google.com\ngithub.com\n").unwrap();

        let cfg = OpenSplitConfig::load(&env).unwrap();
        let changed = generate_and_apply_dnsmasq(&env, &cfg, true).unwrap();
        assert!(changed);

        let conf90 = dnsmasq_dir.join(NFTSET_CONF_NAME);
        let conf91 = dnsmasq_dir.join(DNS_CONF_NAME);
        assert!(conf90.is_file());
        assert!(conf91.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&conf90).unwrap().permissions().mode() & 0o777, 0o644);
            assert_eq!(fs::metadata(&conf91).unwrap().permissions().mode() & 0o777, 0o644);
        }

        let txt90 = fs::read_to_string(&conf90).unwrap();
        for line in txt90.lines().filter(|l| l.starts_with("nftset=")) {
            assert!(line.len() <= MAX_LINE_BYTES, "line exceeded 400 bytes: {}", line.len());
            let dom_part = line
                .strip_prefix("nftset=/")
                .unwrap()
                .split("/4#inet#")
                .next()
                .unwrap();
            assert!(dom_part.split('/').count() <= MAX_DOMAINS_PER_LINE);
        }
        assert!(txt90.contains("4#inet#opensplit#geosite_cn_v4,6#inet#opensplit#geosite_cn_v6"));
        assert!(txt90.contains("4#inet#opensplit#rule_overseas_proxy_dom_v4,6#inet#opensplit#rule_overseas_proxy_dom_v6"));

        let txt91 = fs::read_to_string(&conf91).unwrap();
        assert!(txt91.contains("no-resolv"));
        assert!(txt91.contains("server=10.10.10.2#53"));
        assert!(txt91.contains("/223.5.5.5#53"));
        assert!(txt91.contains("/openai.com/claude.ai/10.10.10.2#53"));
        for line in txt91.lines().filter(|l| l.starts_with("server=/")) {
            assert!(line.len() <= MAX_LINE_BYTES, "server line > 400 bytes: {}", line.len());
        }

        let restarts = fs::read_to_string(&restart_log).unwrap();
        assert_eq!(restarts.lines().collect::<Vec<_>>(), vec!["restart"]);

        // Re-running with identical content does NOT restart dnsmasq
        fs::remove_file(&restart_log).unwrap();
        let unchanged = generate_and_apply_dnsmasq(&env, &cfg, true).unwrap();
        assert!(!unchanged);
        assert!(!restart_log.exists());

        // Self-heal 0600 permissions on Unix triggers restart
        #[cfg(unix)]
        {
            platform::set_file_mode(&conf90, 0o600).unwrap();
            let healed = generate_and_apply_dnsmasq(&env, &cfg, true).unwrap();
            assert!(healed);
            assert_eq!(fs::metadata(&conf90).unwrap().permissions().mode() & 0o777, 0o644);
            assert!(restart_log.exists());
        }

        // Failover gw_main down updates 91-opensplit-dns.conf to configured direct_dns (with no-resolv)
        write_gw_status(&env, "gw_main", IpFamily::V4, GwStatus::Down).unwrap();
        write_gw_status(&env, "gw_main", IpFamily::V6, GwStatus::Down).unwrap();
        let updated = update_dns_conf_only(&env, &cfg, true).unwrap();
        assert!(updated);
        let txt91_fo = fs::read_to_string(&conf91).unwrap();
        assert!(txt91_fo.contains("no-resolv"));
        assert!(txt91_fo.contains("server=223.5.5.5#53"));
        assert!(!txt91_fo.contains("10.10.10.2#53"));

        // flush_dnsmasq_cache sends reload to init script
        let _ = fs::remove_file(&restart_log);
        flush_dnsmasq_cache(&env);
        let reload_lines = fs::read_to_string(&restart_log).unwrap();
        assert_eq!(reload_lines.lines().collect::<Vec<_>>(), vec!["reload"]);

        // Stop removes 90 and 91
        remove_dnsmasq_confs(&env, &cfg).unwrap();
        assert!(!conf90.exists());
        assert!(!conf91.exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn merges_overlapping_nftset_targets_in_rule_priority_order() {
        let tmp = make_temp_dir("merge_nftset");
        let uci_cfg = "
config global 'main'
\toption enabled '1'
\toption default_policy 'direct'
\toption dns_split '1'
\tlist direct_dns '223.5.5.5'

config gateway 'gw_main'
\toption enabled '1'
\toption ipv4 '10.10.10.2'

config rule 'ai_override'
\toption enabled '1'
\toption action 'gateway'
\toption gateway 'gw_main'
\toption priority '5'
\tlist domain 'openai.com'
\tlist domain 'shared.cn'

config rule 'cn_direct'
\toption enabled '1'
\toption action 'direct'
\toption priority '10'
\tlist geosite 'cn'

config rule 'overseas_proxy'
\toption enabled '1'
\toption action 'gateway'
\toption gateway 'gw_main'
\toption priority '20'
\tlist geosite 'geolocation-!cn'
\tlist domain 'openai.com'
";
        let mut env = base_env(&tmp, uci_cfg, None);
        let dnsmasq_dir = tmp.join("dnsmasq");
        env.dnsmasq_dir = Some(dnsmasq_dir.clone());
        write_mock_dnsmasq(env.bin_path.as_deref().unwrap(), true);

        fs::write(tmp.join("geo/geosite_cn.domains"), "baidu.com\nshared.cn\n").unwrap();
        fs::write(
            tmp.join("geo/geosite_geolocation_not_cn.domains"),
            "google.com\nopenai.com\n",
        )
        .unwrap();

        let cfg = OpenSplitConfig::load(&env).unwrap();
        generate_and_apply_dnsmasq(&env, &cfg, false).unwrap();

        let txt90 = fs::read_to_string(dnsmasq_dir.join(NFTSET_CONF_NAME)).unwrap();
        // shared.cn belongs to priority-5 rule_ai_override_dom AND priority-10 geosite_cn -> merged on one line
        assert!(txt90.contains(
            "nftset=/shared.cn/4#inet#opensplit#rule_ai_override_dom_v4,6#inet#opensplit#rule_ai_override_dom_v6,4#inet#opensplit#geosite_cn_v4,6#inet#opensplit#geosite_cn_v6"
        ));
        // openai.com belongs to ai_override, overseas_proxy inline domain, and geolocation-!cn -> merged in priority order
        assert!(txt90.contains(
            "nftset=/openai.com/4#inet#opensplit#rule_ai_override_dom_v4,6#inet#opensplit#rule_ai_override_dom_v6,4#inet#opensplit#rule_overseas_proxy_dom_v4,6#inet#opensplit#rule_overseas_proxy_dom_v6,4#inet#opensplit#geosite_geolocation_not_cn_v4,6#inet#opensplit#geosite_geolocation_not_cn_v6"
        ));
        // Non-overlapping domains remain single-target
        assert!(txt90.contains("nftset=/baidu.com/4#inet#opensplit#geosite_cn_v4,6#inet#opensplit#geosite_cn_v6"));
        assert!(txt90.contains("nftset=/google.com/4#inet#opensplit#geosite_geolocation_not_cn_v4,6#inet#opensplit#geosite_geolocation_not_cn_v6"));

        // Direct default + explicit direct_dns emits no-resolv
        let txt91 = fs::read_to_string(dnsmasq_dir.join(DNS_CONF_NAME)).unwrap();
        assert!(txt91.contains("no-resolv"));
        assert!(txt91.contains("server=223.5.5.5#53"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn direct_default_emits_only_overlapping_hash_rules_and_works_without_nftset() {
        let tmp = make_temp_dir("overlap_and_no_nftset");
        let uci_cfg = "
config global 'main'
\toption enabled '1'
\toption default_policy 'direct'
\toption dns_split '1'

config gateway 'gw_main'
\toption enabled '1'
\toption ipv4 '10.10.10.2'

config rule 'cn_direct'
\toption enabled '1'
\toption action 'direct'
\toption priority '10'
\tlist geosite 'cn'
\tlist domain 'shared.example.com'
\tlist domain 'sub.google.com'

config rule 'overseas_proxy'
\toption enabled '1'
\toption action 'gateway'
\toption gateway 'gw_main'
\toption priority '20'
\tlist geosite 'overseas'
\tlist domain 'shared.example.com'
";
        let mut env = base_env(&tmp, uci_cfg, None);
        let dnsmasq_dir = tmp.join("dnsmasq");
        env.dnsmasq_dir = Some(dnsmasq_dir.clone());
        // dnsmasq without nftset!
        write_mock_dnsmasq(env.bin_path.as_deref().unwrap(), false);

        fs::write(tmp.join("geo/geosite_cn.domains"), "baidu.com\nqq.com\n").unwrap();
        fs::write(tmp.join("geo/geosite_overseas.domains"), "google.com\nopenai.com\n").unwrap();

        let cfg = OpenSplitConfig::load(&env).unwrap();
        generate_and_apply_dnsmasq(&env, &cfg, false).unwrap();

        // 90 is NOT emitted when nftset is unsupported, while 91 IS emitted
        assert!(!dnsmasq_dir.join(NFTSET_CONF_NAME).exists());
        let conf91 = dnsmasq_dir.join(DNS_CONF_NAME);
        assert!(conf91.is_file());

        let txt91 = fs::read_to_string(&conf91).unwrap();
        assert!(!txt91.contains("no-resolv"));
        // Non-overlapping direct-only domains omitted
        assert!(!txt91.contains("baidu.com"));
        assert!(!txt91.contains("qq.com"));
        // Overlapping exact (shared.example.com) and subdomain (sub.google.com vs google.com) emitted with /#
        assert!(txt91.contains("/shared.example.com/sub.google.com/#"));
        // Overseas domains route to gw_main, without shared.example.com (already claimed by prio 10)
        assert!(txt91.contains("server=/google.com/openai.com/10.10.10.2#53"));
        assert!(!txt91.contains("shared.example.com/10.10.10.2#53"));

        // resolve_dns_upstream_for_domain respects priority order & subdomain matching
        assert_eq!(
            resolve_dns_upstream_for_domain(&env, &cfg, "api.openai.com"),
            "10.10.10.2#53 (gw_main)"
        );
        assert!(
            resolve_dns_upstream_for_domain(&env, &cfg, "shared.example.com")
                .starts_with("direct (")
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
