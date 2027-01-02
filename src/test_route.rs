use std::net::{Ipv4Addr, Ipv6Addr};

use crate::config::{IpFamily, OpenSplitConfig, resolve_effective_gateway};
use crate::dnsmasq;
use crate::env::AppEnv;
use crate::error::{OpenSplitError, Result};
use crate::geo;
use crate::net::{
    Ipv6Cidr, cidr_contains_v4, cidr_contains_v6, ipv6_suffix_matches, is_fake_ip_v4, is_local_v4,
    is_valid_domain, normalize_mac, parse_strict_ipv4, parse_strict_ipv6,
};
use crate::platform;
use crate::route;
use crate::types::TestRouteReport;

const BASE_LOCAL_V6_CIDRS: &[&str] = &[
    "::/128",
    "::1/128",
    "64:ff9b::/96",
    "100::/64",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    let s = suffix.trim().to_ascii_lowercase();
    if d.is_empty() || s.is_empty() {
        return false;
    }
    d == s || d.ends_with(&format!(".{s}"))
}

fn port_in_specs(port: u16, specs: &[String]) -> bool {
    for raw in specs {
        for tok in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            if let Some((a, b)) = t.split_once('-') {
                if let (Ok(p1), Ok(p2)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                    && port >= p1
                    && port <= p2
                {
                    return true;
                }
            } else if let Ok(p) = t.parse::<u16>()
                && p == port
            {
                return true;
            }
        }
    }
    false
}

/// Resolve a domain via external CLI (`getent ahosts` then `nslookup`) so `OPENSPLIT_BIN_PATH`
/// mocks are respected and host `ToSocketAddrs` is never called.
fn resolve_domain_via_cli(env: &AppEnv, domain: &str) -> Option<String> {
    if platform::command_exists(env, "getent")
        && let Ok(out) = platform::run_command_output(env, "getent", &["ahosts", domain])
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some(tok) = line.split_whitespace().next()
                && (parse_strict_ipv4(tok).is_some() || parse_strict_ipv6(tok).is_some())
            {
                return Some(tok.to_string());
            }
        }
    }

    if platform::command_exists(env, "nslookup")
        && let Ok(out) = platform::run_command_output(env, "nslookup", &[domain])
        && out.status.success()
    {
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let mut past_header = false;
        for (idx, line) in combined.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("Name:") {
                past_header = true;
                continue;
            }
            if (past_header || idx >= 2) && trimmed.starts_with("Address") {
                for tok in trimmed.split_whitespace().skip(1) {
                    let cand = tok.trim_end_matches(',');
                    let bare = if let Some((h, p)) = cand.rsplit_once('#')
                        && p.bytes().all(|b| b.is_ascii_digit())
                    {
                        h
                    } else {
                        cand
                    };
                    if parse_strict_ipv4(bare).is_some() || parse_strict_ipv6(bare).is_some() {
                        return Some(bare.to_string());
                    }
                }
            }
        }
    }

    None
}

pub fn simulate_test_route(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    target: &str,
    src_ip: Option<&str>,
    src_mac: Option<&str>,
    port: u16,
    proto: &str,
) -> Result<TestRouteReport> {
    let target = target.trim();
    if target.is_empty() {
        return Err(OpenSplitError::Validation(
            "test-route: target IP or domain is required".to_string(),
        ));
    }

    let mut is_domain = false;
    let mut resolved_ip = String::new();
    let mut resolved_v4: Option<Ipv4Addr> = None;
    let mut resolved_v6: Option<Ipv6Addr> = None;
    let family: &'static str;
    let fam: IpFamily;

    if let Some(v4) = parse_strict_ipv4(target) {
        resolved_ip = v4.to_string();
        resolved_v4 = Some(v4);
        family = "ipv4";
        fam = IpFamily::V4;
    } else if let Some(v6) = parse_strict_ipv6(target) {
        resolved_ip = v6.to_string();
        resolved_v6 = Some(v6);
        family = "ipv6";
        fam = IpFamily::V6;
    } else if is_valid_domain(target) {
        is_domain = true;
        if let Some(ip_str) = resolve_domain_via_cli(env, target) {
            if let Some(v6) = parse_strict_ipv6(&ip_str) {
                resolved_ip = v6.to_string();
                resolved_v6 = Some(v6);
                family = "ipv6";
                fam = IpFamily::V6;
            } else if let Some(v4) = parse_strict_ipv4(&ip_str) {
                resolved_ip = v4.to_string();
                resolved_v4 = Some(v4);
                family = "ipv4";
                fam = IpFamily::V4;
            } else {
                family = "ipv4";
                fam = IpFamily::V4;
            }
        } else {
            family = "ipv4";
            fam = IpFamily::V4;
        }
    } else {
        return Err(OpenSplitError::Validation(format!(
            "test-route: invalid target '{target}' (must be valid IPv4, IPv6, or domain)"
        )));
    }

    let src_ip_norm = match src_ip.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            if parse_strict_ipv4(raw).is_none() && parse_strict_ipv6(raw).is_none() {
                return Err(OpenSplitError::Validation(format!(
                    "test-route: invalid --src-ip '{raw}'"
                )));
            }
            raw.to_string()
        }
        None => String::new(),
    };
    let src_v4 = parse_strict_ipv4(&src_ip_norm);
    let src_v6 = parse_strict_ipv6(&src_ip_norm);

    let src_mac_norm = match src_mac.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => normalize_mac(raw).ok_or_else(|| {
            OpenSplitError::Validation(format!("test-route: invalid --src-mac '{raw}'"))
        })?,
        None => String::new(),
    };

    let proto_norm = if proto.trim().is_empty() {
        "tcp"
    } else {
        proto.trim()
    };
    if !matches!(proto_norm, "tcp" | "udp" | "icmp" | "all") {
        return Err(OpenSplitError::Validation(format!(
            "test-route: invalid --proto '{proto_norm}'"
        )));
    }

    let mut matched_stage = String::new();
    let mut matched_rule = String::new();
    let mut cfg_action = "direct".to_string();
    let mut cfg_gw = String::new();

    // Stage 1: Anti-loop (gateway source MAC / IPv4 / IPv6)
    for gw in cfg.enabled_gateways() {
        if !src_mac_norm.is_empty() && !gw.mac.is_empty() && src_mac_norm == gw.mac {
            matched_stage = "anti_loop".to_string();
            matched_rule = gw.id.clone();
            cfg_action = "direct".to_string();
            break;
        }
        if !src_ip_norm.is_empty()
            && ((!gw.ipv4.is_empty() && src_ip_norm == gw.ipv4)
                || (!gw.ipv6.is_empty()
                    && src_v6.is_some()
                    && parse_strict_ipv6(&gw.ipv6) == src_v6))
        {
            matched_stage = "anti_loop".to_string();
            matched_rule = gw.id.clone();
            cfg_action = "direct".to_string();
            break;
        }
    }

    // Stage 2: Local / Reserved / LAN IPv6 PD
    if matched_stage.is_empty() && !resolved_ip.is_empty() {
        if let Some(v4) = resolved_v4 {
            if is_local_v4(v4) {
                matched_stage = "local_reserved".to_string();
                matched_rule = "local_v4".to_string();
                cfg_action = "direct".to_string();
            }
        } else if let Some(v6) = resolved_v6 {
            let mut local_cidrs: Vec<Ipv6Cidr> = BASE_LOCAL_V6_CIDRS
                .iter()
                .filter_map(|s| Ipv6Cidr::parse(s))
                .collect();
            for pd in route::collect_lan_ipv6_pds(env, cfg) {
                if let Some(c) = Ipv6Cidr::parse(&pd) {
                    local_cidrs.push(c);
                }
            }
            if local_cidrs.iter().any(|c| c.contains_addr(v6)) {
                matched_stage = "local_reserved".to_string();
                matched_rule = "local_v6".to_string();
                cfg_action = "direct".to_string();
            }
        }
    }

    // Stage 3: Per-device policy (direct bypass or forced gateway)
    if matched_stage.is_empty() && (!src_mac_norm.is_empty() || !src_ip_norm.is_empty()) {
        for dev in &cfg.bypass_devices {
            if !dev.enabled {
                continue;
            }
            if dev.action == "gateway" && !cfg.is_gateway_enabled(&dev.gateway) {
                continue;
            }

            let mut dev_hit = false;
            if !src_mac_norm.is_empty()
                && !dev.mac.is_empty()
                && normalize_mac(&dev.mac).as_deref() == Some(src_mac_norm.as_str())
            {
                dev_hit = true;
            } else if src_v4.is_some()
                && !dev.ipv4.is_empty()
                && cidr_contains_v4(&dev.ipv4, &src_ip_norm)
            {
                dev_hit = true;
            } else if src_v6.is_some() {
                if !dev.ipv6.is_empty() && cidr_contains_v6(&dev.ipv6, &src_ip_norm) {
                    dev_hit = true;
                } else if !dev.ipv6_suffix.is_empty()
                    && ipv6_suffix_matches(&src_ip_norm, &dev.ipv6_suffix)
                {
                    dev_hit = true;
                }
            }

            if dev_hit {
                matched_stage = "bypass_device".to_string();
                matched_rule = dev.id.clone();
                if dev.action == "gateway" {
                    cfg_action = "gateway".to_string();
                    cfg_gw = dev.gateway.clone();
                } else {
                    cfg_action = "direct".to_string();
                }
                break;
            }
        }
    }

    // Stage 4: Priority-ordered split-routing rules
    if matched_stage.is_empty() {
        for r in &cfg.rules {
            if !r.enabled {
                continue;
            }
            if r.action == "gateway" && !cfg.is_gateway_enabled(&r.gateway) {
                continue;
            }

            match r.proto.as_str() {
                "all" => {}
                "tcpudp" => {
                    if proto_norm != "tcp" && proto_norm != "udp" {
                        continue;
                    }
                }
                other => {
                    if proto_norm != other {
                        continue;
                    }
                }
            }

            if !r.dst_port.is_empty() && (port == 0 || !port_in_specs(port, &r.dst_port)) {
                continue;
            }

            if !r.src_mac.is_empty() || !r.src_ip.is_empty() || !r.src_ip6.is_empty() {
                let mut src_ok = false;
                if !src_mac_norm.is_empty() {
                    src_ok = r
                        .src_mac
                        .iter()
                        .any(|m| normalize_mac(m).as_deref() == Some(src_mac_norm.as_str()));
                }
                if !src_ok && src_v4.is_some() {
                    src_ok = r
                        .src_ip
                        .iter()
                        .any(|c| cidr_contains_v4(c, &src_ip_norm));
                }
                if !src_ok && src_v6.is_some() {
                    src_ok = r
                        .src_ip6
                        .iter()
                        .any(|c| cidr_contains_v6(c, &src_ip_norm));
                }
                if !src_ok {
                    continue;
                }
            }

            if !r.geoip.is_empty()
                || !r.geosite.is_empty()
                || !r.domain.is_empty()
                || !r.dst_ip.is_empty()
                || !r.dst_ip6.is_empty()
            {
                let mut dst_ok = false;

                if let Some(v4) = resolved_v4 {
                    dst_ok = r.dst_ip.iter().any(|c| cidr_contains_v4(c, &resolved_ip));
                    if !dst_ok {
                        for tag in &r.geoip {
                            let cidrs = geo::load_geoip_v4(env, cfg, tag);
                            if cidrs.iter().any(|c| c.contains_addr(v4)) {
                                dst_ok = true;
                                break;
                            }
                        }
                    }
                } else if let Some(v6) = resolved_v6 {
                    dst_ok = r.dst_ip6.iter().any(|c| cidr_contains_v6(c, &resolved_ip));
                    if !dst_ok {
                        for tag in &r.geoip {
                            let cidrs = geo::load_geoip_v6(env, cfg, tag);
                            if cidrs.iter().any(|c| c.contains_addr(v6)) {
                                dst_ok = true;
                                break;
                            }
                        }
                    }
                }

                if !dst_ok && is_domain {
                    dst_ok = r
                        .domain
                        .iter()
                        .any(|dom| domain_matches_suffix(target, dom));
                }
                if !dst_ok && is_domain {
                    for tag in &r.geosite {
                        let doms = geo::load_geosite_domains(env, cfg, tag);
                        if doms.iter().any(|s| domain_matches_suffix(target, s)) {
                            dst_ok = true;
                            break;
                        }
                    }
                }

                if !dst_ok {
                    continue;
                }
            }

            matched_stage = "rule".to_string();
            matched_rule = r.id.clone();
            cfg_action = r.action.clone();
            if r.action == "gateway" {
                cfg_gw = r.gateway.clone();
            }
            break;
        }
    }

    // Stage 4b: Fake-IP fallback (RFC 2544 198.18.0.0/15 when default_policy is direct)
    if matched_stage.is_empty()
        && let Some(v4) = resolved_v4
        && (cfg.global.default_policy == "direct"
            || !cfg.is_gateway_enabled(&cfg.global.default_policy))
        && is_fake_ip_v4(v4)
        && let Some(fakeip_gw) = route::find_primary_v4_gateway(cfg)
    {
        matched_stage = "rule".to_string();
        matched_rule = "fakeip_fallback".to_string();
        cfg_action = "gateway".to_string();
        cfg_gw = fakeip_gw;
    }

    // Stage 5: Default policy
    if matched_stage.is_empty() {
        matched_stage = "default_policy".to_string();
        matched_rule = "default".to_string();
        if cfg.global.default_policy != "direct"
            && cfg.is_gateway_enabled(&cfg.global.default_policy)
        {
            cfg_action = "gateway".to_string();
            cfg_gw = cfg.global.default_policy.clone();
        } else {
            cfg_action = "direct".to_string();
            cfg_gw.clear();
        }
    }

    // Resolve effective action considering failover state
    let mut eff_action = cfg_action.clone();
    let mut eff_gw = cfg_gw.clone();
    let mut failover_active = false;
    let mut fwmark = cfg.global.direct_mark_hex.clone();
    let mut rt_table: u32 = 254;

    if cfg_action == "gateway" && !cfg_gw.is_empty() {
        let res_gw = resolve_effective_gateway(env, cfg, &cfg_gw, fam);
        if res_gw == "direct" {
            eff_action = "direct".to_string();
            eff_gw.clear();
            failover_active = true;
            fwmark = cfg.global.direct_mark_hex.clone();
            rt_table = 254;
        } else if let Some(gw) = cfg.gateway(&res_gw) {
            eff_action = "gateway".to_string();
            eff_gw = res_gw.clone();
            failover_active = res_gw != cfg_gw;
            fwmark = gw.fwmark_hex.clone();
            rt_table = gw.rt_table;
        }
    }

    // Kernel route lookup
    let mut kernel_route = String::new();
    if !resolved_ip.is_empty() && platform::command_exists(env, "ip") {
        let ip_flag = match fam {
            IpFamily::V4 => "-4",
            IpFamily::V6 => "-6",
        };
        let try_route_get = |args: &[&str]| -> Option<String> {
            let out = platform::run_command_output(env, "ip", args).ok()?;
            if !out.status.success() {
                return None;
            }
            let first = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim_end_matches('\r')
                .to_string();
            if first.is_empty() { None } else { Some(first) }
        };

        let base_args: Vec<&str> = if eff_action == "gateway" && !fwmark.is_empty() {
            vec![ip_flag, "route", "get", &resolved_ip, "mark", &fwmark]
        } else {
            vec![ip_flag, "route", "get", &resolved_ip]
        };
        if let Some(line) = try_route_get(&base_args) {
            kernel_route = line;
        }

        // OpenWrt IPv6 default routes are typically source-specific (`default from <LAN_PD>`),
        // so `ip -6 route get <dst>` without `from` fails. Retry with `--src-ip` or a sample LAN PD IP.
        if kernel_route.is_empty() && fam == IpFamily::V6 {
            let sample_v6_src = src_v6.map(|ip| ip.to_string()).or_else(|| {
                route::collect_lan_ipv6_pds(env, cfg).into_iter().find_map(|pd| {
                    let cidr = Ipv6Cidr::parse(&pd)?;
                    let host_addr = if cidr.prefix <= 126 {
                        Ipv6Addr::from(u128::from(cidr.network_addr()) | 2)
                    } else {
                        cidr.network_addr()
                    };
                    Some(host_addr.to_string())
                })
            });

            if let Some(ref v6_src) = sample_v6_src {
                if let Some(lan_dev) = cfg.global.lan_devs.first() {
                    let mut iif_args = vec!["-6", "route", "get", &resolved_ip, "from", v6_src, "iif", lan_dev];
                    if eff_action == "gateway" && !fwmark.is_empty() {
                        iif_args.push("mark");
                        iif_args.push(&fwmark);
                    }
                    if let Some(line) = try_route_get(&iif_args) {
                        kernel_route = line;
                    }
                }
                if kernel_route.is_empty() {
                    let mut from_args = vec!["-6", "route", "get", &resolved_ip, "from", v6_src];
                    if eff_action == "gateway" && !fwmark.is_empty() {
                        from_args.push("mark");
                        from_args.push(&fwmark);
                    }
                    if let Some(line) = try_route_get(&from_args) {
                        kernel_route = line;
                    }
                }
            }
        }
    }
    if kernel_route.is_empty()
        && eff_action == "gateway"
        && !eff_gw.is_empty()
        && let Some(gw) = cfg.gateway(&eff_gw)
    {
        let nh = match fam {
            IpFamily::V4 => &gw.ipv4,
            IpFamily::V6 => &gw.ipv6,
        };
        let tgt_disp = if resolved_ip.is_empty() {
            target
        } else {
            resolved_ip.as_str()
        };
        kernel_route = format!(
            "{tgt_disp} via {nh} dev {} table {rt_table}",
            gw.iface_dev
        );
    }

    let dns_upstream = if is_domain {
        dnsmasq::resolve_dns_upstream_for_domain(env, cfg, target)
    } else {
        String::new()
    };

    Ok(TestRouteReport {
        ok: None,
        error: None,
        target: target.to_string(),
        resolved_ip,
        family: family.to_string(),
        src_ip: src_ip_norm,
        src_mac: src_mac_norm,
        proto: proto_norm.to_string(),
        port,
        matched_stage,
        matched_rule,
        configured_action: cfg_action,
        configured_gateway: cfg_gw,
        effective_action: eff_action,
        effective_gateway: eff_gw,
        failover_active,
        fwmark,
        rt_table,
        kernel_route,
        dns_upstream,
    })
}

pub fn format_test_route_human(rep: &TestRouteReport) -> String {
    let mut out = String::new();
    let res_disp = if rep.resolved_ip.is_empty() {
        "unresolved"
    } else {
        rep.resolved_ip.as_str()
    };
    let cfg_suffix = if rep.configured_gateway.is_empty() {
        String::new()
    } else {
        format!(" -> {}", rep.configured_gateway)
    };
    let eff_suffix = if rep.effective_gateway.is_empty() {
        String::new()
    } else {
        format!(" -> {}", rep.effective_gateway)
    };
    let kr_disp = if rep.kernel_route.is_empty() {
        "n/a"
    } else {
        rep.kernel_route.as_str()
    };

    out.push_str(&format!(
        "Target             : {} ({res_disp}, {})\n",
        rep.target, rep.family
    ));
    out.push_str(&format!(
        "Matched Stage      : {} ({})\n",
        rep.matched_stage, rep.matched_rule
    ));
    out.push_str(&format!(
        "Configured Action  : {}{cfg_suffix}\n",
        rep.configured_action
    ));
    out.push_str(&format!(
        "Effective Action   : {}{eff_suffix} (failover={})\n",
        rep.effective_action, rep.failover_active
    ));
    out.push_str(&format!(
        "fwmark / rt_table  : {} / {}\n",
        rep.fwmark, rep.rt_table
    ));
    out.push_str(&format!("Kernel Route       : {kr_disp}\n"));
    if !rep.dns_upstream.is_empty() {
        out.push_str(&format!("DNS Upstream       : {}\n", rep.dns_upstream));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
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
            "opensplit_tr_{label}_{}_{}",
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
        let mock_bin = tmp.join("bin");
        fs::create_dir_all(&uci_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&geo_dir).unwrap();
        fs::create_dir_all(&sys_root).unwrap();
        fs::create_dir_all(&mock_bin).unwrap();

        let fixture_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("uci");
        fs::copy(
            fixture_dir.join("opensplit_dedicated"),
            uci_dir.join("opensplit"),
        )
        .unwrap();

        // Minimal mock nslookup + ip
        let nslookup_p = mock_bin.join("nslookup");
        fs::write(
            &nslookup_p,
            "#!/bin/sh\ncase \"$1\" in\n  baidu.com) echo 'Name: baidu.com'; echo 'Address 1: 114.114.114.114';;\n  openai.com) echo 'Name: openai.com'; echo 'Address 1: 8.8.8.8';;\n  *) echo \"Name: $1\"; echo 'Address 1: 93.184.216.34';;\nesac\n",
        )
        .unwrap();
        platform::set_file_mode(&nslookup_p, 0o755).unwrap();

        let ip_p = mock_bin.join("ip");
        fs::write(
            &ip_p,
            "#!/bin/sh\necho \"$*\"\n",
        )
        .unwrap();
        platform::set_file_mode(&ip_p, 0o755).unwrap();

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
            "OPENSPLIT_BIN_PATH".to_string(),
            mock_bin.to_string_lossy().into_owned(),
        );
        let env = AppEnv::from_map(&map);
        let cfg = OpenSplitConfig::load(&env).unwrap();
        (tmp, env, cfg)
    }

    #[test]
    fn simulates_all_stages_and_failover() {
        let (tmp, env, mut cfg) = setup_env("stages");
        fs::write(env.geo_path("geoip_cn.v4"), "114.114.114.0/24\n").unwrap();
        fs::write(env.geo_path("geosite_cn.domains"), "baidu.com\n").unwrap();
        fs::write(env.geo_path("geosite_geolocation_not_cn.domains"), "google.com\n").unwrap();

        // 1. Anti-loop by gateway MAC
        let r_anti = simulate_test_route(
            &env,
            &cfg,
            "8.8.8.8",
            None,
            Some("00:e0:4c:68:12:34"),
            443,
            "tcp",
        )
        .unwrap();
        assert_eq!(r_anti.matched_stage, "anti_loop");
        assert_eq!(r_anti.effective_action, "direct");

        // 2. Local reserved
        let r_loc = simulate_test_route(&env, &cfg, "192.168.1.50", None, None, 443, "tcp").unwrap();
        assert_eq!(r_loc.matched_stage, "local_reserved");
        assert_eq!(r_loc.effective_action, "direct");

        // 3. Bypass device by IPv6 suffix
        let r_bd = simulate_test_route(
            &env,
            &cfg,
            "8.8.8.8",
            Some("240e:3b4:1234:5600:1234:5678:9abc:def0"),
            None,
            443,
            "tcp",
        )
        .unwrap();
        assert_eq!(r_bd.matched_stage, "bypass_device");
        assert_eq!(r_bd.effective_action, "direct");

        // 4. Rule match via GeoSite + nslookup mock + dns_upstream
        let r_cn = simulate_test_route(&env, &cfg, "baidu.com", None, None, 443, "tcp").unwrap();
        assert_eq!(r_cn.matched_stage, "rule");
        assert_eq!(r_cn.matched_rule, "cn_direct");
        assert_eq!(r_cn.effective_action, "direct");
        assert!(r_cn.dns_upstream.starts_with("direct"));

        // 5. Rule match via inline domain + failover to gw_backup
        write_gw_status(&env, "gw_main", IpFamily::V4, GwStatus::Down).unwrap();
        let r_fo = simulate_test_route(&env, &cfg, "openai.com", None, None, 443, "tcp").unwrap();
        assert_eq!(r_fo.matched_stage, "rule");
        assert_eq!(r_fo.matched_rule, "overseas_proxy");
        assert_eq!(r_fo.configured_gateway, "gw_main");
        assert_eq!(r_fo.effective_gateway, "gw_backup");
        assert!(r_fo.failover_active);
        assert_eq!(r_fo.rt_table, 202);
        assert_eq!(r_fo.dns_upstream, "10.10.20.2#53 (gw_backup)");

        // 6. Fake-IP fallback when default_policy is direct
        write_gw_status(&env, "gw_main", IpFamily::V4, GwStatus::Up).unwrap();
        cfg.global.default_policy = "direct".to_string();
        let r_fake = simulate_test_route(&env, &cfg, "198.18.1.40", None, None, 443, "tcp").unwrap();
        assert_eq!(r_fake.matched_stage, "rule");
        assert_eq!(r_fake.matched_rule, "fakeip_fallback");
        assert_eq!(r_fake.effective_gateway, "gw_main");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ipv6_kernel_route_falls_back_to_lan_pd_source_specific_lookup() {
        let (tmp, env, mut cfg) = setup_env("v6_src_route");
        cfg.global.default_policy = "direct".to_string();

        // Replace mock ip: reject plain `-6 route get <dst>` (simulating source-specific OpenWrt default),
        // succeed only when `from <lan_pd_ip>` is provided, and report LAN PD on `-6 addr show`.
        let ip_p = env.bin_path.as_deref().unwrap().join("ip");
        fs::write(
            &ip_p,
            "#!/bin/sh\n\
case \"$*\" in\n\
  *\"addr show\"*)\n\
    echo '    inet6 2408:820c:8f4a:1994::1/64 scope global dynamic'\n\
    exit 0\n\
    ;;\n\
  *\"route get\"*\"from \"*)\n\
    echo \"2606:4700:4700::1111 from 2408:820c:8f4a:1994::2 via fe80::1 dev 10g-1\"\n\
    exit 0\n\
    ;;\n\
  *\"route get\"*)\n\
    exit 2\n\
    ;;\n\
esac\n\
exit 0\n",
        )
        .unwrap();
        platform::set_file_mode(&ip_p, 0o755).unwrap();

        let rep = simulate_test_route(&env, &cfg, "2606:4700:4700::1111", None, None, 443, "tcp").unwrap();
        assert_eq!(rep.family, "ipv6");
        assert!(
            rep.kernel_route.contains("via fe80::1 dev 10g-1"),
            "expected source-specific IPv6 route, got: {}",
            rep.kernel_route
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
