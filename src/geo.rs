use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::config::OpenSplitConfig;
use crate::env::{AppEnv, atomic_write, ensure_dir};
use crate::error::{OpenSplitError, Result};
use crate::lock;
use crate::log;
use crate::net::{
    Ipv4Cidr, Ipv6Cidr, is_valid_domain, normalize_dns_server, parse_strict_ipv4,
    is_private_or_reserved_v4, sanitize_tag,
};
use crate::platform;
use crate::types::{GeoMeta, GeoSetInfo, GeoStatus};

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoUpdateResult {
    pub ok: bool,
    pub updated_tags: Vec<String>,
    pub failed_tags: Vec<(String, String)>,
    pub meta: GeoMeta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpClient {
    Curl,
    UclientFetch,
    Wget,
}

impl HttpClient {
    fn as_str(self) -> &'static str {
        match self {
            Self::Curl => "curl",
            Self::UclientFetch => "uclient-fetch",
            Self::Wget => "wget",
        }
    }
}

pub fn geo_sanitize_tag(raw: &str) -> String {
    sanitize_tag(raw)
}

pub fn geo_set_name(geo_type: &str, raw: &str) -> String {
    format!("{geo_type}_{}", geo_sanitize_tag(raw))
}

pub fn effective_geo_dir<'a>(_env: &'a AppEnv, cfg: &'a OpenSplitConfig) -> &'a Path {
    &cfg.global.geo_dir
}

pub fn geo_file_v4(geo_dir: &Path, raw: &str) -> PathBuf {
    geo_dir.join(format!("geoip_{}.v4", geo_sanitize_tag(raw)))
}

pub fn geo_file_v6(geo_dir: &Path, raw: &str) -> PathBuf {
    geo_dir.join(format!("geoip_{}.v6", geo_sanitize_tag(raw)))
}

pub fn geo_file_domains(geo_dir: &Path, raw: &str) -> PathBuf {
    geo_dir.join(format!("geosite_{}.domains", geo_sanitize_tag(raw)))
}

/// Strip `#port` and `%dev` from a normalized or raw DNS server string, returning the bare IP.
pub fn strip_dns_server_ip(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('[') {
        if let Some((host_dev, _)) = inner.split_once(']') {
            return host_dev.split('%').next().unwrap_or("").to_string();
        }
    }
    let before_port = trimmed.split('#').next().unwrap_or(trimmed);
    let before_dev = before_port.split('%').next().unwrap_or(before_port);
    if before_dev.bytes().filter(|&b| b == b':').count() == 1 {
        return before_dev.split(':').next().unwrap_or("").to_string();
    }
    before_dev.to_string()
}

/// Resolve direct WAN DNS servers in normalized dnsmasq format (`<ip>[%<dev>]#<port>`).
/// Priority:
/// 1. Explicit UCI `opensplit.main.direct_dns`
/// 2. `${SYS_ROOT}/tmp/resolv.conf.d/resolv.conf.auto` / `${SYS_ROOT}/tmp/resolv.conf.auto`
/// 3. `ubus call network.interface.<wan/wan6> status`
/// 4. Unqualified `dhcp.@dnsmasq[0].server` (no `/`)
/// Loopback, unspecified, and configured gateway IPs are filtered out.
pub fn resolve_direct_dns_servers(env: &AppEnv, cfg: &OpenSplitConfig) -> Vec<String> {
    let mut gw_ips: HashSet<String> = HashSet::new();
    for gw in &cfg.gateways {
        if !gw.enabled {
            continue;
        }
        if !gw.ipv4.is_empty() {
            gw_ips.insert(gw.ipv4.clone());
        }
        if !gw.ipv6.is_empty() {
            gw_ips.insert(gw.ipv6.to_ascii_lowercase());
        }
    }

    let is_excluded = |norm: &str| -> bool {
        let ip_str = strip_dns_server_ip(norm);
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            if ip.is_loopback() || ip.is_unspecified() {
                return true;
            }
        }
        gw_ips.contains(&ip_str.to_ascii_lowercase())
    };

    if !cfg.global.direct_dns.is_empty() {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for raw in &cfg.global.direct_dns {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(norm) = normalize_dns_server(trimmed, None) {
                if !is_excluded(&norm) && seen.insert(norm.clone()) {
                    out.push(norm);
                }
            } else {
                log::warn(&format!("Ignoring invalid direct_dns entry: {trimmed}"));
            }
        }
        return out;
    }

    let mut candidates: Vec<String> = Vec::new();

    for rel in ["/tmp/resolv.conf.d/resolv.conf.auto", "/tmp/resolv.conf.auto"] {
        let path = env.sys_path(rel);
        let found = parse_resolv_conf(&path);
        if !found.is_empty() {
            candidates.extend(found);
            break;
        }
    }

    if candidates.is_empty() && platform::command_exists(env, "ubus") {
        let mut wans: Vec<&str> = Vec::new();
        for w in &cfg.global.wan_ifaces {
            wans.push(w.as_str());
        }
        for w in &cfg.global.wan6_ifaces {
            wans.push(w.as_str());
        }
        for wif in wans {
            if wif.is_empty() {
                continue;
            }
            let obj = format!("network.interface.{wif}");
            if let Ok(out) = platform::run_command_output(env, "ubus", &["call", &obj, "status"])
                && out.status.success()
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
                && let Some(arr) = val.get("dns-server").and_then(|v| v.as_array())
            {
                for item in arr {
                    if let Some(s) = item.as_str()
                        && !s.trim().is_empty()
                    {
                        candidates.push(s.trim().to_string());
                    }
                }
            }
        }
    }

    if candidates.is_empty() {
        for srv in &cfg.dhcp_servers {
            let trimmed = srv.trim();
            if !trimmed.is_empty() && !trimmed.contains('/') {
                candidates.push(trimmed.to_string());
            }
        }
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for cand in candidates {
        if let Some(norm) = normalize_dns_server(&cand, None)
            && !is_excluded(&norm)
            && seen.insert(norm.clone())
        {
            out.push(norm);
        }
    }
    out
}

fn parse_resolv_conf(path: &Path) -> Vec<String> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    for line in content.lines() {
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(raw_ip) = parts.next()
        {
            let clean = raw_ip.split('#').next().unwrap_or(raw_ip).trim();
            if !clean.is_empty() {
                ips.push(clean.to_string());
            }
        }
    }
    ips
}

/// Collect unique GeoIP and GeoSite tags (preserving order) from enabled rules.
/// Preserves legacy `file:` / `url:` / `http(s)://` tags as raw entries.
pub fn collect_required_tags(cfg: &OpenSplitConfig) -> (Vec<String>, Vec<String>) {
    let mut geoip_tags = Vec::new();
    let mut geoip_seen = HashSet::new();
    let mut geosite_tags = Vec::new();
    let mut geosite_seen = HashSet::new();

    for rule in &cfg.rules {
        if !rule.enabled {
            continue;
        }
        for tag in &rule.geoip {
            let t = tag.trim();
            if !t.is_empty() && geoip_seen.insert(t.to_string()) {
                geoip_tags.push(t.to_string());
            }
        }
        for tag in &rule.geosite {
            let t = tag.trim();
            if !t.is_empty() && geosite_seen.insert(t.to_string()) {
                geosite_tags.push(t.to_string());
            }
        }
    }

    (geoip_tags, geosite_tags)
}

pub fn mirror_bases(mirror: &str, custom_base_url: &str) -> Vec<String> {
    match mirror {
        "github" => vec![
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo".to_string(),
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://gh-proxy.com/https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo".to_string(),
            "https://gh-proxy.org/https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo".to_string(),
            "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://gcore.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
        ],
        "jsdelivr" => vec![
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://gh-proxy.com/https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo".to_string(),
            "https://gh-proxy.org/https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo".to_string(),
            "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://gcore.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo".to_string(),
        ],
        "ghproxy" => vec![
            "https://gh-proxy.com/https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo".to_string(),
            "https://gh-proxy.org/https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo".to_string(),
            "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://gcore.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo".to_string(),
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo".to_string(),
        ],
        "custom" => {
            let trimmed = custom_base_url.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_string()]
            }
        }
        other => {
            log::warn(&format!(
                "Unknown geo_mirror '{other}', falling back to jsdelivr"
            ));
            mirror_bases("jsdelivr", custom_base_url)
        }
    }
}

pub fn resolve_candidate_urls(
    cfg: &OpenSplitConfig,
    geo_type: &str,
    raw_tag: &str,
    sticky_base: Option<&str>,
) -> Vec<String> {
    if raw_tag.starts_with("file:") {
        return Vec::new();
    }
    if let Some(u) = raw_tag.strip_prefix("url:") {
        let mut out = vec![u.to_string()];
        if u.contains('!') {
            out.push(u.replace('!', "%21"));
        }
        return dedup_vec(out);
    }
    if raw_tag.starts_with("http://") || raw_tag.starts_with("https://") {
        let mut out = vec![raw_tag.to_string()];
        if raw_tag.contains('!') {
            out.push(raw_tag.replace('!', "%21"));
        }
        return dedup_vec(out);
    }
    if geo_type != "geoip" && geo_type != "geosite" {
        return Vec::new();
    }

    let mirror = cfg.global.geo_mirror.as_str();
    let bases = mirror_bases(mirror, &cfg.global.geo_custom_base_url);
    if bases.is_empty() {
        if mirror == "custom" {
            log::error("geo_custom_base_url is empty while geo_mirror='custom'");
        }
        return Vec::new();
    }

    let has_bang = raw_tag.contains('!');
    let enc_raw = raw_tag.replace('!', "%21");
    let mut cands = Vec::new();

    if mirror != "custom"
        && let Some(sb) = sticky_base
        && !sb.is_empty()
    {
        cands.push(format!("{sb}/{geo_type}/{raw_tag}.list"));
        if has_bang {
            cands.push(format!("{sb}/{geo_type}/{enc_raw}.list"));
        }
    }

    for b in &bases {
        cands.push(format!("{b}/{geo_type}/{raw_tag}.list"));
    }

    if has_bang {
        if let Some(first_base) = bases.first() {
            cands.push(format!("{first_base}/{geo_type}/{enc_raw}.list"));
        }
        if mirror != "custom" {
            cands.push(format!(
                "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/{geo_type}/{enc_raw}.list"
            ));
            cands.push(format!(
                "https://gh-proxy.com/https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/{geo_type}/{enc_raw}.list"
            ));
        }
    }

    if geo_type == "geoip" && mirror != "custom" {
        cands.push(format!(
            "https://testingcf.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/{raw_tag}.txt"
        ));
        cands.push(format!(
            "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/{raw_tag}.txt"
        ));
        cands.push(format!(
            "https://gh-proxy.com/https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/{raw_tag}.txt"
        ));
    }

    dedup_vec(cands)
}

fn dedup_vec(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_empty() && seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

pub fn resolve_local_file(env: &AppEnv, raw_tag: &str) -> Option<PathBuf> {
    let stripped = raw_tag.strip_prefix("file:")?;
    let norm = platform::normalize_path(stripped);
    if norm.is_file() {
        return Some(norm);
    }
    if env.has_sys_root() {
        let sys_cand = env.sys_path(stripped);
        if sys_cand.is_file() {
            return Some(sys_cand);
        }
    }
    None
}

/// Detect whether downloaded bytes represent an empty payload or an HTML/XML/JSON error page.
pub fn is_error_page_bytes(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    for line in text.lines() {
        let trimmed = line.trim_end_matches('\r').trim();
        if trimmed.is_empty() {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if let Some(after_doctype) = low.strip_prefix("<!doctype") {
            let rest = after_doctype.trim_start();
            if rest.starts_with("html") {
                return true;
            }
        }
        if low.starts_with("<html")
            || low.starts_with("<?xml")
            || low.starts_with("<head")
            || low.starts_with("<title")
        {
            return true;
        }
        if let Some(after_brace) = low.strip_prefix('{') {
            let inner = after_brace.trim_start();
            if inner.starts_with("\"error\"")
                || inner.starts_with("\"message\"")
                || inner.starts_with("\"status\"")
                || inner.starts_with("\"code\"")
            {
                return true;
            }
        }
        return false;
    }
    true
}

pub fn is_error_page(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return true;
    };
    is_error_page_bytes(&bytes)
}

fn detect_http_client(env: &AppEnv) -> Option<HttpClient> {
    if platform::command_exists(env, "curl") {
        Some(HttpClient::Curl)
    } else if platform::command_exists(env, "uclient-fetch") {
        Some(HttpClient::UclientFetch)
    } else if platform::command_exists(env, "wget") {
        Some(HttpClient::Wget)
    } else {
        None
    }
}

fn parse_url_host_port(url: &str) -> (String, String) {
    let default_port = if url.starts_with("http://") {
        "80"
    } else {
        "443"
    };
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let hostport = rest.split('/').next().unwrap_or("");
    if hostport.starts_with('[') {
        return (String::new(), default_port.to_string());
    }
    if let Some((h, p)) = hostport.split_once(':') {
        (h.to_string(), p.to_string())
    } else {
        (hostport.to_string(), default_port.to_string())
    }
}

fn resolve_host_direct_v4(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    host: &str,
) -> Option<String> {
    if host.is_empty()
        || host.contains(':')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || parse_strict_ipv4(host).is_some()
    {
        return None;
    }
    if !platform::command_exists(env, "nslookup") {
        return None;
    }

    let dns_ip = resolve_direct_dns_servers(env, cfg)
        .into_iter()
        .map(|s| strip_dns_server_ip(&s))
        .find(|ip| parse_strict_ipv4(ip).is_some())?;

    let mut out = platform::run_command_output(env, "nslookup", &["-timeout=3", host, &dns_ip]).ok()?;
    let mut combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let low = combined.to_ascii_lowercase();
    if low.contains("unrecognized") || low.contains("invalid") || low.contains("usage:") {
        out = platform::run_command_output(env, "nslookup", &[host, &dns_ip]).ok()?;
        combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let mut in_ans = false;
    for line in combined.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Name:") {
            in_ans = true;
            continue;
        }
        if in_ans && trimmed.starts_with("Address") {
            let mut tokens = trimmed.split_whitespace();
            let _ = tokens.next();
            for tok in tokens {
                let cand = if let Some((h, p)) = tok.rsplit_once(':') {
                    if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                        h
                    } else {
                        tok
                    }
                } else {
                    tok
                };
                if let Some(ip) = parse_strict_ipv4(cand)
                    && !is_private_or_reserved_v4(ip)
                {
                    return Some(ip.to_string());
                }
            }
        }
    }

    None
}

fn clean_command_err(stdout: &[u8], stderr: &[u8]) -> String {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr)
    );
    let last_line = combined
        .replace('\r', "\n")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .next_back()
        .unwrap_or("")
        .to_string();
    let collapsed: String = last_line.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() > 160 {
        collapsed[..160].to_string()
    } else {
        collapsed
    }
}

/// Download `url` into `dest` using system `curl`, `uclient-fetch`, or `wget` (never embedded TLS).
pub fn fetch_url(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    url: &str,
    dest: &Path,
    retries_override: Option<u32>,
) -> Result<()> {
    let Some(client) = detect_http_client(env) else {
        log::error("No HTTP client found (need curl, uclient-fetch, or wget)");
        return Err(OpenSplitError::Network(
            "no HTTP client found (need curl, uclient-fetch, or wget)".to_string(),
        ));
    };

    let timeout = env.geo_timeout.max(1);
    let conn_timeout = timeout.min(10);
    let retries = retries_override.unwrap_or(env.geo_retries).max(1);
    let delay = env.geo_retry_delay;

    let timeout_str = timeout.to_string();
    let conn_timeout_str = conn_timeout.to_string();
    let dest_str = dest.to_string_lossy().into_owned();
    let (host, port) = parse_url_host_port(url);

    let mut last_err = String::new();
    let mut prev_rc: i32 = 0;

    for attempt in 1..=retries {
        let _ = fs::remove_file(dest);
        let mut args: Vec<String> = Vec::new();

        match client {
            HttpClient::Curl => {
                args.push("-fsSLg".to_string());
                if attempt == 2 {
                    args.push("-4".to_string());
                    args.push("--http1.1".to_string());
                    if matches!(prev_rc, 6 | 7 | 28 | 35 | 52 | 56)
                        && !host.is_empty()
                        && let Some(direct_ip) = resolve_host_direct_v4(env, cfg, &host)
                    {
                        log::debug(&format!(
                            "Retrying {url} via direct WAN DNS IP {direct_ip}"
                        ));
                        args.push("--resolve".to_string());
                        args.push(format!("{host}:{port}:{direct_ip}"));
                    }
                } else if attempt >= 3 {
                    args.push("--http1.1".to_string());
                }
                args.push("--connect-timeout".to_string());
                args.push(conn_timeout_str.clone());
                args.push("--max-time".to_string());
                args.push(timeout_str.clone());
                args.push("-o".to_string());
                args.push(dest_str.clone());
                args.push(url.to_string());
            }
            HttpClient::UclientFetch => {
                if attempt == 2 {
                    args.push("-4".to_string());
                }
                args.push("-T".to_string());
                args.push(timeout_str.clone());
                args.push("-O".to_string());
                args.push(dest_str.clone());
                args.push(url.to_string());
            }
            HttpClient::Wget => {
                if attempt == 2 {
                    args.push("-4".to_string());
                }
                args.push("-T".to_string());
                args.push(timeout_str.clone());
                args.push("-O".to_string());
                args.push(dest_str.clone());
                args.push(url.to_string());
            }
        }

        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = platform::run_command_output(env, client.as_str(), &arg_refs);

        let (mut rc, mut clean_err) = match output {
            Ok(out) => {
                let code = out.status.code().unwrap_or(1);
                let msg = clean_command_err(&out.stdout, &out.stderr);
                (code, msg)
            }
            Err(err) => (1, err.to_string()),
        };
        prev_rc = rc;

        let non_empty = fs::metadata(dest).map(|m| m.len() > 0).unwrap_or(false);
        if rc == 0 && non_empty {
            if is_error_page(dest) {
                rc = 99;
                clean_err = "received HTML/JSON error page instead of rule list".to_string();
                let _ = fs::remove_file(dest);
            } else {
                return Ok(());
            }
        } else if rc == 0 && !non_empty {
            clean_err = "empty response body".to_string();
        }

        last_err = if clean_err.is_empty() {
            format!("{} rc={rc}", client.as_str())
        } else {
            format!("{} rc={rc}: {clean_err}", client.as_str())
        };
        log::debug(&format!(
            "Fetch attempt {attempt}/{retries} failed ({last_err}) for {url}"
        ));

        if clean_err.contains(" 404")
            || clean_err.contains(": 404")
            || clean_err.contains("Not Found")
            || clean_err.contains("HTML/JSON error page")
        {
            break;
        }

        if attempt < retries && delay > 0 {
            thread::sleep(Duration::from_secs(delay));
        }
    }

    let _ = fs::remove_file(dest);
    Err(OpenSplitError::Network(last_err))
}

/// Strip inline comments (`#`, `//`), Clash YAML `payload:` / `rules:` headers,
/// YAML list prefixes (`- `), and matching outer single/double quotes.
fn strip_clash_yaml_item(raw: &str) -> Option<&str> {
    let mut s = raw.trim_end_matches('\r');
    if let Some(pos) = s.find('#') {
        s = &s[..pos];
    }
    if let Some(pos) = s.find("//") {
        s = &s[..pos];
    }
    s = s.trim();
    if s.is_empty() {
        return None;
    }

    let low = s.to_ascii_lowercase();
    if low == "payload:" || low == "rules:" {
        return None;
    }

    if let Some(after_dash) = s.strip_prefix('-') {
        let first = after_dash.as_bytes().first().copied();
        if matches!(first, Some(b' ' | b'\t' | b'\'' | b'"')) {
            s = after_dash.trim();
        }
    }

    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\''))
            || (s.starts_with('"') && s.ends_with('"')))
    {
        s = s[1..s.len() - 1].trim();
    }

    if s.is_empty() { None } else { Some(s) }
}

/// Clean, validate, normalize, deduplicate, and filter covered/overlapping CIDRs from raw GeoIP text.
/// Preserves disjoint CIDRs while dropping strict subset CIDRs covered by a wider prefix.
pub fn clean_geoip_lines(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut v4_cidrs: Vec<Ipv4Cidr> = Vec::new();
    let mut v6_cidrs: Vec<Ipv6Cidr> = Vec::new();
    let mut bad_count: usize = 0;

    for line in raw.lines() {
        let Some(mut s) = strip_clash_yaml_item(line) else {
            continue;
        };

        let low = s.to_ascii_lowercase();
        if low.starts_with("domain,")
            || low.starts_with("domain-suffix,")
            || low.starts_with("domain-keyword,")
            || low.starts_with("domain-regex,")
            || low.starts_with("domain-set,")
            || low.starts_with("process-name,")
            || low.starts_with("process-path,")
            || low.starts_with("dst-port,")
            || low.starts_with("src-port,")
            || low.starts_with("geoip,")
            || low.starts_with("geosite,")
            || low.starts_with("rule-set,")
            || low.starts_with("ip-asn,")
            || low == "match"
            || low.starts_with("match,")
        {
            continue;
        }

        if (low.starts_with("ip-cidr,")
            || low.starts_with("ip-cidr6,")
            || low.starts_with("src-ip-cidr,")
            || low.starts_with("src-ip-cidr6,"))
            && let Some((_, rest)) = s.split_once(',')
        {
            s = rest;
        }
        if let Some((before_mod, _)) = s.split_once(',') {
            s = before_mod;
        }
        s = s.trim();
        if s.is_empty() {
            continue;
        }

        if s.contains(':') {
            if let Some(cidr) = Ipv6Cidr::parse(s) {
                v6_cidrs.push(cidr);
            } else {
                bad_count += 1;
            }
        } else if s.contains('.') {
            if let Some(cidr) = Ipv4Cidr::parse(s) {
                v4_cidrs.push(cidr);
            } else {
                bad_count += 1;
            }
        } else {
            bad_count += 1;
        }
    }

    if bad_count > 0 {
        log::debug(&format!(
            "GeoIP normalizer skipped {bad_count} invalid line(s)"
        ));
    }

    let v4_filtered = filter_overlapping_v4(v4_cidrs)
        .into_iter()
        .map(|c| c.to_string())
        .collect();
    let v6_filtered = filter_overlapping_v6(v6_cidrs)
        .into_iter()
        .map(|c| c.to_string())
        .collect();

    (v4_filtered, v6_filtered)
}

fn filter_overlapping_v4(mut cidrs: Vec<Ipv4Cidr>) -> Vec<Ipv4Cidr> {
    if cidrs.is_empty() {
        return cidrs;
    }
    cidrs.sort_unstable();
    let mut out: Vec<Ipv4Cidr> = Vec::with_capacity(cidrs.len());
    for cidr in cidrs {
        if let Some(&prev) = out.last()
            && cidr.is_subset_of(prev)
        {
            continue;
        }
        out.push(cidr);
    }
    out
}

fn filter_overlapping_v6(mut cidrs: Vec<Ipv6Cidr>) -> Vec<Ipv6Cidr> {
    if cidrs.is_empty() {
        return cidrs;
    }
    cidrs.sort_unstable();
    let mut out: Vec<Ipv6Cidr> = Vec::with_capacity(cidrs.len());
    for cidr in cidrs {
        if let Some(&prev) = out.last()
            && cidr.is_subset_of(prev)
        {
            continue;
        }
        out.push(cidr);
    }
    out
}

/// Clean, validate, lowercase, and deduplicate domain entries from raw GeoSite text.
pub fn clean_geosite_lines(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut skipped_unsup: usize = 0;
    let mut bad_count: usize = 0;

    for line in raw.lines() {
        let Some(mut s) = strip_clash_yaml_item(line) else {
            continue;
        };

        let low = s.to_ascii_lowercase();
        if low.starts_with("regexp:")
            || low.starts_with("keyword:")
            || low.starts_with("include:")
            || low.starts_with("domain-keyword,")
            || low.starts_with("domain-regex,")
            || low.starts_with("ip-cidr,")
            || low.starts_with("ip-cidr6,")
            || low.starts_with("src-ip-cidr,")
            || low.starts_with("src-ip-cidr6,")
            || low.starts_with("ip-asn,")
            || low.starts_with("dst-port,")
            || low.starts_with("src-port,")
            || low.starts_with("process-name,")
            || low.starts_with("process-path,")
            || low.starts_with("geoip,")
            || low.starts_with("geosite,")
            || low.starts_with("rule-set,")
            || low == "match"
            || low.starts_with("match,")
        {
            skipped_unsup += 1;
            continue;
        }

        if low.starts_with("domain-suffix,") || low.starts_with("domain,") {
            if let Some((_, after_kw)) = s.split_once(',') {
                s = after_kw.split(',').next().unwrap_or("");
            }
        } else if (low.starts_with("full:") || low.starts_with("domain:"))
            && let Some((_, after_colon)) = s.split_once(':')
        {
            s = after_colon;
        }

        s = s.trim();
        if let Some(rest) = s.strip_prefix("+.").or_else(|| s.strip_prefix("*.")) {
            s = rest;
        }
        s = s.trim_start_matches('.').trim_end_matches('.');

        if let Some(at_pos) = s.find('@') {
            s = &s[..at_pos];
        }
        let dom = s.trim().to_ascii_lowercase();
        if dom.is_empty() {
            continue;
        }

        if !is_valid_domain(&dom) {
            bad_count += 1;
            continue;
        }
        if seen.insert(dom.clone()) {
            out.push(dom);
        }
    }

    if skipped_unsup > 0 {
        log::debug(&format!(
            "GeoSite normalizer skipped {skipped_unsup} unsupported regexp/keyword line(s)"
        ));
    }
    if bad_count > 0 {
        log::debug(&format!(
            "GeoSite normalizer skipped {bad_count} invalid domain line(s)"
        ));
    }

    out
}

fn dir_has_geo_data(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let is_geo = (name.starts_with("geoip_") && (name.ends_with(".v4") || name.ends_with(".v6")))
            || (name.starts_with("geosite_") && name.ends_with(".domains"));
        if is_geo && fs::metadata(&path).map(|m| m.len() > 0).unwrap_or(false) {
            return true;
        }
    }
    false
}

fn install_if_changed(staged: &Path, dst: &Path) -> Result<bool> {
    let staged_bytes = fs::read(staged)?;
    if let Ok(existing) = fs::read(dst)
        && existing == staged_bytes
    {
        let _ = fs::remove_file(staged);
        return Ok(false);
    }
    let res = atomic_write(dst, &staged_bytes);
    let _ = fs::remove_file(staged);
    res?;
    Ok(true)
}

/// Migrate cached Geo files from legacy volatile `${SYS_ROOT}/var/lib/opensplit/geo`
/// to persistent `geo_dir` when upgrading without losing cached data.
pub fn migrate_legacy_cache(env: &AppEnv, geo_dir: &Path) -> Result<()> {
    if env.dry_run {
        return Ok(());
    }
    let legacy_dir = env.sys_path("/var/lib/opensplit/geo");
    if !legacy_dir.is_dir() || legacy_dir == geo_dir {
        return Ok(());
    }
    if let (Ok(l_real), Ok(t_real)) = (fs::canonicalize(&legacy_dir), fs::canonicalize(geo_dir))
        && l_real == t_real
    {
        return Ok(());
    }
    if dir_has_geo_data(geo_dir) || !dir_has_geo_data(&legacy_dir) {
        return Ok(());
    }
    if ensure_dir(geo_dir).is_err() {
        return Ok(());
    }

    let mut migrated = 0usize;
    if let Ok(entries) = fs::read_dir(&legacy_dir) {
        for entry in entries.flatten() {
            let src = entry.path();
            let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let is_geo = (name.starts_with("geoip_")
                && (name.ends_with(".v4") || name.ends_with(".v6")))
                || (name.starts_with("geosite_") && name.ends_with(".domains"));
            if !is_geo || !fs::metadata(&src).map(|m| m.len() > 0).unwrap_or(false) {
                continue;
            }
            if let Ok(bytes) = fs::read(&src)
                && atomic_write(&geo_dir.join(name), &bytes).is_ok()
            {
                migrated += 1;
            }
        }
    }

    if migrated > 0 {
        let legacy_meta = legacy_dir.join("meta.json");
        if fs::metadata(&legacy_meta).map(|m| m.len() > 0).unwrap_or(false)
            && let Ok(bytes) = fs::read(&legacy_meta)
        {
            let _ = atomic_write(&geo_dir.join("meta.json"), &bytes);
        }
        log::info(&format!(
            "Migrated {migrated} Geo cache file(s) from {} to persistent directory {}",
            legacy_dir.display(),
            geo_dir.display()
        ));
    }

    Ok(())
}

/// Ensure every referenced GeoIP/GeoSite file exists on disk before nftables build.
pub fn ensure_geo_files(env: &AppEnv, cfg: &OpenSplitConfig) -> Result<()> {
    let geo_dir = effective_geo_dir(env, cfg);
    migrate_legacy_cache(env, geo_dir)?;
    ensure_dir(geo_dir)?;

    let (geoip_tags, geosite_tags) = collect_required_tags(cfg);
    let mut sticky: Option<String> = None;

    for raw_tag in geoip_tags {
        if raw_tag.starts_with("file:") {
            let _ = update_single_tag(env, cfg, "geoip", &raw_tag, true, &mut sticky);
        }
        let v4 = geo_file_v4(geo_dir, &raw_tag);
        let v6 = geo_file_v6(geo_dir, &raw_tag);
        if !v4.exists() {
            let _ = atomic_write(&v4, b"");
        }
        if !v6.exists() {
            let _ = atomic_write(&v6, b"");
        }
    }

    for raw_tag in geosite_tags {
        if raw_tag.starts_with("file:") {
            let _ = update_single_tag(env, cfg, "geosite", &raw_tag, true, &mut sticky);
        }
        let dom = geo_file_domains(geo_dir, &raw_tag);
        if !dom.exists() {
            let _ = atomic_write(&dom, b"");
        }
    }

    Ok(())
}

fn next_stage_path(state_dir: &Path, label: &str) -> PathBuf {
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    state_dir.join(format!(".{label}.{}.{seq}", std::process::id()))
}

fn normalize_and_install_raw(
    env: &AppEnv,
    geo_dir: &Path,
    geo_type: &str,
    raw_tag: &str,
    raw_text: &str,
) -> std::result::Result<(usize, usize), String> {
    let safe = geo_sanitize_tag(raw_tag);
    if geo_type == "geoip" {
        let (v4, v6) = clean_geoip_lines(raw_text);
        if v4.is_empty() && v6.is_empty() && !raw_tag.starts_with("file:") {
            return Err("downloaded GeoIP contained 0 valid CIDRs".to_string());
        }
        let stage4 = next_stage_path(&env.state_dir, &format!("stage_geoip_{safe}_v4"));
        let stage6 = next_stage_path(&env.state_dir, &format!("stage_geoip_{safe}_v6"));
        let mut s4 = v4.join("\n");
        if !s4.is_empty() {
            s4.push('\n');
        }
        let mut s6 = v6.join("\n");
        if !s6.is_empty() {
            s6.push('\n');
        }
        fs::write(&stage4, s4.as_bytes()).map_err(|e| e.to_string())?;
        if let Err(e) = fs::write(&stage6, s6.as_bytes()) {
            let _ = fs::remove_file(&stage4);
            return Err(e.to_string());
        }
        if let Err(e) = install_if_changed(&stage4, &geo_file_v4(geo_dir, raw_tag)) {
            let _ = fs::remove_file(&stage6);
            return Err(format!(
                "Failed to persist GeoIP '{raw_tag}' v4 into {}: {e}",
                geo_dir.display()
            ));
        }
        if let Err(e) = install_if_changed(&stage6, &geo_file_v6(geo_dir, raw_tag)) {
            return Err(format!(
                "Failed to persist GeoIP '{raw_tag}' v6 into {}: {e}",
                geo_dir.display()
            ));
        }
        Ok((v4.len(), v6.len()))
    } else {
        let doms = clean_geosite_lines(raw_text);
        if doms.is_empty() && !raw_tag.starts_with("file:") {
            return Err("downloaded GeoSite contained 0 valid domains".to_string());
        }
        let staged = next_stage_path(&env.state_dir, &format!("stage_geosite_{safe}_dom"));
        let mut sdom = doms.join("\n");
        if !sdom.is_empty() {
            sdom.push('\n');
        }
        fs::write(&staged, sdom.as_bytes()).map_err(|e| e.to_string())?;
        install_if_changed(&staged, &geo_file_domains(geo_dir, raw_tag)).map_err(|e| {
            format!(
                "Failed to persist GeoSite '{raw_tag}' into {}: {e}",
                geo_dir.display()
            )
        })?;
        Ok((doms.len(), 0))
    }
}

fn update_single_tag(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    geo_type: &str,
    raw_tag: &str,
    force: bool,
    sticky_base: &mut Option<String>,
) -> std::result::Result<(), String> {
    ensure_dir(&env.state_dir).map_err(|e| e.to_string())?;
    let geo_dir = effective_geo_dir(env, cfg);
    ensure_dir(geo_dir).map_err(|e| e.to_string())?;
    let safe = geo_sanitize_tag(raw_tag);

    if raw_tag.starts_with("file:") {
        let Some(local_path) = resolve_local_file(env, raw_tag) else {
            let msg = format!(
                "Local {geo_type} file not found: {}",
                raw_tag.strip_prefix("file:").unwrap_or(raw_tag)
            );
            log::warn(&msg);
            return Err(msg);
        };
        let raw_text = fs::read_to_string(&local_path).map_err(|e| e.to_string())?;
        let (c1, c2) = normalize_and_install_raw(env, geo_dir, geo_type, raw_tag, &raw_text)?;
        if geo_type == "geoip" {
            log::info(&format!(
                "Loaded local GeoIP '{raw_tag}' ({safe}): v4/v6={c1} {c2}"
            ));
        } else {
            log::info(&format!(
                "Loaded local GeoSite '{raw_tag}' ({safe}): domains={c1}"
            ));
        }
        return Ok(());
    }

    if !force {
        let cached = if geo_type == "geoip" {
            fs::metadata(geo_file_v4(geo_dir, raw_tag))
                .map(|m| m.len() > 0)
                .unwrap_or(false)
                || fs::metadata(geo_file_v6(geo_dir, raw_tag))
                    .map(|m| m.len() > 0)
                    .unwrap_or(false)
        } else {
            fs::metadata(geo_file_domains(geo_dir, raw_tag))
                .map(|m| m.len() > 0)
                .unwrap_or(false)
        };
        if cached {
            log::debug(&format!(
                "{geo_type} '{raw_tag}' cache exists, skipping download (force=0)"
            ));
            return Ok(());
        }
    }

    let cands = resolve_candidate_urls(cfg, geo_type, raw_tag, sticky_base.as_deref());
    if cands.is_empty() {
        let msg = format!("Failed to resolve URL for {geo_type}:{raw_tag}");
        log::error(&msg);
        return Err(msg);
    }

    let cand_total = cands.len();
    let cand_retries = if cand_total > 1 && env.geo_retries > 2 {
        2
    } else {
        env.geo_retries
    };
    let raw_tmp = next_stage_path(&env.state_dir, &format!("dl_{geo_type}_{safe}"));
    let mut last_reason = String::new();

    for (idx, cand_url) in cands.iter().enumerate() {
        if idx == 0 {
            log::info(&format!(
                "Downloading {geo_type} '{raw_tag}' from {cand_url}"
            ));
        } else {
            let reason = if last_reason.is_empty() {
                "unknown error"
            } else {
                &last_reason
            };
            log::warn(&format!(
                "Primary/previous download failed for {geo_type} '{raw_tag}' ({reason}); trying fallback {cand_url}"
            ));
        }

        if let Err(err) = fetch_url(env, cfg, cand_url, &raw_tmp, Some(cand_retries)) {
            last_reason = err.to_string().trim_start_matches("Network error: ").to_string();
            let _ = fs::remove_file(&raw_tmp);
            continue;
        }

        let raw_bytes = match fs::read(&raw_tmp) {
            Ok(b) => b,
            Err(e) => {
                let _ = fs::remove_file(&raw_tmp);
                last_reason = e.to_string();
                continue;
            }
        };
        let _ = fs::remove_file(&raw_tmp);
        let raw_text = String::from_utf8_lossy(&raw_bytes);

        match normalize_and_install_raw(env, geo_dir, geo_type, raw_tag, &raw_text) {
            Ok((c1, c2)) => {
                if geo_type == "geoip" {
                    log::info(&format!(
                        "Updated GeoIP '{raw_tag}' ({safe}): v4={c1}, v6={c2}"
                    ));
                } else {
                    log::info(&format!(
                        "Updated GeoSite '{raw_tag}' ({safe}): domains={c1}"
                    ));
                }
                if idx > 0 && cand_url.contains("MetaCubeX/meta-rules-dat") {
                    let marker = format!("/{geo_type}/");
                    if let Some((base, _)) = cand_url.split_once(&marker)
                        && !base.is_empty()
                    {
                        *sticky_base = Some(base.to_string());
                    }
                }
                return Ok(());
            }
            Err(reason) => {
                last_reason = reason;
                continue;
            }
        }
    }

    let _ = fs::remove_file(&raw_tmp);
    let final_reason = if last_reason.is_empty() {
        "all mirrors failed".to_string()
    } else {
        last_reason
    };
    log::error(&format!(
        "Failed to download {geo_type} '{raw_tag}' ({final_reason}); preserving existing cache"
    ));
    Err(final_reason)
}

/// Update GeoIP and GeoSite data files under `geo_update` lock.
/// Continues updating remaining tags on partial failure, always writes `meta.json` and
/// regenerates dnsmasq drop-ins, and reports `ok: false` if any configured tag failed.
pub fn update_geo(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    force: bool,
    only_tag: Option<&str>,
) -> Result<GeoUpdateResult> {
    let geo_dir = effective_geo_dir(env, cfg);
    migrate_legacy_cache(env, geo_dir)?;
    ensure_dir(&env.state_dir)?;
    ensure_dir(geo_dir)?;

    let _guard = lock::acquire_lock(env, "geo_update", 30)?;

    let (geoip_tags, geosite_tags) = collect_required_tags(cfg);
    let filter_tag = only_tag.map(str::trim).filter(|s| !s.is_empty());

    if geoip_tags.is_empty() && geosite_tags.is_empty() && filter_tag.is_none() {
        log::info("No GeoIP/GeoSite tags configured in enabled UCI rules");
        let meta = write_geo_meta(env, cfg, platform::now_epoch())?;
        let _ = crate::dnsmasq::generate_and_apply_dnsmasq(env, cfg, true);
        return Ok(GeoUpdateResult {
            ok: true,
            updated_tags: Vec::new(),
            failed_tags: Vec::new(),
            meta,
        });
    }

    let mut sticky_base: Option<String> = None;
    let mut updated_tags = Vec::new();
    let mut failed_tags = Vec::new();
    let mut matched_any = false;

    for raw_tag in &geoip_tags {
        if let Some(ft) = filter_tag
            && raw_tag != ft
            && geo_sanitize_tag(raw_tag) != ft
        {
            continue;
        }
        matched_any = true;
        match update_single_tag(env, cfg, "geoip", raw_tag, force, &mut sticky_base) {
            Ok(()) => updated_tags.push(format!("geoip:{raw_tag}")),
            Err(err) => failed_tags.push((format!("geoip:{raw_tag}"), err)),
        }
    }

    for raw_tag in &geosite_tags {
        if let Some(ft) = filter_tag
            && raw_tag != ft
            && geo_sanitize_tag(raw_tag) != ft
        {
            continue;
        }
        matched_any = true;
        match update_single_tag(env, cfg, "geosite", raw_tag, force, &mut sticky_base) {
            Ok(()) => updated_tags.push(format!("geosite:{raw_tag}")),
            Err(err) => failed_tags.push((format!("geosite:{raw_tag}"), err)),
        }
    }

    if let Some(ft) = filter_tag
        && !matched_any
    {
        log::info(&format!(
            "Tag '{ft}' not in enabled UCI rules; updating as GeoIP & GeoSite if available"
        ));
        if update_single_tag(env, cfg, "geoip", ft, force, &mut sticky_base).is_ok() {
            updated_tags.push(format!("geoip:{ft}"));
        }
        if update_single_tag(env, cfg, "geosite", ft, force, &mut sticky_base).is_ok() {
            updated_tags.push(format!("geosite:{ft}"));
        }
    }

    let meta = write_geo_meta(env, cfg, platform::now_epoch())?;
    let _ = crate::dnsmasq::generate_and_apply_dnsmasq(env, cfg, true);

    Ok(GeoUpdateResult {
        ok: failed_tags.is_empty(),
        updated_tags,
        failed_tags,
        meta,
    })
}

fn count_non_empty_lines(path: &Path) -> u64 {
    let Ok(content) = fs::read_to_string(path) else {
        return 0;
    };
    content
        .lines()
        .filter(|l| !l.trim_end_matches('\r').trim().is_empty())
        .count() as u64
}

fn build_geo_meta(env: &AppEnv, cfg: &OpenSplitConfig, ts: u64) -> GeoMeta {
    let geo_dir = effective_geo_dir(env, cfg);
    let mut set_keys: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if let Ok(entries) = fs::read_dir(geo_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let key = if let Some(stem) = name.strip_suffix(".v4") {
                stem.starts_with("geoip_").then_some(stem)
            } else if let Some(stem) = name.strip_suffix(".v6") {
                stem.starts_with("geoip_").then_some(stem)
            } else if let Some(stem) = name.strip_suffix(".domains") {
                stem.starts_with("geosite_").then_some(stem)
            } else {
                None
            };
            if let Some(k) = key
                && seen.insert(k.to_string())
            {
                set_keys.push(k.to_string());
            }
        }
    }
    set_keys.sort();

    let mut sets = BTreeMap::new();
    for key in set_keys {
        if key.starts_with("geoip_") {
            let c4 = count_non_empty_lines(&geo_dir.join(format!("{key}.v4")));
            let c6 = count_non_empty_lines(&geo_dir.join(format!("{key}.v6")));
            sets.insert(
                key,
                GeoSetInfo {
                    v4_count: Some(c4),
                    v6_count: Some(c6),
                    domain_count: None,
                },
            );
        } else if key.starts_with("geosite_") {
            let cd = count_non_empty_lines(&geo_dir.join(format!("{key}.domains")));
            sets.insert(
                key,
                GeoSetInfo {
                    v4_count: None,
                    v6_count: None,
                    domain_count: Some(cd),
                },
            );
        }
    }

    GeoMeta {
        last_updated: ts,
        mirror: cfg.global.geo_mirror.clone(),
        geo_dir: geo_dir.to_string_lossy().into_owned(),
        dnsmasq_nftset_supported: crate::dnsmasq::dnsmasq_supports_nftset(env),
        sets,
    }
}

pub fn write_geo_meta(env: &AppEnv, cfg: &OpenSplitConfig, ts: u64) -> Result<GeoMeta> {
    let geo_dir = effective_geo_dir(env, cfg);
    ensure_dir(geo_dir)?;
    let meta = build_geo_meta(env, cfg, ts);
    let mut json = serde_json::to_string_pretty(&meta)?;
    json.push('\n');
    atomic_write(&geo_dir.join("meta.json"), json.as_bytes())?;
    Ok(meta)
}

/// Read or refresh cached `<geo_dir>/meta.json`, reusing cached counts when disk files,
/// mirror, `geo_dir`, and `dnsmasq_nftset_supported` are unchanged.
pub fn read_geo_meta(env: &AppEnv, cfg: &OpenSplitConfig) -> GeoMeta {
    let geo_dir = effective_geo_dir(env, cfg);
    let _ = migrate_legacy_cache(env, geo_dir);
    let meta_path = geo_dir.join("meta.json");

    let mut fallback_ts = 0u64;
    let want_nftset = crate::dnsmasq::dnsmasq_supports_nftset(env);
    let want_geo_dir = geo_dir.to_string_lossy().into_owned();

    if let Ok(meta_stat) = fs::metadata(&meta_path)
        && meta_stat.len() > 0
        && let Ok(raw) = fs::read_to_string(&meta_path)
        && let Ok(parsed) = serde_json::from_str::<GeoMeta>(&raw)
    {
        fallback_ts = parsed.last_updated;
        let meta_mtime = meta_stat.modified().ok();
        let mut stale = false;
        let mut disk_keys = HashSet::new();

        if let Ok(entries) = fs::read_dir(geo_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let key = if let Some(stem) = name.strip_suffix(".v4") {
                    stem.starts_with("geoip_").then_some(stem)
                } else if let Some(stem) = name.strip_suffix(".v6") {
                    stem.starts_with("geoip_").then_some(stem)
                } else if let Some(stem) = name.strip_suffix(".domains") {
                    stem.starts_with("geosite_").then_some(stem)
                } else {
                    None
                };
                if let Some(k) = key {
                    disk_keys.insert(k.to_string());
                    if let (Some(mm), Ok(fm)) = (meta_mtime, fs::metadata(&path).and_then(|m| m.modified()))
                        && fm > mm
                    {
                        stale = true;
                        break;
                    }
                }
            }
        }

        let meta_keys: HashSet<String> = parsed.sets.keys().cloned().collect();
        if !stale
            && parsed.mirror == cfg.global.geo_mirror
            && parsed.geo_dir == want_geo_dir
            && parsed.dnsmasq_nftset_supported == want_nftset
            && meta_keys == disk_keys
        {
            return parsed;
        }
    }

    let built = build_geo_meta(env, cfg, fallback_ts);
    if !env.dry_run
        && geo_dir.is_dir()
        && let Ok(mut json) = serde_json::to_string_pretty(&built)
    {
        json.push('\n');
        let staged = next_stage_path(&env.state_dir, "meta_json");
        let _ = ensure_dir(&env.state_dir);
        if fs::write(&staged, json.as_bytes()).is_ok() {
            let _ = install_if_changed(&staged, &meta_path);
        } else {
            let _ = fs::remove_file(&staged);
            let _ = atomic_write(&meta_path, json.as_bytes());
        }
    }
    built
}

pub fn geo_status_summary(env: &AppEnv, cfg: &OpenSplitConfig) -> GeoStatus {
    read_geo_meta(env, cfg)
}

pub fn load_geoip_v4(env: &AppEnv, cfg: &OpenSplitConfig, raw_tag: &str) -> Vec<Ipv4Cidr> {
    let path = geo_file_v4(effective_geo_dir(env, cfg), raw_tag);
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(|l| {
            let s = l.trim_end_matches('\r').trim();
            if s.is_empty() || s.starts_with('#') {
                None
            } else {
                Ipv4Cidr::parse(s)
            }
        })
        .collect()
}

pub fn load_geoip_v6(env: &AppEnv, cfg: &OpenSplitConfig, raw_tag: &str) -> Vec<Ipv6Cidr> {
    let path = geo_file_v6(effective_geo_dir(env, cfg), raw_tag);
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(|l| {
            let s = l.trim_end_matches('\r').trim();
            if s.is_empty() || s.starts_with('#') {
                None
            } else {
                Ipv6Cidr::parse(s)
            }
        })
        .collect()
}

pub fn load_geosite_domains(env: &AppEnv, cfg: &OpenSplitConfig, raw_tag: &str) -> Vec<String> {
    let path = geo_file_domains(effective_geo_dir(env, cfg), raw_tag);
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(|l| {
            let s = l.trim_end_matches('\r').trim().to_ascii_lowercase();
            if s.is_empty() || s.starts_with('#') {
                None
            } else {
                Some(s)
            }
        })
        .collect()
}

/// Format a normalized `.v4` or `.v6` CIDR file into comma-separated nftables set elements.
pub fn format_nft_elements(path: &Path) -> Result<String> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(err) => return Err(OpenSplitError::Io(err)),
    };

    let mut out = String::new();
    let mut count = 0usize;
    for line in content.lines() {
        let mut s = line.trim_end_matches('\r');
        if let Some(pos) = s.find('#') {
            s = &s[..pos];
        }
        s = s.trim();
        if s.is_empty() {
            continue;
        }
        if count == 0 {
            out.push_str("\t\t\t");
        } else if count.is_multiple_of(8) {
            out.push_str(",\n\t\t\t");
        } else {
            out.push_str(", ");
        }
        out.push_str(s);
        count += 1;
    }
    if count > 0 {
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "opensplit_geo_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup_env_with_uci(tmp: &Path, opensplit_uci: &str, extra_uci: &str) -> (AppEnv, PathBuf) {
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        let geo_dir = tmp.join("geo");
        let dnsmasq_dir = tmp.join("dnsmasq");
        let sys_root = tmp.join("sysroot");
        let mock_bin = tmp.join("mock_bin");
        for d in [&uci_dir, &state_dir, &geo_dir, &dnsmasq_dir, &sys_root, &mock_bin] {
            fs::create_dir_all(d).unwrap();
        }
        let mut content = opensplit_uci.to_string();
        content.push_str(extra_uci);
        fs::write(uci_dir.join("opensplit"), content).unwrap();

        let mut map = BTreeMap::new();
        map.insert("OPENSPLIT_UCI_CONF_DIR".to_string(), uci_dir.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_STATE_DIR".to_string(), state_dir.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_GEO_DIR".to_string(), geo_dir.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_DNSMASQ_DIR".to_string(), dnsmasq_dir.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_SYS_ROOT".to_string(), sys_root.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_BIN_PATH".to_string(), mock_bin.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_GEO_RETRY_DELAY".to_string(), "0".to_string());
        map.insert("OPENSPLIT_NO_SYSLOG".to_string(), "1".to_string());
        map.insert("OPENSPLIT_LOG_STDERR".to_string(), "0".to_string());
        (AppEnv::from_map(&map), mock_bin)
    }

    fn write_mock_script(dir: &Path, name: &str, body: &str) {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        platform::set_file_mode(&p, 0o755).unwrap();
    }

    #[test]
    fn clean_geoip_handles_overlap_filtering_and_boundary_prefixes() {
        let raw = "
# comment
// c-style comment
IP-CIDR,1.0.1.0/24,no-resolve
1.0.1.5/24
1.0.0.0/16
114.114.114.0/24
180.76.76.76/32
180.76.76.76
223.5.5.0/24
not-an-ip
999.999.999.999/24
DOMAIN,ignored.example.com
IP-CIDR6,2400:3200::/32,no-resolve
2400:3200:1::/48
240e::/20
2001:db8::1/128
2001:db8::1
";
        let (v4, v6) = clean_geoip_lines(raw);
        // 1.0.1.0/24 is covered by 1.0.0.0/16, while 114.114.114.0/24, 180.76.76.76/32, 223.5.5.0/24 are disjoint
        assert_eq!(
            v4,
            vec![
                "1.0.0.0/16",
                "114.114.114.0/24",
                "180.76.76.76/32",
                "223.5.5.0/24",
            ]
        );
        // 2400:3200:1::/48 is covered by 2400:3200::/32
        assert_eq!(
            v6,
            vec![
                "2001:db8::1/128",
                "2400:3200::/32",
                "240e::/20",
            ]
        );

        // /0 default route covers all other CIDRs without overflowing shifts
        let (v4_all, v6_all) = clean_geoip_lines("1.1.1.0/24\n0.0.0.0/0\n192.168.1.1/32\n240e::/20\n::/0\n::1/128\n");
        assert_eq!(v4_all, vec!["0.0.0.0/0"]);
        assert_eq!(v6_all, vec!["::/0"]);
    }

    #[test]
    fn clean_geosite_strips_prefixes_attributes_and_skips_unsupported() {
        let fixture = fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/geo/sample_geosite_cn.list"),
        )
        .unwrap();
        let extra = "\nDOMAIN-SUFFIX,Example.ORG,DIRECT\nfull:sub.domain.net @cn\ninclude:other\nDOMAIN-REGEX,^foo\n";
        let doms = clean_geosite_lines(&format!("{fixture}{extra}"));
        for expected in [
            "baidu.com",
            "qq.com",
            "taobao.com",
            "jd.com",
            "www.163.com",
            "wechat.com",
            "bilibili.com",
            "example.org",
            "sub.domain.net",
        ] {
            assert!(doms.contains(&expected.to_string()), "missing {expected} in {doms:?}");
        }
        assert_eq!(doms.iter().filter(|d| *d == "baidu.com").count(), 1);
        for rejected in ["regexp:^ad\\..*\\.com$", "keyword:tracker", "analytics", "-invalid.com"] {
            assert!(!doms.iter().any(|d| d.contains(rejected)), "unexpected {rejected}");
        }
    }

    #[test]
    fn mirror_fallback_order_bang_encoding_and_loyalsoldier() {
        let tmp = make_temp_dir("mirror");
        let cfg_str = "
config global 'main'
\toption enabled '1'
\toption geo_mirror 'jsdelivr'
";
        let (env, _) = setup_env_with_uci(&tmp, cfg_str, "");
        let mut cfg = OpenSplitConfig::load(&env).unwrap();

        let cands = resolve_candidate_urls(&cfg, "geoip", "geolocation-!cn", None);
        assert!(cands[0].starts_with("https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/geolocation-!cn.list"));
        assert!(cands.iter().any(|u| u.contains("geolocation-%21cn.list")));
        assert!(cands.iter().any(|u| u.contains("Loyalsoldier/geoip@release/text/geolocation-!cn.txt")));

        let with_sticky = resolve_candidate_urls(
            &cfg,
            "geosite",
            "cn",
            Some("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo"),
        );
        assert_eq!(
            with_sticky[0],
            "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.list"
        );

        cfg.global.geo_mirror = "custom".to_string();
        cfg.global.geo_custom_base_url = "https://mirror.internal/geo/".to_string();
        let custom_cands = resolve_candidate_urls(&cfg, "geoip", "cn", None);
        assert_eq!(custom_cands, vec!["https://mirror.internal/geo/geoip/cn.list"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolves_direct_dns_priority_and_filters_loopback_and_gateways() {
        let tmp = make_temp_dir("direct_dns");
        let cfg_str = "
config global 'main'
\toption enabled '1'
\tlist wan_ifaces 'wan'

config gateway 'gw_main'
\toption enabled '1'
\toption ipv4 '10.10.10.2'
\toption ipv6 'fe80::1'
";
        let (env, mock_bin) = setup_env_with_uci(&tmp, cfg_str, "");
        let resolv = env.sys_path("/tmp/resolv.conf.d/resolv.conf.auto");
        fs::create_dir_all(resolv.parent().unwrap()).unwrap();
        fs::write(
            &resolv,
            "nameserver 127.0.0.1\nnameserver ::1\nnameserver 10.10.10.2\nnameserver 202.96.128.86\nnameserver 223.5.5.5\n",
        )
        .unwrap();

        let mut cfg = OpenSplitConfig::load(&env).unwrap();
        let resolved = resolve_direct_dns_servers(&env, &cfg);
        assert_eq!(resolved, vec!["202.96.128.86#53", "223.5.5.5#53"]);
        assert_eq!(strip_dns_server_ip("202.96.128.86#53"), "202.96.128.86");
        assert_eq!(strip_dns_server_ip("fe80::1%lan4#53"), "fe80::1");

        // Fallback to ubus when resolv.conf.auto absent
        fs::remove_file(&resolv).unwrap();
        write_mock_script(
            &mock_bin,
            "ubus",
            "#!/bin/sh\necho '{\"dns-server\":[\"127.0.0.1\",\"10.10.10.2\",\"114.114.114.114\"]}'\n",
        );
        assert_eq!(resolve_direct_dns_servers(&env, &cfg), vec!["114.114.114.114#53"]);

        // Explicit direct_dns overrides auto-detection
        cfg.global.direct_dns = vec!["9.9.9.9:5353".to_string()];
        assert_eq!(resolve_direct_dns_servers(&env, &cfg), vec!["9.9.9.9#5353"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn fetch_url_uses_resolve_on_timeout_and_rejects_error_pages() {
        let tmp = make_temp_dir("fetch");
        let cfg_str = "
config global 'main'
\toption enabled '1'
\toption geo_mirror 'jsdelivr'
\tlist direct_dns '223.5.5.5'

config gateway 'gw_main'
\toption enabled '1'
\toption ipv4 '10.10.10.2'

config rule 'r1'
\toption enabled '1'
\toption action 'gateway'
\toption gateway 'gw_main'
\tlist geoip 'cn'
\tlist geosite 'geolocation-!cn'
";
        let (env, mock_bin) = setup_env_with_uci(&tmp, cfg_str, "");
        let curl_log = tmp.join("curl.log");
        let http_geoip = tmp.join("http_cn.list");
        fs::write(&http_geoip, "1.0.1.0/24\n").unwrap();
        let http_geosite = tmp.join("http_overseas.list");
        fs::write(&http_geosite, "+.google.com\n").unwrap();

        write_mock_script(
            &mock_bin,
            "nslookup",
            "#!/bin/sh\necho 'Name: cdn.jsdelivr.net'\necho 'Address 1: 198.18.0.5'\necho 'Address 2: 93.184.216.34'\n",
        );

        let log_posix = curl_log.to_string_lossy().replace('\\', "/");
        let geoip_posix = http_geoip.to_string_lossy().replace('\\', "/");
        let geosite_posix = http_geosite.to_string_lossy().replace('\\', "/");
        write_mock_script(
            &mock_bin,
            "curl",
            &format!(
                "#!/bin/sh
echo \"curl $*\" >> \"{log_posix}\"
OUT=\"\"
RESOLVE=\"\"
URL=\"\"
prev=\"\"
for a in \"$@\"; do
    if [ \"$prev\" = \"-o\" ]; then OUT=\"$a\"; prev=\"\"; continue; fi
    if [ \"$prev\" = \"--resolve\" ]; then RESOLVE=\"$a\"; prev=\"\"; continue; fi
    case \"$a\" in -o|--resolve) prev=\"$a\" ;; http://*|https://*) URL=\"$a\" ;; esac
done
case \"$URL\" in
    *geolocation-!cn.list)
        echo '<!DOCTYPE html><html><title>Blocked</title></html>' > \"$OUT\"
        exit 0
        ;;
    *geolocation-%21cn.list)
        cp \"{geosite_posix}\" \"$OUT\"
        exit 0
        ;;
    *geoip/cn.list)
        if [ -n \"$RESOLVE\" ]; then
            cp \"{geoip_posix}\" \"$OUT\"
            exit 0
        fi
        echo 'curl: (28) Connection timeout' >&2
        exit 28
        ;;
esac
echo 'curl: (22) The requested URL returned error: 404' >&2
exit 22
"
            ),
        );

        let cfg = OpenSplitConfig::load(&env).unwrap();
        let res = update_geo(&env, &cfg, true, None).unwrap();
        assert!(res.ok, "unexpected failures: {:?}", res.failed_tags);
        assert!(res.meta.sets.contains_key("geoip_cn"));
        assert!(res.meta.sets.contains_key("geosite_geolocation_not_cn"));

        let log_txt = fs::read_to_string(&curl_log).unwrap();
        assert!(log_txt.contains("--resolve cdn.jsdelivr.net:443:93.184.216.34"));
        assert!(!log_txt.contains("198.18.0.5"));
        assert!(log_txt.contains("geolocation-%21cn.list"));

        // Partial tag failure still updates meta.json and returns ok=false
        write_mock_script(
            &mock_bin,
            "curl",
            "#!/bin/sh
OUT=\"\"
URL=\"\"
prev=\"\"
for a in \"$@\"; do
    if [ \"$prev\" = \"-o\" ]; then OUT=\"$a\"; prev=\"\"; continue; fi
    case \"$a\" in -o) prev=\"$a\" ;; http://*|https://*) URL=\"$a\" ;; esac
done
case \"$URL\" in
    *geoip/cn.list) echo '2.2.2.0/24' > \"$OUT\"; exit 0 ;;
esac
echo 'curl: (22) The requested URL returned error: 404' >&2
exit 22
",
        );
        let partial = update_geo(&env, &cfg, true, None).unwrap();
        assert!(!partial.ok);
        assert_eq!(partial.updated_tags, vec!["geoip:cn"]);
        assert_eq!(partial.failed_tags.len(), 1);
        assert_eq!(partial.failed_tags[0].0, "geosite:geolocation-!cn");
        assert!(cfg.global.geo_dir.join("meta.json").is_file());
        assert_eq!(
            load_geoip_v4(&env, &cfg, "cn"),
            vec![Ipv4Cidr::parse("2.2.2.0/24").unwrap()]
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn legacy_migration_ensure_files_and_error_page_detection() {
        assert!(is_error_page_bytes(b""));
        assert!(is_error_page_bytes(b"   \r\n  "));
        assert!(is_error_page_bytes(b"<!DOCTYPE html><html></html>"));
        assert!(is_error_page_bytes(b"<?xml version=\"1.0\"?><Error/>"));
        assert!(is_error_page_bytes(b"{ \"error\": \"not found\" }"));
        assert!(!is_error_page_bytes(b"# valid list\n1.0.1.0/24\n"));

        let tmp = make_temp_dir("migrate_ensure");
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        let geo_dir = tmp.join("geo");
        let sys_root = tmp.join("sysroot");
        fs::create_dir_all(&uci_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&sys_root).unwrap();

        let custom_ips = tmp.join("custom_ips.txt");
        fs::write(&custom_ips, "198.51.100.0/24\n2001:db8:abcd::/48\n").unwrap();
        let custom_ips_str = custom_ips.to_string_lossy().replace('\\', "/");

        let uci_cfg = format!(
            "
config global 'main'
\toption enabled '1'

config rule 'r_mix'
\toption enabled '1'
\toption action 'direct'
\tlist geoip 'cn'
\tlist geoip 'file:{custom_ips_str}'
\tlist geosite 'url:https://example.com/list.txt'
"
        );
        fs::write(uci_dir.join("opensplit"), uci_cfg).unwrap();

        // Populate legacy /var/lib/opensplit/geo
        let legacy = sys_root.join("var/lib/opensplit/geo");
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join("geoip_cn.v4"), "114.114.114.0/24\n").unwrap();
        fs::write(legacy.join("geoip_cn.v6"), "2400:3200::/32\n").unwrap();
        fs::write(
            legacy.join("meta.json"),
            "{\"last_updated\":1700001234,\"mirror\":\"jsdelivr\",\"geo_dir\":\"/etc/opensplit/geo\",\"dnsmasq_nftset_supported\":false,\"sets\":{}}\n",
        )
        .unwrap();

        let mut map = BTreeMap::new();
        map.insert("OPENSPLIT_UCI_CONF_DIR".to_string(), uci_dir.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_STATE_DIR".to_string(), state_dir.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_GEO_DIR".to_string(), geo_dir.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_SYS_ROOT".to_string(), sys_root.to_string_lossy().into_owned());
        map.insert("OPENSPLIT_NO_SYSLOG".to_string(), "1".to_string());
        map.insert("OPENSPLIT_LOG_STDERR".to_string(), "0".to_string());
        let env = AppEnv::from_map(&map);
        let cfg = OpenSplitConfig::load(&env).unwrap();

        let (gip, gsite) = collect_required_tags(&cfg);
        assert_eq!(gip, vec!["cn", &format!("file:{custom_ips_str}")]);
        assert_eq!(gsite, vec!["url:https://example.com/list.txt"]);

        ensure_geo_files(&env, &cfg).unwrap();
        // Migrated cn files
        assert_eq!(
            load_geoip_v4(&env, &cfg, "cn"),
            vec![Ipv4Cidr::parse("114.114.114.0/24").unwrap()]
        );
        // Populated file: tag
        assert_eq!(
            load_geoip_v4(&env, &cfg, &format!("file:{custom_ips_str}")),
            vec![Ipv4Cidr::parse("198.51.100.0/24").unwrap()]
        );
        // Placeholder created for remote url: tag
        assert!(geo_file_domains(&cfg.global.geo_dir, "url:https://example.com/list.txt").is_file());

        let status = geo_status_summary(&env, &cfg);
        assert_eq!(status.last_updated, 1700001234);
        assert_eq!(status.sets.get("geoip_cn").and_then(|s| s.v4_count), Some(1));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_clash_yaml_payload_and_mixed_classical_rules() {
        let clash_yaml = r#"
# Clash rule-provider YAML (Loyalsoldier / blackmatrix7 style)
payload:
  - '+.openai.com'
  - "+.claude.ai"
  - 'DOMAIN-SUFFIX,anthropic.com'
  - 'DOMAIN,chatgpt.com,PROXY'
  - 'DOMAIN-KEYWORD,should-skip'
  - 'IP-CIDR,149.154.160.0/20,no-resolve'
  - "IP-CIDR6,2001:67c:4e8::/48,no-resolve"
  - '91.108.4.0/22'
  - 'PROCESS-NAME,Telegram.exe'
  - 'MATCH,DIRECT'
"#;
        let doms = clean_geosite_lines(clash_yaml);
        assert_eq!(doms, vec!["openai.com", "claude.ai", "anthropic.com", "chatgpt.com"]);

        let (v4, v6) = clean_geoip_lines(clash_yaml);
        assert_eq!(v4, vec!["91.108.4.0/22", "149.154.160.0/20"]);
        assert_eq!(v6, vec!["2001:67c:4e8::/48"]);
    }
}
