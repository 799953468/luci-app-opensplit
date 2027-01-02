use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

use crate::env::{AppEnv, DEFAULT_GEO_DIR, atomic_write, ensure_dir};
use crate::error::Result;
use crate::log;
use crate::net::{
    format_hex32, is_ipv6_link_local_str, is_valid_geo_dir, is_valid_gw_id, is_valid_iface,
    is_valid_ipv4, is_valid_ipv4_cidr, is_valid_ipv6, is_valid_ipv6_cidr, is_valid_ipv6_suffix,
    is_valid_timeout, normalize_dns_server, normalize_mac, parse_hex32,
};
use crate::platform;
use crate::uci::UciPackage;

pub const DEFAULT_MARK_MASK: u32 = 0x00ff_0000;
pub const DEFAULT_DIRECT_MARK: u32 = 0x00fe_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "v4",
            Self::V6 => "v6",
        }
    }
}

impl fmt::Display for IpFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GwStatus {
    Up,
    Down,
}

impl GwStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

impl fmt::Display for GwStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Read gateway runtime status from `${OPENSPLIT_STATE_DIR}/gw_status.<gw_id>.<v4|v6>`.
/// Defaults to `GwStatus::Up` if missing or unreadable.
pub fn read_gw_status(env: &AppEnv, gw_id: &str, family: IpFamily) -> GwStatus {
    let path = env.state_path(&format!("gw_status.{gw_id}.{}", family.as_str()));
    let Ok(raw) = fs::read_to_string(path) else {
        return GwStatus::Up;
    };
    match raw.trim() {
        "down" => GwStatus::Down,
        "up" => GwStatus::Up,
        _ => GwStatus::Up,
    }
}

/// Atomically persist gateway runtime status (`"up\n"` or `"down\n"`) to
/// `${OPENSPLIT_STATE_DIR}/gw_status.<gw_id>.<v4|v6>`.
pub fn write_gw_status(
    env: &AppEnv,
    gw_id: &str,
    family: IpFamily,
    status: GwStatus,
) -> Result<()> {
    ensure_dir(&env.state_dir)?;
    let path = env.state_path(&format!("gw_status.{gw_id}.{}", family.as_str()));
    let payload = format!("{}\n", status.as_str());
    atomic_write(&path, payload.as_bytes())
}

/// Resolve the effective active target (`"<gw_id>"` or `"direct"`) for a target gateway and
/// IP family, following `fallback_gateway` chains for down, disabled, or unconfigured-family
/// gateways with cycle detection.
pub fn resolve_effective_gateway(
    env: &AppEnv,
    cfg: &OpenSplitConfig,
    target: &str,
    family: IpFamily,
) -> String {
    let mut cur = target.trim().to_string();
    let mut visited: HashSet<String> = HashSet::new();

    while !cur.is_empty() && cur != "direct" {
        if !visited.insert(cur.clone()) {
            log::warn(&format!(
                "Detected fallback_gateway cycle involving '{cur}'; falling back to direct"
            ));
            return "direct".to_string();
        }

        let Some(gw) = cfg.gateway(&cur) else {
            return "direct".to_string();
        };

        if gw.enabled {
            let has_ip = match family {
                IpFamily::V4 => !gw.ipv4.is_empty(),
                IpFamily::V6 => !gw.ipv6.is_empty(),
            };
            if has_ip && read_gw_status(env, &cur, family) == GwStatus::Up {
                return cur;
            }
        }

        let next = gw.fallback_gateway.trim();
        if next.is_empty() || next == "direct" {
            return "direct".to_string();
        }
        cur = next.to_string();
    }

    "direct".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalConfig {
    pub enabled: bool,
    pub lan_ifaces: Vec<String>,
    pub lan_devs: Vec<String>,
    pub wan_ifaces: Vec<String>,
    pub wan6_ifaces: Vec<String>,
    pub default_policy: String,
    pub geo_dir: PathBuf,
    pub geo_mirror: String,
    pub geo_custom_base_url: String,
    pub auto_update: bool,
    pub auto_update_cron: String,
    pub geosite_timeout: String,
    pub dnsmasq_conf_dir: String,
    pub dns_split: bool,
    pub direct_dns: Vec<String>,
    pub nss_mode: String,
    pub defunct_on_failover: bool,
    pub defunct_on_failback: bool,
    pub mark_mask: u32,
    pub mark_mask_hex: String,
    pub clear_mask: u32,
    pub clear_mask_hex: String,
    pub direct_mark: u32,
    pub direct_mark_hex: String,
    pub log_level: String,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            lan_ifaces: vec!["br-lan".to_string()],
            lan_devs: vec!["br-lan".to_string()],
            wan_ifaces: vec!["wan".to_string()],
            wan6_ifaces: vec!["wan6".to_string()],
            default_policy: "direct".to_string(),
            geo_dir: PathBuf::from(DEFAULT_GEO_DIR),
            geo_mirror: "jsdelivr".to_string(),
            geo_custom_base_url: String::new(),
            auto_update: true,
            auto_update_cron: "30 4 * * 1".to_string(),
            geosite_timeout: "6h".to_string(),
            dnsmasq_conf_dir: "auto".to_string(),
            dns_split: true,
            direct_dns: Vec::new(),
            nss_mode: "auto".to_string(),
            defunct_on_failover: true,
            defunct_on_failback: false,
            mark_mask: DEFAULT_MARK_MASK,
            mark_mask_hex: format_hex32(DEFAULT_MARK_MASK),
            clear_mask: !DEFAULT_MARK_MASK,
            clear_mask_hex: format_hex32(!DEFAULT_MARK_MASK),
            direct_mark: DEFAULT_DIRECT_MARK,
            direct_mark_hex: format_hex32(DEFAULT_DIRECT_MARK),
            log_level: "info".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub ipv4: String,
    pub ipv6: String,
    pub ipv6_auto: bool,
    pub mac: String,
    pub iface: String,
    pub iface_dev: String,
    pub cfg_dev: String,
    pub topology: String,
    pub rt_table: u32,
    pub fwmark: u32,
    pub fwmark_hex: String,
    pub slot: u32,
    pub priority: u32,
    pub rule_prio: Option<u32>,
    pub fallback_gateway: String,
    pub dns_server: String,
    pub check_type: String,
    pub check_target_v4: String,
    pub check_target_v6: String,
    pub check_interval: u32,
    pub fail_threshold: u32,
    pub recover_threshold: u32,
    pub check_timeout: u32,
    pub ipv6_failover_independent: bool,
    pub uci_order: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub action: String,
    pub gateway: String,
    pub proto: String,
    pub priority: u32,
    pub uci_order: usize,
    pub geoip: Vec<String>,
    pub geosite: Vec<String>,
    pub domain: Vec<String>,
    pub dst_port: Vec<String>,
    pub src_mac: Vec<String>,
    pub src_ip: Vec<String>,
    pub src_ip6: Vec<String>,
    pub dst_ip: Vec<String>,
    pub dst_ip6: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BypassDeviceConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub action: String,
    pub gateway: String,
    pub mac: String,
    pub ipv4: String,
    pub ipv6: String,
    pub ipv6_suffix: String,
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSplitConfig {
    pub global: GlobalConfig,
    pub gateways: Vec<GatewayConfig>,
    pub enabled_gateway_ids: Vec<String>,
    pub single_arm_devs: Vec<String>,
    pub rules: Vec<RuleConfig>,
    pub bypass_devices: Vec<BypassDeviceConfig>,
    pub enabled_rules_count: usize,
    pub enabled_bypass_devices_count: usize,
    pub dhcp_confdir: Option<String>,
    pub dhcp_servers: Vec<String>,
    pub fw_flow_offloading: Option<bool>,
    pub fw_flow_offloading_hw: Option<bool>,
    pub opensplit_uci: UciPackage,
    pub network_uci: UciPackage,
    pub dhcp_uci: UciPackage,
    pub firewall_uci: UciPackage,
}

impl OpenSplitConfig {
    pub fn load(env: &AppEnv) -> Result<Self> {
        let opensplit_uci = load_pkg_optional(env, "opensplit")?;
        let network_uci = load_pkg_optional(env, "network")?;
        let dhcp_uci = load_pkg_optional(env, "dhcp")?;
        let firewall_uci = load_pkg_optional(env, "firewall")?;

        let global = load_global(env, &opensplit_uci, &network_uci);

        let mut gateways = load_gateways(env, &opensplit_uci, &network_uci, &global);

        // Sort enabled gateways by ascending (priority, uci_order) and assign ip rule prefs 900..=999
        let mut enabled_indices: Vec<usize> = gateways
            .iter()
            .enumerate()
            .filter(|(_, g)| g.enabled)
            .map(|(i, _)| i)
            .collect();
        enabled_indices.sort_by_key(|&i| (gateways[i].priority, gateways[i].uci_order));

        let mut enabled_gateway_ids = Vec::with_capacity(enabled_indices.len());
        let mut single_arm_devs = Vec::new();
        for (rank, &idx) in enabled_indices.iter().enumerate() {
            let rprio = (900 + rank as u32).min(999);
            gateways[idx].rule_prio = Some(rprio);
            enabled_gateway_ids.push(gateways[idx].id.clone());

            if gateways[idx].topology == "single-arm" {
                let dev = &gateways[idx].iface_dev;
                if !dev.is_empty() && !single_arm_devs.contains(dev) {
                    single_arm_devs.push(dev.clone());
                }
            }
        }

        let enabled_gw_set: HashSet<&str> =
            enabled_gateway_ids.iter().map(String::as_str).collect();

        let (rules, enabled_rules_count) = load_rules(&opensplit_uci, &enabled_gw_set);
        let (bypass_devices, enabled_bypass_devices_count) =
            load_bypass_devices(&opensplit_uci, &enabled_gw_set);

        let dhcp_confdir = dhcp_uci
            .get_option("@dnsmasq[0]", "confdir")
            .filter(|s| !s.is_empty());
        let dhcp_servers = dhcp_uci.get_list("@dnsmasq[0]", "server");

        let fw_flow_offloading = firewall_uci
            .get_option("@defaults[0]", "flow_offloading")
            .map(|v| crate::uci::parse_uci_bool(&v));
        let fw_flow_offloading_hw = firewall_uci
            .get_option("@defaults[0]", "flow_offloading_hw")
            .map(|v| crate::uci::parse_uci_bool(&v));

        Ok(Self {
            global,
            gateways,
            enabled_gateway_ids,
            single_arm_devs,
            rules,
            bypass_devices,
            enabled_rules_count,
            enabled_bypass_devices_count,
            dhcp_confdir,
            dhcp_servers,
            fw_flow_offloading,
            fw_flow_offloading_hw,
            opensplit_uci,
            network_uci,
            dhcp_uci,
            firewall_uci,
        })
    }

    pub fn gateway(&self, id: &str) -> Option<&GatewayConfig> {
        self.gateways.iter().find(|g| g.id == id)
    }

    pub fn gateway_mut(&mut self, id: &str) -> Option<&mut GatewayConfig> {
        self.gateways.iter_mut().find(|g| g.id == id)
    }

    pub fn is_gateway_enabled(&self, id: &str) -> bool {
        self.gateway(id).is_some_and(|g| g.enabled)
    }

    pub fn enabled_gateways(&self) -> Vec<&GatewayConfig> {
        self.enabled_gateway_ids
            .iter()
            .filter_map(|id| self.gateway(id))
            .collect()
    }

    /// Resolve chained `fallback_gateway` with cycle detection given a live status predicate.
    /// Returns `"direct"` or an enabled active gateway ID.
    pub fn resolve_effective_gateway<F>(&self, start_gw: &str, is_up: F) -> String
    where
        F: Fn(&str) -> bool,
    {
        let mut cur = start_gw.to_string();
        let mut visited: HashSet<String> = HashSet::new();

        while !cur.is_empty() && cur != "direct" {
            if !visited.insert(cur.clone()) {
                log::warn(&format!(
                    "Detected fallback_gateway cycle involving '{cur}'; falling back to direct"
                ));
                return "direct".to_string();
            }
            let Some(gw) = self.gateway(&cur) else {
                return "direct".to_string();
            };
            if !gw.enabled {
                cur = gw.fallback_gateway.clone();
                continue;
            }
            if is_up(&cur) {
                return cur;
            }
            cur = gw.fallback_gateway.clone();
        }

        "direct".to_string()
    }
}

fn load_pkg_optional(env: &AppEnv, pkg: &str) -> Result<UciPackage> {
    match UciPackage::load(env, pkg) {
        Ok(parsed) => Ok(parsed),
        Err(crate::error::OpenSplitError::Io(err)) if err.kind() == ErrorKind::NotFound => {
            Ok(UciPackage::default())
        }
        Err(err) => Err(err),
    }
}

fn load_global(env: &AppEnv, uci: &UciPackage, network_uci: &UciPackage) -> GlobalConfig {
    let enabled = uci.get_bool("main", "enabled", false);

    let mut lan_ifaces = uci.get_list("main", "lan_ifaces");
    if lan_ifaces.is_empty() {
        lan_ifaces = vec!["br-lan".to_string()];
    }

    let mut lan_devs = Vec::new();
    for lif in &lan_ifaces {
        if let Some(dev) = resolve_iface_dev(env, network_uci, lif)
            && is_valid_iface(&dev)
            && !lan_devs.contains(&dev)
        {
            lan_devs.push(dev);
        }
    }
    if lan_devs.is_empty() {
        lan_devs.push("br-lan".to_string());
    }

    let mut wan_ifaces = uci.get_list("main", "wan_ifaces");
    if wan_ifaces.is_empty() {
        wan_ifaces = vec!["wan".to_string()];
    }

    let mut wan6_ifaces = uci.get_list("main", "wan6_ifaces");
    if wan6_ifaces.is_empty() {
        wan6_ifaces = vec!["wan6".to_string()];
    }

    let default_policy = uci.get_option_or("main", "default_policy", "direct");

    let uci_geo_dir = uci.get_option("main", "geo_dir");
    if !env.geo_dir_from_env
        && let Some(ref gd) = uci_geo_dir
        && !gd.trim().is_empty()
        && !is_valid_geo_dir(gd.trim())
    {
        log::warn(&format!(
            "Ignoring invalid UCI geo_dir '{gd}'; falling back to {DEFAULT_GEO_DIR}"
        ));
    }
    let geo_dir = env.resolve_geo_dir(uci_geo_dir.as_deref());

    let geo_mirror = uci.get_option_or("main", "geo_mirror", "jsdelivr");
    let geo_custom_base_url = uci
        .get_option("main", "geo_custom_base_url")
        .unwrap_or_default();
    let auto_update = uci.get_bool("main", "auto_update", true);
    let auto_update_cron = uci.get_option_or("main", "auto_update_cron", "30 4 * * 1");

    let gs_timeout_raw = uci.get_option_or("main", "geosite_timeout", "6h");
    let geosite_timeout = if is_valid_timeout(&gs_timeout_raw) {
        gs_timeout_raw
    } else {
        "6h".to_string()
    };

    let dnsmasq_conf_dir = uci.get_option_or("main", "dnsmasq_conf_dir", "auto");
    let dns_split = uci.get_bool("main", "dns_split", true);
    let direct_dns = uci.get_list("main", "direct_dns");
    let nss_mode = uci.get_option_or("main", "nss_mode", "auto");
    let defunct_on_failover = uci.get_bool("main", "defunct_on_failover", true);
    let defunct_on_failback = uci.get_bool("main", "defunct_on_failback", false);

    let mark_mask_raw = uci.get_option_or("main", "mark_mask", "0x00ff0000");
    let mark_mask = match parse_hex32(&mark_mask_raw) {
        Some(m) => m,
        None => {
            log::warn(&format!(
                "Invalid mark_mask '{mark_mask_raw}', falling back to 0x00ff0000"
            ));
            DEFAULT_MARK_MASK
        }
    };
    let clear_mask = !mark_mask;

    let direct_mark_raw = uci.get_option_or("main", "direct_mark", "0x00fe0000");
    let direct_mark = match parse_hex32(&direct_mark_raw) {
        Some(d) if (d & mark_mask) == d => d,
        _ => {
            log::warn(&format!(
                "Invalid direct_mark '{direct_mark_raw}', falling back to 0x00fe0000"
            ));
            DEFAULT_DIRECT_MARK
        }
    };

    let log_level = uci.get_option_or("main", "log_level", &env.log_level);

    GlobalConfig {
        enabled,
        lan_ifaces,
        lan_devs,
        wan_ifaces,
        wan6_ifaces,
        default_policy,
        geo_dir,
        geo_mirror,
        geo_custom_base_url,
        auto_update,
        auto_update_cron,
        geosite_timeout,
        dnsmasq_conf_dir,
        dns_split,
        direct_dns,
        nss_mode,
        defunct_on_failover,
        defunct_on_failback,
        mark_mask,
        mark_mask_hex: format_hex32(mark_mask),
        clear_mask,
        clear_mask_hex: format_hex32(clear_mask),
        direct_mark,
        direct_mark_hex: format_hex32(direct_mark),
        log_level,
    }
}

fn load_gateways(
    env: &AppEnv,
    uci: &UciPackage,
    network_uci: &UciPackage,
    global: &GlobalConfig,
) -> Vec<GatewayConfig> {
    let raw_gws = uci.list_sections("gateway");

    let mut used_tables: HashSet<u32> = [0, 253, 254, 255].into_iter().collect();
    let mut used_marks: HashSet<u32> = [0, global.direct_mark].into_iter().collect();
    let mut valid_ids: Vec<String> = Vec::new();

    // Pass 1: collect valid gateway IDs and reserve valid manual rt_table / fwmark
    for gw in raw_gws {
        if !is_valid_gw_id(&gw) {
            log::warn(&format!("Ignoring invalid gateway section ID: {gw}"));
            continue;
        }
        valid_ids.push(gw.clone());

        if let Some(mtab_raw) = uci.get_option(&gw, "rt_table")
            && let Some(mtab) = parse_valid_manual_rt_table(&mtab_raw)
        {
            used_tables.insert(mtab);
        }

        if let Some(mmark_raw) = uci.get_option(&gw, "fwmark")
            && let Some(mmark) = parse_hex32(&mmark_raw)
            && (mmark & global.mark_mask) == mmark
        {
            used_marks.insert(mmark);
        }
    }

    // Pass 2: build GatewayConfig entries with deterministic table/mark/topology resolution
    let mut next_table: u32 = 201;
    let mut next_slot: u32 = 1;
    let mut out = Vec::with_capacity(valid_ids.len());

    for (order, gw) in valid_ids.into_iter().enumerate() {
        let name = uci.get_option_or(&gw, "name", &gw);
        let enabled = uci.get_bool(&gw, "enabled", true);
        let mut ipv4 = uci.get_option(&gw, "ipv4").unwrap_or_default();
        let ipv6_raw = uci.get_option(&gw, "ipv6").unwrap_or_default();
        let mac_raw = uci.get_option(&gw, "mac").unwrap_or_default();
        let iface = uci.get_option(&gw, "iface").unwrap_or_default();
        let mut topology = uci.get_option_or(&gw, "topology", "auto");
        let rtab_raw = uci.get_option(&gw, "rt_table").unwrap_or_default();
        let fwm_raw = uci.get_option(&gw, "fwmark").unwrap_or_default();
        let prio = parse_u32_min(uci.get_option(&gw, "priority").as_deref(), 0, 100);
        let fallback_gateway = uci.get_option_or(&gw, "fallback_gateway", "direct");
        let check_type = uci.get_option_or(&gw, "check_type", "tcp");
        let check_target_v4 = uci.get_option(&gw, "check_target_v4").unwrap_or_default();
        let check_target_v6 = uci.get_option(&gw, "check_target_v6").unwrap_or_default();
        let check_interval =
            parse_u32_min(uci.get_option(&gw, "check_interval").as_deref(), 2, 10);
        let fail_threshold =
            parse_u32_min(uci.get_option(&gw, "fail_threshold").as_deref(), 1, 3);
        let recover_threshold =
            parse_u32_min(uci.get_option(&gw, "recover_threshold").as_deref(), 1, 2);
        let check_timeout =
            parse_u32_min(uci.get_option(&gw, "check_timeout").as_deref(), 1, 3);
        let ipv6_failover_independent = uci.get_bool(&gw, "ipv6_failover_independent", true);
        let dns_raw = uci.get_option(&gw, "dns_server").unwrap_or_default();

        if !ipv4.is_empty() && !is_valid_ipv4(&ipv4) {
            log::warn(&format!(
                "Gateway {gw} has invalid ipv4 '{ipv4}'; ignoring ipv4"
            ));
            ipv4.clear();
        }

        let mut ipv6_auto = false;
        let mut ipv6 = String::new();
        if ipv6_raw.eq_ignore_ascii_case("auto") {
            ipv6_auto = true;
        } else if !ipv6_raw.is_empty() {
            if is_valid_ipv6(&ipv6_raw) {
                ipv6 = ipv6_raw;
            } else {
                log::warn(&format!(
                    "Gateway {gw} has invalid ipv6 '{ipv6_raw}'; ignoring ipv6"
                ));
            }
        }

        let mut iface_dev = String::new();
        if !iface.is_empty()
            && let Some(resolved) = resolve_iface_dev(env, network_uci, &iface)
        {
            if is_valid_iface(&resolved) {
                if let Some(master_dev) = resolve_bridge_master(env, &resolved) {
                    log::warn(&format!(
                        "Gateway {gw} iface '{resolved}' is a bridge port of '{master_dev}'; using L3 bridge interface '{master_dev}'"
                    ));
                    iface_dev = master_dev;
                } else {
                    iface_dev = resolved;
                }
            } else {
                log::warn(&format!("Gateway {gw} resolved invalid iface '{resolved}'"));
            }
        }
        let cfg_dev = iface_dev.clone();

        let mut mac = String::new();
        if !mac_raw.is_empty() {
            if let Some(norm) = normalize_mac(&mac_raw) {
                mac = norm;
            } else {
                log::warn(&format!(
                    "Gateway {gw} has invalid mac '{mac_raw}'; ignoring"
                ));
            }
        }

        if ipv6_auto
            && let Some(cached) = read_auto_v6_cache(env, &gw, &ipv4, &cfg_dev)
        {
            ipv6 = cached.ipv6;
            if iface_dev.is_empty() && !cached.dev.is_empty() && is_valid_iface(&cached.dev) {
                iface_dev = cached.dev;
            }
            if mac.is_empty()
                && !cached.mac.is_empty()
                && let Some(norm) = normalize_mac(&cached.mac)
            {
                mac = norm;
            }
        }

        if !ipv6.is_empty() && is_ipv6_link_local_str(&ipv6) && iface_dev.is_empty() {
            log::error(&format!(
                "Gateway {gw} uses link-local IPv6 ({ipv6}) without a valid iface; disabling IPv6 for {gw}"
            ));
            ipv6.clear();
        }

        if topology == "auto" {
            if !iface_dev.is_empty() && global.lan_devs.contains(&iface_dev) {
                topology = "single-arm".to_string();
            } else {
                topology = "dedicated".to_string();
            }
        }

        let rt_table = match parse_valid_manual_rt_table(&rtab_raw) {
            Some(t) => t,
            None => {
                if !rtab_raw.is_empty() {
                    log::warn(&format!(
                        "Gateway {gw} has invalid/reserved rt_table '{rtab_raw}'; auto-allocating"
                    ));
                }
                let mut allocated = None;
                while next_table <= 250 {
                    let cand = next_table;
                    next_table += 1;
                    if !used_tables.contains(&cand) {
                        used_tables.insert(cand);
                        allocated = Some(cand);
                        break;
                    }
                }
                allocated.unwrap_or(0)
            }
        };

        let slot = next_slot;
        next_slot += 1;

        let manual_mark = parse_hex32(&fwm_raw).filter(|&m| {
            m != 0 && m != global.direct_mark && (m & global.mark_mask) == m
        });

        let fwmark = match manual_mark {
            Some(m) => m,
            None => {
                let mut allocated = None;
                for s in 1..=50u32 {
                    let cand = s * 0x10000;
                    if (cand & global.mark_mask) == cand && !used_marks.contains(&cand) {
                        used_marks.insert(cand);
                        allocated = Some(cand);
                        break;
                    }
                }
                allocated.unwrap_or(0)
            }
        };

        let dns_server = if dns_raw.is_empty() || dns_raw.eq_ignore_ascii_case("auto") {
            String::new()
        } else {
            let dev_hint = if iface_dev.is_empty() {
                None
            } else {
                Some(iface_dev.as_str())
            };
            match normalize_dns_server(&dns_raw, dev_hint) {
                Some(norm) => norm,
                None => {
                    log::warn(&format!(
                        "Gateway {gw} has invalid dns_server '{dns_raw}'; falling back to auto"
                    ));
                    String::new()
                }
            }
        };

        out.push(GatewayConfig {
            id: gw,
            name,
            enabled,
            ipv4,
            ipv6,
            ipv6_auto,
            mac,
            iface,
            iface_dev,
            cfg_dev,
            topology,
            rt_table,
            fwmark,
            fwmark_hex: format_hex32(fwmark),
            slot,
            priority: prio,
            rule_prio: None,
            fallback_gateway,
            dns_server,
            check_type,
            check_target_v4,
            check_target_v6,
            check_interval,
            fail_threshold,
            recover_threshold,
            check_timeout,
            ipv6_failover_independent,
            uci_order: order + 1,
        });
    }

    out
}

fn load_rules(uci: &UciPackage, enabled_gws: &HashSet<&str>) -> (Vec<RuleConfig>, usize) {
    let raw_rules = uci.list_sections("rule");
    let mut enabled_count = 0usize;
    let mut active = Vec::new();

    for (order, r) in raw_rules.into_iter().enumerate() {
        let enabled = uci.get_bool(&r, "enabled", true);
        if !enabled {
            continue;
        }
        enabled_count += 1;

        let action = uci.get_option_or(&r, "action", "gateway");
        let gateway = uci.get_option(&r, "gateway").unwrap_or_default();
        if action == "gateway" && (gateway.is_empty() || !enabled_gws.contains(gateway.as_str())) {
            log::warn(&format!(
                "Rule '{r}' references disabled/unknown gateway '{gateway}'; skipping"
            ));
            continue;
        }

        let name = uci.get_option_or(&r, "name", &r);
        let proto = uci.get_option_or(&r, "proto", "all");
        let priority = parse_u32_min(uci.get_option(&r, "priority").as_deref(), 0, 100);

        active.push(RuleConfig {
            id: r.clone(),
            name,
            enabled,
            action,
            gateway,
            proto,
            priority,
            uci_order: order + 1,
            geoip: uci.get_list(&r, "geoip"),
            geosite: uci.get_list(&r, "geosite"),
            domain: uci.get_list(&r, "domain"),
            dst_port: uci.get_list(&r, "dst_port"),
            src_mac: uci.get_list(&r, "src_mac"),
            src_ip: uci.get_list(&r, "src_ip"),
            src_ip6: uci.get_list(&r, "src_ip6"),
            dst_ip: uci.get_list(&r, "dst_ip"),
            dst_ip6: uci.get_list(&r, "dst_ip6"),
        });
    }

    active.sort_by_key(|r| (r.priority, r.uci_order));
    (active, enabled_count)
}

fn load_bypass_devices(
    uci: &UciPackage,
    enabled_gws: &HashSet<&str>,
) -> (Vec<BypassDeviceConfig>, usize) {
    let raw_devs = uci.list_sections("bypass_device");
    let mut enabled_count = 0usize;
    let mut active = Vec::new();

    for d in raw_devs {
        let enabled = uci.get_bool(&d, "enabled", true);
        if !enabled {
            continue;
        }
        enabled_count += 1;

        let action = uci.get_option_or(&d, "action", "direct");
        let gateway = uci.get_option(&d, "gateway").unwrap_or_default();
        if action == "gateway" && (gateway.is_empty() || !enabled_gws.contains(gateway.as_str())) {
            log::warn(&format!(
                "Device '{d}' references disabled/unknown gateway '{gateway}'; skipping"
            ));
            continue;
        }

        let name = uci.get_option_or(&d, "name", &d);
        let mac = uci
            .get_option(&d, "mac")
            .and_then(|m| normalize_mac(&m))
            .unwrap_or_default();
        let ipv4 = uci
            .get_option(&d, "ipv4")
            .filter(|v| is_valid_ipv4_cidr(v))
            .unwrap_or_default();
        let ipv6 = uci
            .get_option(&d, "ipv6")
            .filter(|v| is_valid_ipv6_cidr(v))
            .unwrap_or_default();
        let ipv6_suffix = uci
            .get_option(&d, "ipv6_suffix")
            .filter(|v| is_valid_ipv6_suffix(v))
            .unwrap_or_default();
        let comment = uci.get_option(&d, "comment").unwrap_or_default();

        active.push(BypassDeviceConfig {
            id: d,
            name,
            enabled,
            action,
            gateway,
            mac,
            ipv4,
            ipv6,
            ipv6_suffix,
            comment,
        });
    }

    (active, enabled_count)
}

pub fn parse_valid_manual_rt_table(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = trimmed.parse::<u32>().ok()?;
    if matches!(val, 0 | 253 | 254 | 255) {
        return None;
    }
    if (200..=250).contains(&val) || (300..=999).contains(&val) {
        Some(val)
    } else {
        None
    }
}

fn parse_u32_min(raw: Option<&str>, min_val: u32, default: u32) -> u32 {
    let Some(s) = raw.map(str::trim) else {
        return default;
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return default;
    }
    match s.parse::<u32>() {
        Ok(v) if v >= min_val => v,
        _ => default,
    }
}

/// Resolve an OpenWrt UCI network interface name (e.g. `lan`, `bypass`) or Linux netdev (`br-lan`, `lan4`)
/// into the underlying Linux device name.
pub fn resolve_iface_dev(env: &AppEnv, network_uci: &UciPackage, name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }

    let sysfs_dev = env.sys_path(&format!("/sys/class/net/{trimmed}"));
    if sysfs_dev.exists() {
        return Some(trimmed.to_string());
    }

    if platform::command_exists(env, "ubus")
        && let Ok(out) =
            platform::run_command_output(env, "ubus", &["call", &format!("network.interface.{trimmed}"), "status"])
        && out.status.success()
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
    {
        if let Some(l3) = val.get("l3_device").and_then(|v| v.as_str())
            && !l3.is_empty()
        {
            return Some(l3.to_string());
        }
        if let Some(dev) = val.get("device").and_then(|v| v.as_str())
            && !dev.is_empty()
        {
            return Some(dev.to_string());
        }
    }

    if let Some(uci_dev) = network_uci
        .get_option(trimmed, "device")
        .filter(|s| !s.is_empty())
        .or_else(|| {
            network_uci
                .get_option(trimmed, "ifname")
                .filter(|s| !s.is_empty())
        })
    {
        return Some(uci_dev);
    }

    Some(trimmed.to_string())
}

/// If `dev` is enslaved to a Linux bridge (`${SYS_ROOT}/sys/class/net/<dev>/master` with
/// `brport` or `<master>/bridge`), return the L3 bridge master device name (e.g. `br-lan`).
pub fn resolve_bridge_master(env: &AppEnv, dev: &str) -> Option<String> {
    if dev.is_empty() {
        return None;
    }
    let master_path = env.sys_path(&format!("/sys/class/net/{dev}/master"));
    let target = fs::read_link(&master_path).ok()?;
    let master_dev = target.file_name()?.to_str()?.to_string();
    if master_dev.is_empty() || master_dev == dev || !is_valid_iface(&master_dev) {
        return None;
    }
    let brport_path = env.sys_path(&format!("/sys/class/net/{dev}/brport"));
    let bridge_path = env.sys_path(&format!("/sys/class/net/{master_dev}/bridge"));
    if brport_path.exists() || bridge_path.exists() {
        Some(master_dev)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoV6CacheEntry {
    pub ipv6: String,
    pub dev: String,
    pub mac: String,
    pub scope: String,
}

pub fn read_auto_v6_cache(
    env: &AppEnv,
    gw_id: &str,
    key_v4: &str,
    key_dev: &str,
) -> Option<AutoV6CacheEntry> {
    let cache_path = env.state_path(&format!("gw_auto_v6.{gw_id}"));
    let content = fs::read_to_string(cache_path).ok()?;
    let line = content.lines().next()?.trim_end_matches('\r');
    if line.is_empty() {
        return None;
    }
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() < 6 {
        return None;
    }
    let (cv4, c_cfg_dev, cv6, cdev, cmac, cscope) =
        (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]);
    if cv4 != key_v4 || c_cfg_dev != key_dev {
        return None;
    }
    if !is_valid_ipv6(cv6) {
        return None;
    }
    if is_ipv6_link_local_str(cv6) && cdev.is_empty() {
        return None;
    }
    Some(AutoV6CacheEntry {
        ipv6: cv6.to_string(),
        dev: cdev.to_string(),
        mac: cmac.to_string(),
        scope: cscope.to_string(),
    })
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
            "opensplit_cfg_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn loads_dedicated_and_single_arm_fixtures() {
        let fixture_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("uci");

        // Dedicated fixture copied as opensplit + dhcp_default as dhcp + firewall_ppe_ok as firewall
        let tmp = make_temp_dir("fixtures");
        let uci_dir = tmp.join("uci");
        fs::create_dir_all(&uci_dir).unwrap();
        fs::copy(fixture_dir.join("opensplit_dedicated"), uci_dir.join("opensplit")).unwrap();
        fs::copy(fixture_dir.join("dhcp_default"), uci_dir.join("dhcp")).unwrap();
        fs::copy(fixture_dir.join("firewall_ppe_ok"), uci_dir.join("firewall")).unwrap();

        let mut env_map = BTreeMap::new();
        env_map.insert(
            "OPENSPLIT_UCI_CONF_DIR".to_string(),
            uci_dir.to_string_lossy().into_owned(),
        );
        env_map.insert(
            "OPENSPLIT_STATE_DIR".to_string(),
            tmp.join("state").to_string_lossy().into_owned(),
        );
        env_map.insert(
            "OPENSPLIT_SYS_ROOT".to_string(),
            tmp.join("sysroot").to_string_lossy().into_owned(),
        );
        let env = AppEnv::from_map(&env_map);

        let cfg = OpenSplitConfig::load(&env).expect("load dedicated config");
        assert!(cfg.global.enabled);
        assert_eq!(cfg.global.default_policy, "gw_main");
        assert_eq!(cfg.global.geo_dir, PathBuf::from(DEFAULT_GEO_DIR));
        assert_eq!(cfg.global.mark_mask, 0x00ff_0000);
        assert_eq!(cfg.global.clear_mask_hex, "0xff00ffff");
        assert_eq!(cfg.global.direct_mark, 0x00fe_0000);
        assert_eq!(cfg.dhcp_confdir.as_deref(), Some("/tmp/dnsmasq.d"));
        assert_eq!(cfg.fw_flow_offloading, Some(true));
        assert_eq!(cfg.fw_flow_offloading_hw, Some(true));

        assert_eq!(cfg.enabled_gateway_ids, vec!["gw_main", "gw_backup"]);
        assert!(cfg.single_arm_devs.is_empty());
        let main_gw = cfg.gateway("gw_main").unwrap();
        assert_eq!(main_gw.rt_table, 201);
        assert_eq!(main_gw.fwmark_hex, "0x00010000");
        assert_eq!(main_gw.rule_prio, Some(900));
        assert_eq!(main_gw.topology, "dedicated");

        let backup_gw = cfg.gateway("gw_backup").unwrap();
        assert_eq!(backup_gw.rt_table, 202);
        assert_eq!(backup_gw.fwmark_hex, "0x00020000");
        assert_eq!(backup_gw.rule_prio, Some(901));

        assert_eq!(cfg.rules.len(), 3);
        assert_eq!(cfg.rules[0].id, "cn_direct");
        assert_eq!(cfg.rules[1].id, "overseas_proxy");
        assert_eq!(cfg.rules[2].id, "direct_ports");
        assert_eq!(cfg.bypass_devices.len(), 2);
        assert_eq!(cfg.bypass_devices[0].mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(cfg.bypass_devices[1].ipv6_suffix, "::1234:5678:9abc:def0");

        // Now test single-arm fixture (topology='auto' with iface='br-lan' in lan_devs)
        fs::copy(fixture_dir.join("opensplit_single_arm"), uci_dir.join("opensplit")).unwrap();
        let sa_cfg = OpenSplitConfig::load(&env).expect("load single-arm config");
        let sa = sa_cfg.gateway("gw_sa").unwrap();
        assert_eq!(sa.topology, "single-arm");
        assert_eq!(sa_cfg.single_arm_devs, vec!["br-lan"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn allocates_tables_marks_sorts_priorities_and_skips_bad_targets() {
        let tmp = make_temp_dir("alloc");
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        fs::create_dir_all(&uci_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let opensplit_cfg = "
config global 'main'
\toption enabled '1'
\tlist lan_ifaces 'lan'
\toption mark_mask '0x00ff0000'
\toption direct_mark '0x00fe0000'

config gateway 'gw_low_prio'
\toption ipv4 '10.0.0.2'
\toption ipv6 'auto'
\toption iface 'eth0'
\toption priority '200'
\toption rt_table '254'
\toption fwmark '0x00fe0000'
\toption dns_server 'fe80::1'

config gateway 'gw_high_prio'
\toption ipv4 '10.0.1.2'
\toption iface 'eth1'
\toption priority '50'
\toption rt_table '201'
\toption fwmark '0x00010000'

config gateway 'gw_disabled'
\toption enabled '0'
\toption ipv4 '10.0.2.2'
\toption fallback_gateway 'gw_high_prio'

config rule 'r_late'
\toption priority '200'
\toption gateway 'gw_high_prio'

config rule 'r_skip_disabled_gw'
\toption priority '5'
\toption action 'gateway'
\toption gateway 'gw_disabled'

config rule 'r_skip_empty_gw'
\toption priority '6'

config rule 'r_early'
\toption priority '20'
\toption action 'direct'

config bypass_device 'd_ok'
\toption mac 'AA:BB:CC:DD:EE:FF'

config bypass_device 'd_bad_gw'
\toption action 'gateway'
\toption gateway 'gw_missing'
";
        let network_cfg = "
config interface 'lan'
\toption device 'br-lan'
";
        fs::write(uci_dir.join("opensplit"), opensplit_cfg).unwrap();
        fs::write(uci_dir.join("network"), network_cfg).unwrap();
        // Seed auto_v6 cache for gw_low_prio
        fs::write(
            state_dir.join("gw_auto_v6.gw_low_prio"),
            "10.0.0.2|eth0|fe80::2|eth0|00:11:22:33:44:55|link-local\n",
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
            tmp.join("sysroot").to_string_lossy().into_owned(),
        );
        let env = AppEnv::from_map(&env_map);

        let cfg = OpenSplitConfig::load(&env).expect("load alloc config");
        assert_eq!(cfg.global.lan_devs, vec!["br-lan"]);

        // Priority sorting: gw_high_prio (50) -> 900, gw_low_prio (200) -> 901
        assert_eq!(
            cfg.enabled_gateway_ids,
            vec!["gw_high_prio", "gw_low_prio"]
        );

        let high = cfg.gateway("gw_high_prio").unwrap();
        assert_eq!(high.rt_table, 201);
        assert_eq!(high.fwmark, 0x0001_0000);
        assert_eq!(high.rule_prio, Some(900));

        // gw_low_prio had forbidden rt_table 254 and direct_mark fwmark, so auto-allocated 202 and 0x00020000
        let low = cfg.gateway("gw_low_prio").unwrap();
        assert_eq!(low.rt_table, 202);
        assert_eq!(low.fwmark, 0x0002_0000);
        assert_eq!(low.rule_prio, Some(901));
        assert!(low.ipv6_auto);
        assert_eq!(low.ipv6, "fe80::2");
        assert_eq!(low.mac, "00:11:22:33:44:55");
        assert_eq!(low.dns_server, "fe80::1%eth0#53");

        // Rules: r_skip_disabled_gw & r_skip_empty_gw skipped, r_early (20) before r_late (200)
        assert_eq!(cfg.enabled_rules_count, 4);
        assert_eq!(cfg.rules.len(), 2);
        assert_eq!(cfg.rules[0].id, "r_early");
        assert_eq!(cfg.rules[0].action, "direct");
        assert_eq!(cfg.rules[0].proto, "all"); // default
        assert_eq!(cfg.rules[1].id, "r_late");
        assert_eq!(cfg.rules[1].action, "gateway"); // default
        assert_eq!(cfg.rules[1].proto, "all"); // default

        // Bypass devices: d_bad_gw skipped, d_ok kept with default action='direct'
        assert_eq!(cfg.enabled_bypass_devices_count, 2);
        assert_eq!(cfg.bypass_devices.len(), 1);
        assert_eq!(cfg.bypass_devices[0].id, "d_ok");
        assert_eq!(cfg.bypass_devices[0].action, "direct");
        assert_eq!(cfg.bypass_devices[0].mac, "aa:bb:cc:dd:ee:ff");

        // Effective gateway chain & cycle safety
        assert_eq!(
            cfg.resolve_effective_gateway("gw_high_prio", |id| id == "gw_high_prio"),
            "gw_high_prio"
        );
        assert_eq!(
            cfg.resolve_effective_gateway("gw_disabled", |id| id == "gw_high_prio"),
            "gw_high_prio"
        );
        assert_eq!(
            cfg.resolve_effective_gateway("gw_high_prio", |_| false),
            "direct"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn detects_bridge_master_when_sysfs_symlink_exists() {
        let tmp = make_temp_dir("bridge");
        let sysroot = tmp.join("sysroot");
        let lan4_dir = sysroot.join("sys/class/net/lan4");
        let br_dir = sysroot.join("sys/class/net/br-lan");
        fs::create_dir_all(lan4_dir.join("brport")).unwrap();
        fs::create_dir_all(br_dir.join("bridge")).unwrap();

        #[cfg(unix)]
        let symlink_ok = std::os::unix::fs::symlink("../br-lan", lan4_dir.join("master")).is_ok();
        #[cfg(windows)]
        let symlink_ok =
            std::os::windows::fs::symlink_dir(&br_dir, lan4_dir.join("master")).is_ok();

        let mut env_map = BTreeMap::new();
        env_map.insert(
            "OPENSPLIT_SYS_ROOT".to_string(),
            sysroot.to_string_lossy().into_owned(),
        );
        let env = AppEnv::from_map(&env_map);

        if symlink_ok {
            assert_eq!(
                resolve_bridge_master(&env, "lan4").as_deref(),
                Some("br-lan")
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn reads_writes_gw_status_and_resolves_failover_chains() {
        let tmp = make_temp_dir("failover");
        let uci_dir = tmp.join("uci");
        let state_dir = tmp.join("state");
        fs::create_dir_all(&uci_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let opensplit_cfg = "
config global 'main'
\toption enabled '1'

config gateway 'gw_a'
\toption enabled '1'
\toption ipv4 '10.0.1.2'
\toption ipv6 'fd00:1::2'
\toption fallback_gateway 'gw_b'

config gateway 'gw_b'
\toption enabled '1'
\toption ipv4 '10.0.2.2'
\toption fallback_gateway 'gw_c'

config gateway 'gw_c'
\toption enabled '1'
\toption ipv4 '10.0.3.2'
\toption ipv6 'fd00:3::2'
\toption fallback_gateway 'direct'

config gateway 'gw_cyc1'
\toption enabled '1'
\toption ipv4 '10.0.4.2'
\toption fallback_gateway 'gw_cyc2'

config gateway 'gw_cyc2'
\toption enabled '1'
\toption ipv4 '10.0.5.2'
\toption fallback_gateway 'gw_cyc1'

config gateway 'gw_dis'
\toption enabled '0'
\toption ipv4 '10.0.6.2'
\toption fallback_gateway 'gw_c'
";
        fs::write(uci_dir.join("opensplit"), opensplit_cfg).unwrap();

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
            tmp.join("sysroot").to_string_lossy().into_owned(),
        );
        let env = AppEnv::from_map(&env_map);
        let cfg = OpenSplitConfig::load(&env).unwrap();

        // Missing file defaults to Up
        assert_eq!(read_gw_status(&env, "gw_a", IpFamily::V4), GwStatus::Up);
        assert_eq!(read_gw_status(&env, "gw_a", IpFamily::V6), GwStatus::Up);

        // Roundtrip write/read
        write_gw_status(&env, "gw_a", IpFamily::V4, GwStatus::Down).unwrap();
        assert_eq!(
            fs::read_to_string(state_dir.join("gw_status.gw_a.v4")).unwrap(),
            "down\n"
        );
        assert_eq!(read_gw_status(&env, "gw_a", IpFamily::V4), GwStatus::Down);
        assert_eq!(read_gw_status(&env, "gw_a", IpFamily::V6), GwStatus::Up);

        // Multi-hop fallback: gw_a (v4 down) -> gw_b (v4 up)
        assert_eq!(
            resolve_effective_gateway(&env, &cfg, "gw_a", IpFamily::V4),
            "gw_b"
        );
        // gw_a (v6 up) stays gw_a
        assert_eq!(
            resolve_effective_gateway(&env, &cfg, "gw_a", IpFamily::V6),
            "gw_a"
        );
        // gw_a (v6 down) -> gw_b (no v6 configured!) -> gw_c (v6 up)
        write_gw_status(&env, "gw_a", IpFamily::V6, GwStatus::Down).unwrap();
        assert_eq!(
            resolve_effective_gateway(&env, &cfg, "gw_a", IpFamily::V6),
            "gw_c"
        );

        // Multi-hop all down -> direct
        write_gw_status(&env, "gw_b", IpFamily::V4, GwStatus::Down).unwrap();
        assert_eq!(
            resolve_effective_gateway(&env, &cfg, "gw_a", IpFamily::V4),
            "gw_c"
        );
        write_gw_status(&env, "gw_c", IpFamily::V4, GwStatus::Down).unwrap();
        assert_eq!(
            resolve_effective_gateway(&env, &cfg, "gw_a", IpFamily::V4),
            "direct"
        );

        // Direct, unknown, disabled, and cycle cases
        assert_eq!(
            resolve_effective_gateway(&env, &cfg, "direct", IpFamily::V4),
            "direct"
        );
        assert_eq!(
            resolve_effective_gateway(&env, &cfg, "unknown_gw", IpFamily::V4),
            "direct"
        );
        assert_eq!(
            resolve_effective_gateway(&env, &cfg, "gw_dis", IpFamily::V6),
            "gw_c"
        );
        write_gw_status(&env, "gw_cyc1", IpFamily::V4, GwStatus::Down).unwrap();
        write_gw_status(&env, "gw_cyc2", IpFamily::V4, GwStatus::Down).unwrap();
        assert_eq!(
            resolve_effective_gateway(&env, &cfg, "gw_cyc1", IpFamily::V4),
            "direct"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
