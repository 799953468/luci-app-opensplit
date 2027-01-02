use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, Serializer};

fn default_true() -> bool {
    true
}

fn default_schema_version() -> u32 {
    1
}

fn serialize_opt_latency<S>(val: &Option<f64>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match val {
        None => serializer.serialize_none(),
        Some(v) => {
            if !v.is_finite() || *v < 0.0 {
                serializer.serialize_none()
            } else if (*v - v.trunc()).abs() < 1e-9 && *v <= (u64::MAX as f64) {
                serializer.serialize_u64(*v as u64)
            } else {
                serializer.serialize_f64(*v)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StateJson {
    pub schema_version: u32,
    pub running: bool,
    pub enabled: bool,
    pub pid: u32,
    pub started_at: u64,
    pub updated_at: u64,
    pub default_policy: String,
    pub active_default_policy: String,
    pub mark_mask: String,
    pub direct_mark: String,
    pub nss: NssSummary,
    pub geo: GeoStatus,
    pub dns: DnsState,
    pub lan_ipv6_prefixes: Vec<String>,
    pub gateways: BTreeMap<String, GatewayState>,
    pub stats: TrafficStats,
}

impl Default for StateJson {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            running: false,
            enabled: false,
            pid: 0,
            started_at: 0,
            updated_at: 0,
            default_policy: "direct".to_string(),
            active_default_policy: "direct".to_string(),
            mark_mask: "0x00ff0000".to_string(),
            direct_mark: "0x00fe0000".to_string(),
            nss: NssSummary::default(),
            geo: GeoStatus::default(),
            dns: DnsState::default(),
            lan_ipv6_prefixes: Vec::new(),
            gateways: BTreeMap::new(),
            stats: TrafficStats::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StackHealth {
    pub configured: bool,
    pub status: String,
    #[serde(serialize_with = "serialize_opt_latency")]
    pub latency_ms: Option<f64>,
    pub consecutive_fails: u32,
    pub consecutive_ok: u32,
    pub last_check: u64,
    pub last_change: u64,
    pub failover_count: u32,
}

impl Default for StackHealth {
    fn default() -> Self {
        Self {
            configured: false,
            status: "disabled".to_string(),
            latency_ms: None,
            consecutive_fails: 0,
            consecutive_ok: 0,
            last_check: 0,
            last_change: 0,
            failover_count: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayState {
    pub name: String,
    pub enabled: bool,
    pub iface: String,
    pub topology: String,
    pub ipv4: String,
    pub ipv6: String,
    pub ipv6_auto: bool,
    pub mac: String,
    pub dns_server: String,
    pub rt_table: u32,
    pub fwmark: String,
    pub priority: u32,
    pub fallback_gateway: String,
    pub effective_target_v4: String,
    pub effective_target_v6: String,
    pub status: String,
    pub v4: StackHealth,
    pub v6: StackHealth,
}

impl Default for GatewayState {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: false,
            iface: String::new(),
            topology: "dedicated".to_string(),
            ipv4: String::new(),
            ipv6: String::new(),
            ipv6_auto: false,
            mac: String::new(),
            dns_server: String::new(),
            rt_table: 0,
            fwmark: String::new(),
            priority: 100,
            fallback_gateway: "direct".to_string(),
            effective_target_v4: "direct".to_string(),
            effective_target_v6: "direct".to_string(),
            status: "disabled".to_string(),
            v4: StackHealth::default(),
            v6: StackHealth::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsState {
    pub enabled: bool,
    pub default_mode: String,
    pub default_gateway: String,
    pub default_server: String,
    pub direct_servers: Vec<String>,
    pub conf_file: String,
}

impl Default for DnsState {
    fn default() -> Self {
        Self {
            enabled: true,
            default_mode: "direct".to_string(),
            default_gateway: String::new(),
            default_server: String::new(),
            direct_servers: Vec::new(),
            conf_file: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoSetInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v4_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v6_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_count: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoMeta {
    pub last_updated: u64,
    pub mirror: String,
    pub geo_dir: String,
    pub dnsmasq_nftset_supported: bool,
    pub sets: BTreeMap<String, GeoSetInfo>,
}

impl Default for GeoMeta {
    fn default() -> Self {
        Self {
            last_updated: 0,
            mirror: "jsdelivr".to_string(),
            geo_dir: "/etc/opensplit/geo".to_string(),
            dnsmasq_nftset_supported: false,
            sets: BTreeMap::new(),
        }
    }
}

pub type GeoStatus = GeoMeta;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoUpdateStatus {
    pub running: bool,
    pub ok: bool,
    pub started_at: u64,
    pub finished_at: u64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_tail: Option<Vec<String>>,
}

impl Default for GeoUpdateStatus {
    fn default() -> Self {
        Self {
            running: false,
            ok: true,
            started_at: 0,
            finished_at: 0,
            message: String::new(),
            log_tail: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficStats {
    pub rules_count: u64,
    pub bypass_devices_count: u64,
    pub direct_packets: u64,
    pub direct_bytes: u64,
    pub gateway_packets: BTreeMap<String, u64>,
    pub gateway_bytes: BTreeMap<String, u64>,
    pub rule_packets: BTreeMap<String, u64>,
    pub rule_bytes: BTreeMap<String, u64>,
    pub device_packets: BTreeMap<String, u64>,
    pub device_bytes: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NssSummary {
    pub configured_mode: String,
    pub detected_stack: String,
    pub status: String,
    pub wifi_nss_active: bool,
    pub hw_offload_flows: u64,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

impl Default for NssSummary {
    fn default() -> Self {
        Self {
            configured_mode: "auto".to_string(),
            detected_stack: "generic".to_string(),
            status: "ok".to_string(),
            wifi_nss_active: false,
            hw_offload_flows: 0,
            warnings: Vec::new(),
            errors: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NssCheckItem {
    pub id: String,
    pub level: String,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NssCheckCounts {
    pub ok: usize,
    pub info: usize,
    pub warn: usize,
    pub error: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NssCheckReport {
    pub configured_mode: String,
    pub detected_stack: String,
    pub status: String,
    pub wifi_nss_active: bool,
    pub hw_offload_flows: u64,
    pub summary: NssCheckCounts,
    pub checks: Vec<NssCheckItem>,
}

impl Default for NssCheckReport {
    fn default() -> Self {
        Self {
            configured_mode: "auto".to_string(),
            detected_stack: "generic".to_string(),
            status: "ok".to_string(),
            wifi_nss_active: false,
            hw_offload_flows: 0,
            summary: NssCheckCounts::default(),
            checks: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FlowSummary {
    pub total_flows: u64,
    pub offloaded_flows: u64,
    pub direct_flows: u64,
    pub direct_offloaded: u64,
    pub gateway_flows: u64,
    pub gateway_offloaded: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FlowEntry {
    pub family: String,
    pub proto: String,
    pub state: String,
    pub src: String,
    pub sport: String,
    pub dst: String,
    pub dport: String,
    pub packets: u64,
    pub bytes: u64,
    pub mark: String,
    pub bucket: String,
    pub offloaded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FlowsReport {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub source: String,
    pub summary: FlowSummary,
    pub flows: Vec<FlowEntry>,
}

impl Default for FlowsReport {
    fn default() -> Self {
        Self {
            ok: true,
            error: None,
            source: "none".to_string(),
            summary: FlowSummary::default(),
            flows: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TestRouteReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub target: String,
    pub resolved_ip: String,
    pub family: String,
    pub src_ip: String,
    pub src_mac: String,
    pub proto: String,
    pub port: u16,
    pub matched_stage: String,
    pub matched_rule: String,
    pub configured_action: String,
    pub configured_gateway: String,
    pub effective_action: String,
    pub effective_gateway: String,
    pub failover_active: bool,
    pub fwmark: String,
    pub rt_table: u32,
    pub kernel_route: String,
    pub dns_upstream: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ResolveGwV6Report {
    pub ok: bool,
    pub ipv4: String,
    pub ipv6: String,
    pub scope: String,
    pub iface: String,
    pub mac: String,
    pub candidates: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NeighborDevice {
    pub mac: String,
    pub hostname: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub ipv6_suffixes: Vec<String>,
    pub iface: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NeighborsReport {
    pub devices: Vec<NeighborDevice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogsReport {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub source: String,
    pub lines: Vec<String>,
    pub geo_update: GeoUpdateStatus,
}

impl Default for LogsReport {
    fn default() -> Self {
        Self {
            ok: true,
            error: None,
            source: "all".to_string(),
            lines: Vec::new(),
            geo_update: GeoUpdateStatus::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RttSample {
    pub ts: u64,
    pub ok: bool,
    #[serde(serialize_with = "serialize_opt_latency")]
    pub ms: Option<f64>,
}

impl Default for RttSample {
    fn default() -> Self {
        Self {
            ts: 0,
            ok: false,
            ms: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayRttHistory {
    pub v4: Vec<RttSample>,
    pub v6: Vec<RttSample>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FailoverEvent {
    pub ts: u64,
    pub gateway: String,
    pub family: String,
    pub from: String,
    pub to: String,
    pub effective: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryReport {
    #[serde(default = "default_true")]
    pub ok: bool,
    pub rtt_history: BTreeMap<String, GatewayRttHistory>,
    pub events: Vec<FailoverEvent>,
}

impl Default for TelemetryReport {
    fn default() -> Self {
        Self {
            ok: true,
            rtt_history: BTreeMap::new(),
            events: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchdogStackState {
    pub status: String,
    pub consecutive_fails: u32,
    pub consecutive_ok: u32,
    #[serde(serialize_with = "serialize_opt_latency")]
    pub latency_ms: Option<f64>,
    pub last_check: u64,
    pub last_change: u64,
    pub failover_count: u32,
    pub effective_target: String,
}

impl Default for WatchdogStackState {
    fn default() -> Self {
        Self {
            status: "up".to_string(),
            consecutive_fails: 0,
            consecutive_ok: 0,
            latency_ms: None,
            last_check: 0,
            last_change: 0,
            failover_count: 0,
            effective_target: "direct".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchdogGatewayState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v4: Option<WatchdogStackState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v6: Option<WatchdogStackState>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchdogState {
    pub started_at: u64,
    pub gateways: BTreeMap<String, WatchdogGatewayState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AcctCounter {
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConntrackAcctState {
    pub totals: BTreeMap<String, AcctCounter>,
    pub flows: BTreeMap<String, AcctCounter>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeGatewayState {
    pub rt_table: u32,
    pub fwmark: String,
    pub iface_dev: String,
    pub topology: String,
    pub ipv4: String,
    pub ipv6: String,
    pub ipv6_auto: bool,
    pub mac: String,
    pub dns_server: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeState {
    pub mark_mask: String,
    pub direct_mark: String,
    pub default_policy: String,
    pub lan_devs: Vec<String>,
    pub single_arm_devs: Vec<String>,
    pub gateways: BTreeMap<String, RuntimeGatewayState>,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            mark_mask: "0x00ff0000".to_string(),
            direct_mark: "0x00fe0000".to_string(),
            default_policy: "direct".to_string(),
            lan_devs: Vec::new(),
            single_arm_devs: Vec::new(),
            gateways: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionReport {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
