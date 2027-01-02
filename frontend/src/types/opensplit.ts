export type PageKey = "overview" | "general" | "gateways" | "rules" | "devices";

export type Locale = "zh" | "en";

export type ThemeMode = "auto" | "light" | "dark";

export interface StackHealth {
  configured: boolean;
  status: "up" | "down" | "unknown" | string;
  latency_ms?: number | null;
  consecutive_fails?: number;
  consecutive_ok?: number;
  failover_count?: number;
  last_change?: number;
}

export interface GatewayRuntimeStatus {
  name?: string;
  enabled: boolean;
  status: "up" | "degraded" | "down" | "disabled" | string;
  ipv4?: string;
  ipv6?: string;
  ipv6_auto?: boolean;
  iface?: string;
  topology?: "dedicated" | "single-arm" | string;
  rt_table?: number | string;
  fwmark?: string;
  fallback_gateway?: string;
  v4?: StackHealth;
  v6?: StackHealth;
}

export interface NssSummary {
  configured_mode?: string;
  detected_stack?: "ppe-nss" | "nss-ecm" | "generic" | "off" | string;
  status?: "ok" | "warn" | "error" | string;
  wifi_nss_active?: boolean;
  hw_offload_flows?: number;
  warnings?: string[];
  errors?: string[];
}

export interface GeoSetInfo {
  v4_count?: number;
  v6_count?: number;
  domain_count?: number;
}

export interface GeoStatus {
  mirror?: string;
  geo_dir?: string;
  last_updated?: number;
  dnsmasq_nftset_supported?: boolean;
  sets?: Record<string, GeoSetInfo>;
}

export interface DnsStatus {
  enabled?: boolean;
  default_mode?: "direct" | "gateway" | string;
  default_server?: string;
}

export interface TrafficStats {
  direct_bytes?: number;
  direct_packets?: number;
  gateway_bytes?: Record<string, number>;
  gateway_packets?: Record<string, number>;
  rule_packets?: Record<string, number>;
  rule_bytes?: Record<string, number>;
  device_packets?: Record<string, number>;
  device_bytes?: Record<string, number>;
  rules_count?: number;
  bypass_devices_count?: number;
}

export interface RttSample {
  ts: number;
  ok: boolean;
  ms: number | null;
}

export interface FailoverEvent {
  ts: number;
  gateway: string;
  family: "v4" | "v6" | string;
  from: string;
  to: string;
  effective: string;
}

export interface TelemetryResponse {
  ok?: boolean;
  rtt_history?: Record<string, { v4: RttSample[]; v6: RttSample[] }>;
  events?: FailoverEvent[];
}

export interface FlowsRequest {
  src_ip?: string;
  bucket?: string;
  offload?: "all" | "offloaded" | "software";
  limit?: number;
}

export interface FlowsSummary {
  total_flows: number;
  offloaded_flows: number;
  direct_flows: number;
  direct_offloaded: number;
  gateway_flows: number;
  gateway_offloaded: number;
}

export interface FlowEntry {
  family: string;
  proto: string;
  state: string;
  src: string;
  sport: string;
  dst: string;
  dport: string;
  packets: number;
  bytes: number;
  mark: string;
  bucket: string;
  offloaded: boolean;
}

export interface FlowsResponse {
  ok?: boolean;
  error?: string;
  source?: string;
  summary?: FlowsSummary;
  flows?: FlowEntry[];
}

export interface StatusResponse {
  schema_version?: number;
  running?: boolean;
  enabled?: boolean;
  pid?: number;
  started_at?: number;
  updated_at?: number;
  default_policy?: string;
  active_default_policy?: string;
  mark_mask?: string;
  direct_mark?: string;
  nss?: NssSummary;
  geo?: GeoStatus;
  dns?: DnsStatus;
  lan_ipv6_prefixes?: string[];
  gateways?: Record<string, GatewayRuntimeStatus>;
  stats?: TrafficStats;
}

export interface NssCheckItem {
  id: string;
  level: "ok" | "info" | "warn" | "error" | string;
  message: string;
  remediation?: string;
}

export interface NssCheckResponse {
  configured_mode?: string;
  detected_stack?: "ppe-nss" | "nss-ecm" | "generic" | "off" | string;
  status?: "ok" | "warn" | "error" | string;
  wifi_nss_active?: boolean;
  hw_offload_flows?: number;
  summary?: {
    ok?: number;
    info?: number;
    warn?: number;
    error?: number;
  };
  checks?: NssCheckItem[];
}

export interface RouteTestRequest {
  target: string;
  src_ip?: string;
  src_mac?: string;
  port?: number;
  proto?: string;
}

export interface RouteTestResponse {
  ok?: boolean;
  error?: string;
  target?: string;
  resolved_ip?: string;
  family?: string;
  src_ip?: string;
  src_mac?: string;
  proto?: string;
  port?: number;
  matched_stage?: string;
  matched_rule?: string;
  configured_action?: string;
  configured_gateway?: string;
  effective_action?: string;
  effective_gateway?: string;
  failover_active?: boolean;
  fwmark?: string;
  rt_table?: number | string;
  kernel_route?: string;
  dns_upstream?: string;
}

export interface ResolveGatewayV6Response {
  ok?: boolean;
  error?: string;
  ipv6?: string;
  scope?: string;
  iface?: string;
  mac?: string;
  candidates?: string[];
}

export interface ActionResponse {
  ok?: boolean;
  running?: boolean;
  message?: string;
  error?: string;
}

export type LogSource = "all" | "syslog" | "geo";

export interface GeoUpdateState {
  running: boolean;
  ok: boolean;
  started_at: number;
  finished_at: number;
  message: string;
  log_tail?: string[];
}

export interface LogsResponse {
  ok?: boolean;
  error?: string;
  source?: LogSource;
  lines?: string[];
  geo_update?: GeoUpdateState;
}

export interface NeighborDevice {
  mac: string;
  hostname: string;
  ipv4: string[];
  ipv6: string[];
  ipv6_suffixes: string[];
  iface: string;
  state: string;
}

export interface NetworkInterfaceInfo {
  interface?: string;
  device?: string;
  l3_device?: string;
}

export interface GlobalConfig {
  enabled: boolean;
  lan_ifaces: string[];
  wan_ifaces: string[];
  wan6_ifaces: string[];
  default_policy: string;
  dns_split: boolean;
  direct_dns: string[];
  geo_dir: string;
  geo_mirror: "jsdelivr" | "github" | "ghproxy" | "custom";
  geo_custom_base_url: string;
  auto_update: boolean;
  auto_update_cron: string;
  geosite_timeout: string;
  dnsmasq_conf_dir: string;
  nss_mode: "auto" | "ppe-nss" | "nss-ecm" | "generic" | "off";
  defunct_on_failover: boolean;
  defunct_on_failback: boolean;
  mark_mask: string;
  direct_mark: string;
  log_level: "error" | "warn" | "info" | "debug";
}

export interface GatewayConfig {
  id: string;
  _originalId?: string;
  enabled: boolean;
  name: string;
  ipv4: string;
  ipv6: string;
  iface: string;
  mac: string;
  topology: "auto" | "dedicated" | "single-arm";
  dns_server: string;
  priority: number;
  rt_table: string;
  fwmark: string;
  fallback_gateway: string;
  ipv6_failover_independent: boolean;
  check_type: "tcp" | "icmp" | "dns" | "http" | "none";
  check_target_v4: string;
  check_target_v6: string;
  check_interval: number;
  check_timeout: number;
  fail_threshold: number;
  recover_threshold: number;
}

export interface RuleConfig {
  id: string;
  _isNew?: boolean;
  enabled: boolean;
  priority: number;
  name: string;
  action: "direct" | "gateway";
  gateway: string;
  proto: "all" | "tcp" | "udp" | "tcpudp" | "icmp";
  geoip: string[];
  geosite: string[];
  domain: string[];
  dst_ip: string[];
  dst_ip6: string[];
  dst_port: string[];
  src_mac: string[];
  src_ip: string[];
  src_ip6: string[];
}

export interface BypassDeviceConfig {
  id: string;
  _isNew?: boolean;
  enabled: boolean;
  name: string;
  action: "direct" | "gateway";
  gateway: string;
  mac: string;
  ipv4: string;
  ipv6: string;
  ipv6_suffix: string;
  comment: string;
}

export interface OpenSplitConfig {
  global: GlobalConfig;
  gateways: GatewayConfig[];
  rules: RuleConfig[];
  devices: BypassDeviceConfig[];
}

export interface LuciUciApi {
  load: (pkg: string) => Promise<unknown>;
  unload: (pkg: string) => void;
  sections: (pkg: string, type?: string) => Array<Record<string, unknown>>;
  get: (pkg: string, sid: string, opt?: string) => unknown;
  set: (pkg: string, sid: string, opt: string, val: unknown) => void;
  unset: (pkg: string, sid: string, opt: string) => void;
  add: (pkg: string, type: string, name?: string) => string;
  remove: (pkg: string, sid: string) => void;
  save: () => Promise<unknown>;
  apply: (timeout?: number) => Promise<unknown>;
  changes?: () => Promise<unknown>;
}

export interface LuciBridge {
  page: PageKey;
  lang?: string;
  isDark?: boolean;
  navigate?: (page: PageKey) => void;
  notifyChanges?: () => void;
  rpc: {
    status: () => Promise<StatusResponse>;
    nssCheck: () => Promise<NssCheckResponse>;
    updateGeo: (force: boolean, asyncMode: boolean) => Promise<ActionResponse>;
    testRoute: (req: RouteTestRequest) => Promise<RouteTestResponse>;
    resolveGatewayV6: (
      ipv4: string,
      iface: string,
      mac: string,
    ) => Promise<ResolveGatewayV6Response>;
    listNeighbors: () => Promise<NeighborDevice[]>;
    logs?: (lines?: number, source?: LogSource) => Promise<LogsResponse>;
    telemetry?: () => Promise<TelemetryResponse>;
    flows?: (req?: FlowsRequest) => Promise<FlowsResponse>;
    reload: () => Promise<ActionResponse>;
    networkDump: () => Promise<NetworkInterfaceInfo[]>;
  };
  uci: LuciUciApi;
}

export interface OpenSplitClient {
  readonly isMock: boolean;
  getStatus: () => Promise<StatusResponse>;
  getNssCheck: () => Promise<NssCheckResponse>;
  updateGeo: (force?: boolean, asyncMode?: boolean) => Promise<ActionResponse>;
  testRoute: (req: RouteTestRequest) => Promise<RouteTestResponse>;
  resolveGatewayV6: (
    ipv4: string,
    iface?: string,
    mac?: string,
  ) => Promise<ResolveGatewayV6Response>;
  listNeighbors: () => Promise<NeighborDevice[]>;
  getLogs: (lines?: number, source?: LogSource) => Promise<LogsResponse>;
  getTelemetry: () => Promise<TelemetryResponse>;
  getFlows: (req?: FlowsRequest) => Promise<FlowsResponse>;
  reload: () => Promise<ActionResponse>;
  listNetworkInterfaces: () => Promise<NetworkInterfaceInfo[]>;
  loadConfig: () => Promise<OpenSplitConfig>;
  saveConfig: (config: OpenSplitConfig, apply: boolean) => Promise<ActionResponse>;
}
