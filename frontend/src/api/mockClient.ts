import type {
  ActionResponse,
  GatewayRuntimeStatus,
  GeoUpdateState,
  LogSource,
  LogsResponse,
  NeighborDevice,
  NetworkInterfaceInfo,
  NssCheckResponse,
  OpenSplitClient,
  OpenSplitConfig,
  ResolveGatewayV6Response,
  RouteTestRequest,
  RouteTestResponse,
  StatusResponse,
} from "../types/opensplit";

function clone<T>(val: T): T {
  return JSON.parse(JSON.stringify(val)) as T;
}

const INITIAL_CONFIG: OpenSplitConfig = {
  global: {
    enabled: true,
    lan_ifaces: ["br-lan"],
    wan_ifaces: ["wan"],
    wan6_ifaces: ["wan6"],
    default_policy: "gw_main",
    dns_split: true,
    direct_dns: ["223.5.5.5", "119.29.29.29"],
    geo_mirror: "jsdelivr",
    geo_custom_base_url: "",
    auto_update: true,
    auto_update_cron: "30 4 * * 1",
    geosite_timeout: "6h",
    dnsmasq_conf_dir: "auto",
    nss_mode: "auto",
    defunct_on_failover: true,
    defunct_on_failback: false,
    mark_mask: "0x00ff0000",
    direct_mark: "0x00fe0000",
    log_level: "info",
  },
  gateways: [
    {
      id: "gw_main",
      _originalId: "gw_main",
      enabled: true,
      name: "Main Bypass Gateway",
      ipv4: "10.10.10.2",
      ipv6: "fd00:10:10::2",
      iface: "lan4",
      mac: "00:e0:4c:68:12:34",
      topology: "dedicated",
      dns_server: "10.10.10.2#53",
      priority: 100,
      rt_table: "201",
      fwmark: "0x00010000",
      fallback_gateway: "gw_backup",
      ipv6_failover_independent: true,
      check_type: "tcp",
      check_target_v4: "10.10.10.2:7890",
      check_target_v6: "[fd00:10:10::2]:7890",
      check_interval: 10,
      check_timeout: 3,
      fail_threshold: 3,
      recover_threshold: 2,
    },
    {
      id: "gw_backup",
      _originalId: "gw_backup",
      enabled: true,
      name: "Backup Bypass Gateway",
      ipv4: "192.168.1.3",
      ipv6: "auto",
      iface: "br-lan",
      mac: "00:e0:4c:68:56:78",
      topology: "single-arm",
      dns_server: "",
      priority: 200,
      rt_table: "202",
      fwmark: "0x00020000",
      fallback_gateway: "direct",
      ipv6_failover_independent: true,
      check_type: "icmp",
      check_target_v4: "192.168.1.3",
      check_target_v6: "",
      check_interval: 10,
      check_timeout: 3,
      fail_threshold: 3,
      recover_threshold: 2,
    },
  ],
  rules: [
    {
      id: "cn_direct",
      enabled: true,
      priority: 10,
      name: "China Direct",
      action: "direct",
      gateway: "",
      proto: "all",
      geoip: ["cn"],
      geosite: ["cn"],
      domain: [],
      dst_ip: [],
      dst_ip6: [],
      dst_port: [],
      src_mac: [],
      src_ip: [],
      src_ip6: [],
    },
    {
      id: "overseas_proxy",
      enabled: true,
      priority: 20,
      name: "AI & Dev Services",
      action: "gateway",
      gateway: "gw_main",
      proto: "all",
      geoip: [],
      geosite: ["openai", "github"],
      domain: ["openai.com", "claude.ai"],
      dst_ip: [],
      dst_ip6: [],
      dst_port: [],
      src_mac: [],
      src_ip: [],
      src_ip6: [],
    },
    {
      id: "direct_ports",
      enabled: false,
      priority: 30,
      name: "WireGuard High-Bandwidth UDP",
      action: "direct",
      gateway: "",
      proto: "udp",
      geoip: [],
      geosite: [],
      domain: [],
      dst_ip: [],
      dst_ip6: [],
      dst_port: ["51820"],
      src_mac: [],
      src_ip: [],
      src_ip6: [],
    },
  ],
  devices: [
    {
      id: "nas_direct",
      enabled: true,
      name: "Home-NAS",
      mac: "aa:bb:cc:dd:ee:01",
      ipv4: "192.168.1.100",
      ipv6: "",
      ipv6_suffix: "",
      comment: "Full direct WAN for PT/Backup; MAC covers IPv6 temporary addresses",
    },
    {
      id: "server_suffix",
      enabled: false,
      name: "Downstream Server",
      mac: "",
      ipv4: "192.168.1.200",
      ipv6: "",
      ipv6_suffix: "::1234:5678:9abc:def0",
      comment: "Matches lower 64 bits of IPv6 saddr across dynamic ISP prefixes",
    },
  ],
};

const MOCK_NEIGHBORS: NeighborDevice[] = [
  {
    mac: "aa:bb:cc:dd:ee:01",
    hostname: "Home-NAS",
    ipv4: ["192.168.1.100"],
    ipv6: ["240e:3b4:1234:5600::100", "fe80::a8bb:ccff:fedd:ee01"],
    ipv6_suffixes: ["::100"],
    iface: "br-lan",
    state: "REACHABLE",
  },
  {
    mac: "11:22:33:44:55:66",
    hostname: "iPhone-16-Pro",
    ipv4: ["192.168.1.50"],
    ipv6: ["240e:3b4:1234:5600:91a2:bc34:5566:7788", "fe80::1322:33ff:fe44:5566"],
    ipv6_suffixes: ["::91a2:bc34:5566:7788"],
    iface: "br-lan",
    state: "REACHABLE",
  },
  {
    mac: "7c:21:4a:90:1e:b4",
    hostname: "MacBook-Pro",
    ipv4: ["192.168.1.62"],
    ipv6: ["240e:3b4:1234:5600:4a11:f098:3c2d:110a"],
    ipv6_suffixes: ["::4a11:f098:3c2d:110a"],
    iface: "br-lan",
    state: "DELAY",
  },
  {
    mac: "00:e0:4c:68:12:34",
    hostname: "SideRouter-X86",
    ipv4: ["10.10.10.2"],
    ipv6: ["fe80::2e0:4cff:fe68:1234", "fd00:10:10::2"],
    ipv6_suffixes: ["::2"],
    iface: "lan4",
    state: "PERMANENT",
  },
  {
    mac: "dc:a6:32:44:89:10",
    hostname: "AppleTV-LivingRoom",
    ipv4: ["192.168.1.88"],
    ipv6: ["240e:3b4:1234:5600::88"],
    ipv6_suffixes: ["::88"],
    iface: "br-lan",
    state: "STALE",
  },
];

const MOCK_INTERFACES: NetworkInterfaceInfo[] = [
  { interface: "lan", device: "br-lan", l3_device: "br-lan" },
  { interface: "wan", device: "eth0", l3_device: "pppoe-wan" },
  { interface: "wan6", device: "eth0", l3_device: "pppoe-wan" },
  { interface: "bypass", device: "lan4", l3_device: "lan4" },
];

export function createMockClient(): OpenSplitClient {
  let config = clone(INITIAL_CONFIG);
  let directBytes = 18_420_910_520;
  let directPackets = 14_238_410;
  let gwBytes = 6_481_230_190;
  let gwPackets = 5_104_892;
  let lastGeoUpdated = Math.floor(Date.now() / 1000) - 5400;
  let geoUpdateState: GeoUpdateState = {
    running: false,
    ok: true,
    started_at: lastGeoUpdated - 4,
    finished_at: lastGeoUpdated,
    message: "GeoIP/GeoSite lists updated successfully",
    log_tail: [
      "[geo] Fetching geoip/cn.list from jsdelivr...",
      "[geo] Loaded 8512 IPv4 CIDRs and 2318 IPv6 CIDRs into geoip_cn",
      "[geo] Loaded 58420 domains into geosite_cn (dnsmasq nftset)",
    ],
  };
  const mockSyslog: string[] = [
    "Thu Jan  1 01:12:04 2027 daemon.info opensplit[4128]: OpenSplit v1.0.0 started (stack=ppe-nss, default_policy=gw_main)",
    "Thu Jan  1 01:12:04 2027 daemon.info opensplit[4128]: table inet opensplit loaded atomically (rules=2, bypass_devices=1)",
    "Thu Jan  1 01:12:05 2027 daemon.info opensplit[4128]: LAN IPv6 PD prefixes synced: 240e:3b4:1234:5600::/56",
    "Thu Jan  1 01:15:11 2027 daemon.info opensplit[4128]: gw_main IPv4=UP (0.7ms) IPv6=UP (1.2ms)",
    "Thu Jan  1 01:17:19 2027 daemon.warn opensplit[4128]: gw_backup IPv6 probe failed (3/3); failing over IPv6 -> direct",
    "Thu Jan  1 01:28:40 2027 daemon.info opensplit[4128]: PPE/NSS health check passed (hw_offload_flows=152, wifi_nss=active)",
  ];

  return {
    isMock: true,

    async getStatus(): Promise<StatusResponse> {
      directBytes += Math.floor(Math.random() * 650_000) + 120_000;
      directPackets += Math.floor(Math.random() * 520) + 90;
      gwBytes += Math.floor(Math.random() * 240_000) + 45_000;
      gwPackets += Math.floor(Math.random() * 210) + 35;

      const now = Math.floor(Date.now() / 1000);
      const gatewaysMap: Record<string, GatewayRuntimeStatus> = {};

      config.gateways.forEach((gw, idx) => {
        const isBackupDegraded = gw.id === "gw_backup" && gw.enabled;
        const isAutoV6 = gw.ipv6.trim().toLowerCase() === "auto";
        const resolvedV6 = isAutoV6 ? "fe80::2e0:4cff:fe68:5678" : gw.ipv6;
        gatewaysMap[gw.id] = {
          name: gw.name || gw.id,
          enabled: gw.enabled,
          status: !gw.enabled
            ? "disabled"
            : isBackupDegraded
              ? "degraded"
              : "up",
          ipv4: gw.ipv4,
          ipv6: resolvedV6,
          ipv6_auto: isAutoV6,
          iface: gw.iface || "br-lan",
          topology:
            gw.topology === "auto"
              ? config.global.lan_ifaces.includes(gw.iface)
                ? "single-arm"
                : "dedicated"
              : gw.topology,
          rt_table: gw.rt_table || String(201 + idx),
          fwmark: gw.fwmark || `0x000${idx + 1}0000`,
          fallback_gateway: gw.fallback_gateway,
          v4: {
            configured: Boolean(gw.ipv4),
            status: gw.enabled ? "up" : "unknown",
            latency_ms: gw.enabled ? Number((0.6 + idx * 0.8 + Math.random() * 0.4).toFixed(1)) : null,
            consecutive_fails: 0,
            consecutive_ok: 42,
            failover_count: 0,
            last_change: now - 14_400,
          },
          v6: {
            configured: Boolean(gw.ipv6),
            status: !gw.enabled ? "unknown" : isBackupDegraded ? "down" : "up",
            latency_ms:
              gw.enabled && !isBackupDegraded
                ? Number((0.9 + Math.random() * 0.5).toFixed(1))
                : null,
            consecutive_fails: isBackupDegraded ? 3 : 0,
            consecutive_ok: isBackupDegraded ? 0 : 42,
            failover_count: isBackupDegraded ? 1 : 0,
            last_change: isBackupDegraded ? now - 920 : now - 14_400,
          },
        };
      });

      return {
        schema_version: 1,
        running: config.global.enabled,
        enabled: config.global.enabled,
        pid: config.global.enabled ? 4128 : 0,
        started_at: now - 86_420,
        updated_at: now,
        default_policy: config.global.default_policy,
        active_default_policy: config.global.default_policy,
        mark_mask: config.global.mark_mask,
        direct_mark: config.global.direct_mark,
        nss: {
          configured_mode: config.global.nss_mode,
          detected_stack:
            config.global.nss_mode === "off"
              ? "off"
              : config.global.nss_mode === "auto"
                ? "ppe-nss"
                : config.global.nss_mode,
          status: "ok",
          wifi_nss_active: config.global.nss_mode !== "off",
          hw_offload_flows: 148 + Math.floor(Math.random() * 14),
        },
        geo: {
          mirror: config.global.geo_mirror,
          last_updated: lastGeoUpdated,
          dnsmasq_nftset_supported: true,
          sets: {
            geoip_cn: { v4_count: 8512, v6_count: 2318 },
            geosite_cn: { domain_count: 58420 },
            geosite_openai: { domain_count: 42 },
            geosite_github: { domain_count: 89 },
          },
        },
        dns: {
          enabled: config.global.dns_split,
          default_mode:
            config.global.default_policy === "direct" ? "direct" : "gateway",
          default_server:
            config.global.default_policy === "direct"
              ? config.global.direct_dns[0] || "223.5.5.5"
              : "10.10.10.2#53",
        },
        lan_ipv6_prefixes: ["240e:3b4:1234:5600::/56", "fd12:3456:789a::/64"],
        gateways: gatewaysMap,
        stats: {
          direct_bytes: directBytes,
          direct_packets: directPackets,
          gateway_bytes: { gw_main: gwBytes },
          gateway_packets: { gw_main: gwPackets },
          rules_count: config.rules.filter((r) => r.enabled).length,
          bypass_devices_count: config.devices.filter((d) => d.enabled).length,
        },
      };
    },

    async getNssCheck(): Promise<NssCheckResponse> {
      const stack =
        config.global.nss_mode === "off"
          ? "off"
          : config.global.nss_mode === "auto"
            ? "ppe-nss"
            : config.global.nss_mode;

      return {
        configured_mode: config.global.nss_mode,
        detected_stack: stack,
        status: "ok",
        wifi_nss_active: stack !== "off",
        hw_offload_flows: 152,
        summary: { ok: 6, info: 1, warn: 0, error: 0 },
        checks: [
          {
            id: "fw4_flow_offloading",
            level: "ok",
            message:
              "fw4 flow_offloading=1 & flow_offloading_hw=1 verified for openwrt-ppe-nss",
          },
          {
            id: "wifi_nss_ppe",
            level: "ok",
            message:
              "Wi-Fi NSS offload active (ath11k nss_offload=1, nss boot=1, hw_offload_flows=152)",
          },
          {
            id: "bridge_nf_call",
            level: "ok",
            message:
              "net.bridge.bridge-nf-call-iptables=0 and ip6tables=0 (PPE/NSS safe)",
          },
          {
            id: "table_isolation",
            level: "ok",
            message:
              "table inet opensplit isolated from table inet fw4 and flowtable ft",
          },
          {
            id: "conntrack_tool",
            level: "ok",
            message:
              "conntrack CLI available for targeted fwmark teardown on failover",
          },
          {
            id: "nat66_guard",
            level: "ok",
            message:
              "No IPv6 NAT66 masquerading rules detected on primary WAN6",
          },
          {
            id: "topology_audit",
            level: "info",
            message:
              "gw_main uses dedicated egress interface lan4 (zero triangle routing)",
          },
        ],
      };
    },

    async updateGeo(_force = true, asyncMode = true): Promise<ActionResponse> {
      const started = Math.floor(Date.now() / 1000);
      if (asyncMode) {
        geoUpdateState = {
          running: true,
          ok: true,
          started_at: started,
          finished_at: 0,
          message: `Updating GeoIP/GeoSite lists from ${config.global.geo_mirror}...`,
          log_tail: [`[geo] Starting update from ${config.global.geo_mirror}...`],
        };
        window.setTimeout(() => {
          const fin = Math.floor(Date.now() / 1000);
          lastGeoUpdated = fin;
          geoUpdateState = {
            running: false,
            ok: true,
            started_at: started,
            finished_at: fin,
            message: `GeoIP/GeoSite lists synced from ${config.global.geo_mirror}`,
            log_tail: [
              `[geo] Synced geoip_cn (8512 v4 / 2318 v6) from ${config.global.geo_mirror}`,
              "[geo] Synced geosite_cn (58420 domains), geosite_openai (42), geosite_github (89)",
              "[geo] Reloaded dnsmasq nftset & nftables sets cleanly",
            ],
          };
          mockSyslog.push(
            `${new Date().toUTCString()} daemon.info opensplit[4128]: GeoIP/GeoSite lists synced from ${config.global.geo_mirror}`,
          );
        }, 1200);
        return {
          ok: true,
          running: true,
          message: "GeoIP/GeoSite update started in background",
        };
      }
      lastGeoUpdated = started;
      return {
        ok: true,
        running: false,
        message: "GeoIP/GeoSite database synced from " + config.global.geo_mirror,
      };
    },

    async testRoute(req: RouteTestRequest): Promise<RouteTestResponse> {
      const target = req.target.trim();
      if (!target) {
        return { ok: false, error: "Target is required." };
      }
      const lower = target.toLowerCase();
      const srcMac = (req.src_mac || "").trim().toLowerCase();
      const srcIp = (req.src_ip || "").trim();

      const matchedDevice = config.devices.find(
        (d) =>
          d.enabled &&
          ((srcMac && d.mac.toLowerCase() === srcMac) ||
            (srcIp && d.ipv4 === srcIp)),
      );
      if (matchedDevice) {
        return {
          ok: true,
          target,
          resolved_ip: lower.includes(":") ? target : "8.8.8.8",
          family: lower.includes(":") ? "ipv6" : "ipv4",
          matched_stage: "bypass_device",
          matched_rule: matchedDevice.name || matchedDevice.id,
          configured_action: "direct",
          effective_action: "direct",
          failover_active: false,
          fwmark: config.global.direct_mark,
          rt_table: "main",
          kernel_route: "default dev pppoe-wan proto static metric 0",
          dns_upstream: config.global.dns_split
            ? config.global.direct_dns[0] || "223.5.5.5#53"
            : undefined,
        };
      }

      const isCn =
        lower === "223.5.5.5" ||
        lower === "119.29.29.29" ||
        lower.endsWith(".cn") ||
        lower.includes("baidu") ||
        lower.includes("qq.com") ||
        lower.includes("taobao");

      if (isCn) {
        return {
          ok: true,
          target,
          resolved_ip: /^\d+\./.test(lower) ? lower : "223.5.5.5",
          family: "ipv4",
          matched_stage: "rule",
          matched_rule: "cn_direct (geoip:cn / geosite:cn)",
          configured_action: "direct",
          effective_action: "direct",
          failover_active: false,
          fwmark: config.global.direct_mark,
          rt_table: "main",
          kernel_route: "default dev pppoe-wan proto static metric 0",
          dns_upstream: config.global.dns_split
            ? `${config.global.direct_dns[0] || "223.5.5.5"}#53 (direct WAN)`
            : undefined,
        };
      }

      const isV6 = lower.includes(":");
      const defGw =
        config.gateways.find((g) => g.id === config.global.default_policy) ||
        config.gateways[0];
      const useDirect = config.global.default_policy === "direct" || !defGw;

      return {
        ok: true,
        target,
        resolved_ip: isV6
          ? target
          : /^\d+\./.test(lower)
            ? target
            : "104.18.32.47",
        family: isV6 ? "ipv6" : "ipv4",
        matched_stage: lower.includes("openai") || lower.includes("claude")
          ? "rule"
          : "default_policy",
        matched_rule:
          lower.includes("openai") || lower.includes("claude")
            ? "overseas_proxy (domain)"
            : `default_policy (${config.global.default_policy})`,
        configured_action: useDirect ? "direct" : "gateway",
        configured_gateway: useDirect ? undefined : defGw.id,
        effective_action: useDirect ? "direct" : "gateway",
        effective_gateway: useDirect ? undefined : defGw.id,
        failover_active: false,
        fwmark: useDirect ? config.global.direct_mark : defGw.fwmark || "0x00010000",
        rt_table: useDirect ? "main" : defGw.rt_table || 201,
        kernel_route: useDirect
          ? "default dev pppoe-wan proto static metric 0"
          : isV6
            ? `default via ${defGw.ipv6 === "auto" ? "fe80::2e0:4cff:fe68:1234" : defGw.ipv6} dev ${defGw.iface || "lan4"} table ${defGw.rt_table || 201}`
            : `default via ${defGw.ipv4} dev ${defGw.iface || "lan4"} table ${defGw.rt_table || 201}`,
        dns_upstream: config.global.dns_split
          ? useDirect
            ? `${config.global.direct_dns[0] || "223.5.5.5"}#53 (direct WAN)`
            : `${defGw.dns_server || `${defGw.ipv4}#53`} (${defGw.id})`
          : undefined,
      };
    },

    async resolveGatewayV6(ipv4: string): Promise<ResolveGatewayV6Response> {
      const match = MOCK_NEIGHBORS.find((n) => n.ipv4.includes(ipv4.trim()));
      if (match && match.ipv6.length > 0) {
        const ll = match.ipv6.find((x) => x.startsWith("fe80:"));
        const best = ll || match.ipv6[0];
        return {
          ok: true,
          ipv6: best,
          scope: best.startsWith("fe80:")
            ? "link-local"
            : best.startsWith("fd") || best.startsWith("fc")
              ? "ula"
              : "global",
          iface: match.iface,
          mac: match.mac,
          candidates: match.ipv6,
        };
      }
      return {
        ok: false,
        error: `No IPv6 neighbor found for ${ipv4}`,
      };
    },

    async listNeighbors(): Promise<NeighborDevice[]> {
      return clone(MOCK_NEIGHBORS);
    },

    async getLogs(lines = 150, source: LogSource = "all"): Promise<LogsResponse> {
      const geoLines = geoUpdateState.log_tail || [];
      const combined =
        source === "syslog"
          ? [...mockSyslog]
          : source === "geo"
            ? [...geoLines]
            : [...mockSyslog, ...geoLines.map((l) => `[geo-update] ${l}`)];
      return {
        ok: true,
        source,
        lines: combined.slice(-Math.max(1, Math.min(500, lines))),
        geo_update: clone(geoUpdateState),
      };
    },

    async reload(): Promise<ActionResponse> {
      return { ok: true, message: "OpenSplit reloaded." };
    },

    async listNetworkInterfaces(): Promise<NetworkInterfaceInfo[]> {
      return clone(MOCK_INTERFACES);
    },

    async loadConfig(): Promise<OpenSplitConfig> {
      return clone(config);
    },

    async saveConfig(nextConfig: OpenSplitConfig, apply: boolean): Promise<ActionResponse> {
      config = clone(nextConfig);
      return {
        ok: true,
        message: apply ? "Configuration saved and applied." : "Configuration saved.",
      };
    },
  };
}
