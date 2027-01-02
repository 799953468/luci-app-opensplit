import type {
  GatewayConfig,
  OpenSplitConfig,
  StatusResponse,
} from "../types/opensplit";
import { validateGlobalConfig } from "../pages/GeneralPage";

export interface LintIssue {
  level: "error" | "warning";
  page: "general" | "gateways" | "rules" | "devices";
  message: string;
}

export function lintOpenSplitConfig(
  cfg: OpenSplitConfig,
  status: StatusResponse,
  t: (key: string, ...args: Array<string | number>) => string,
): LintIssue[] {
  const issues: LintIssue[] = [];

  // 1. Global field validation errors
  const globalErrs = validateGlobalConfig(cfg.global, t);
  for (const msg of Object.values(globalErrs)) {
    issues.push({ level: "error", page: "general", message: msg });
  }

  const gwById: Record<string, GatewayConfig> = {};
  for (const gw of cfg.gateways) {
    gwById[gw.id] = gw;
  }
  const enabledGateways = cfg.gateways.filter((g) => g.enabled);

  // 2. Default policy check
  if (cfg.global.default_policy !== "direct") {
    const defGw = gwById[cfg.global.default_policy];
    if (!defGw) {
      issues.push({
        level: "error",
        page: "general",
        message: t(
          'Default Policy references unknown gateway "%s".',
          cfg.global.default_policy,
        ),
      });
    } else if (!defGw.enabled) {
      issues.push({
        level: "warning",
        page: "general",
        message: t(
          'Default Policy targets disabled gateway "%s"; traffic will fall back to Direct WAN.',
          defGw.name || defGw.id,
        ),
      });
    }
  }

  if (cfg.global.enabled && enabledGateways.length === 0) {
    issues.push({
      level: "warning",
      page: "gateways",
      message: t(
        "OpenSplit is enabled, but no bypass gateways are currently enabled.",
      ),
    });
  }

  // 3. Gateway topology & dual-stack checks
  const hasLanIpv6Pd = (status.lan_ipv6_prefixes || []).length > 0;
  for (const gw of enabledGateways) {
    const effectiveSingleArm =
      gw.topology === "single-arm" ||
      (gw.topology === "auto" &&
        cfg.global.lan_ifaces.includes(gw.iface.trim()));
    if (effectiveSingleArm && !gw.mac.trim()) {
      issues.push({
        level: "warning",
        page: "gateways",
        message: t(
          'Single-arm gateway "%s" has no MAC address set; anti-loop protection relies on neighbor auto-resolution.',
          gw.name || gw.id,
        ),
      });
    }
    if (hasLanIpv6Pd && gw.ipv4.trim() && !gw.ipv6.trim()) {
      issues.push({
        level: "warning",
        page: "gateways",
        message: t(
          'LAN has active IPv6 PD prefixes, but gateway "%s" has no IPv6 Next-Hop configured (set "auto" to cover IPv6).',
          gw.name || gw.id,
        ),
      });
    }
  }

  // 4. Rules pointing to missing/disabled gateways
  for (const rule of cfg.rules) {
    if (!rule.enabled || rule.action !== "gateway") continue;
    const gw = gwById[rule.gateway];
    if (!gw) {
      issues.push({
        level: "error",
        page: "rules",
        message: t(
          'Rule "%s" references unknown gateway "%s".',
          rule.name || rule.id,
          rule.gateway || "-",
        ),
      });
    } else if (!gw.enabled) {
      issues.push({
        level: "warning",
        page: "rules",
        message: t(
          'Rule "%s" targets disabled gateway "%s" and will be skipped.',
          rule.name || rule.id,
          gw.name || gw.id,
        ),
      });
    }
  }

  // 5. Device policies pointing to missing/disabled gateways
  for (const dev of cfg.devices) {
    if (!dev.enabled || dev.action !== "gateway") continue;
    const gw = gwById[dev.gateway];
    if (!gw) {
      issues.push({
        level: "error",
        page: "devices",
        message: t(
          'Device "%s" references unknown gateway "%s".',
          dev.name || dev.mac || dev.id,
          dev.gateway || "-",
        ),
      });
    } else if (!gw.enabled) {
      issues.push({
        level: "warning",
        page: "devices",
        message: t(
          'Device "%s" targets disabled gateway "%s" and will be skipped.',
          dev.name || dev.mac || dev.id,
          gw.name || gw.id,
        ),
      });
    }
  }

  return issues;
}

export interface ConfigExportEnvelope {
  format: "opensplit-config-v1";
  exported_at: string;
  config: OpenSplitConfig;
}

export function serializeExportConfig(cfg: OpenSplitConfig): string {
  const envelope: ConfigExportEnvelope = {
    format: "opensplit-config-v1",
    exported_at: new Date().toISOString(),
    config: {
      global: cfg.global,
      gateways: cfg.gateways.map(({ _originalId: _, ...rest }) => rest),
      rules: cfg.rules.map(({ _isNew: _, ...rest }) => rest),
      devices: cfg.devices.map(({ _isNew: _, ...rest }) => rest),
    },
  };
  return JSON.stringify(envelope, null, 2);
}

export function parseImportedConfig(
  rawJson: string,
): { ok: true; config: OpenSplitConfig } | { ok: false; error: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { ok: false, error: "Invalid JSON syntax." };
  }

  if (!parsed || typeof parsed !== "object") {
    return { ok: false, error: "Configuration root must be a JSON object." };
  }
  const obj = parsed as Record<string, unknown>;
  const candidate =
    obj.format === "opensplit-config-v1" &&
    obj.config &&
    typeof obj.config === "object"
      ? (obj.config as Record<string, unknown>)
      : obj;

  if (
    !candidate.global ||
    typeof candidate.global !== "object" ||
    !Array.isArray(candidate.gateways) ||
    !Array.isArray(candidate.rules) ||
    !Array.isArray(candidate.devices)
  ) {
    return {
      ok: false,
      error:
        "Missing required OpenSplit sections (global, gateways, rules, devices).",
    };
  }

  const g = candidate.global as Record<string, unknown>;
  const asStrList = (v: unknown, fallback: string[] = []) =>
    Array.isArray(v)
      ? v.map((x) => String(x).trim()).filter(Boolean)
      : fallback;

  const normalized: OpenSplitConfig = {
    global: {
      enabled: Boolean(g.enabled),
      lan_ifaces: asStrList(g.lan_ifaces, ["br-lan"]),
      wan_ifaces: asStrList(g.wan_ifaces, ["wan"]),
      wan6_ifaces: asStrList(g.wan6_ifaces, ["wan6"]),
      default_policy: String(g.default_policy || "direct"),
      dns_split: g.dns_split === undefined ? true : Boolean(g.dns_split),
      direct_dns: asStrList(g.direct_dns),
      geo_dir: String(g.geo_dir || "/etc/opensplit/geo"),
      geo_mirror: (["jsdelivr", "github", "ghproxy", "custom"].includes(
        String(g.geo_mirror),
      )
        ? String(g.geo_mirror)
        : "jsdelivr") as OpenSplitConfig["global"]["geo_mirror"],
      geo_custom_base_url: String(g.geo_custom_base_url || ""),
      auto_update: g.auto_update === undefined ? true : Boolean(g.auto_update),
      auto_update_cron: String(g.auto_update_cron || "30 4 * * 1"),
      geosite_timeout: String(g.geosite_timeout || "6h"),
      dnsmasq_conf_dir: String(g.dnsmasq_conf_dir || "auto"),
      nss_mode: (["auto", "ppe-nss", "nss-ecm", "generic", "off"].includes(
        String(g.nss_mode),
      )
        ? String(g.nss_mode)
        : "auto") as OpenSplitConfig["global"]["nss_mode"],
      defunct_on_failover:
        g.defunct_on_failover === undefined
          ? true
          : Boolean(g.defunct_on_failover),
      defunct_on_failback: Boolean(g.defunct_on_failback),
      mark_mask: String(g.mark_mask || "0x00ff0000"),
      direct_mark: String(g.direct_mark || "0x00fe0000"),
      log_level: (["error", "warn", "info", "debug"].includes(
        String(g.log_level),
      )
        ? String(g.log_level)
        : "info") as OpenSplitConfig["global"]["log_level"],
    },
    gateways: (candidate.gateways as Array<Record<string, unknown>>).map(
      (gw, idx) => ({
        id: String(gw.id || `gw_${idx + 1}`),
        enabled: gw.enabled === undefined ? true : Boolean(gw.enabled),
        name: String(gw.name || ""),
        ipv4: String(gw.ipv4 || ""),
        ipv6: String(gw.ipv6 || ""),
        iface: String(gw.iface || ""),
        mac: String(gw.mac || ""),
        topology: (["auto", "dedicated", "single-arm"].includes(
          String(gw.topology),
        )
          ? String(gw.topology)
          : "auto") as GatewayConfig["topology"],
        dns_server: String(gw.dns_server || ""),
        priority: Number(gw.priority) || (idx + 1) * 100,
        rt_table: String(gw.rt_table || ""),
        fwmark: String(gw.fwmark || ""),
        fallback_gateway: String(gw.fallback_gateway || "direct"),
        ipv6_failover_independent:
          gw.ipv6_failover_independent === undefined
            ? true
            : Boolean(gw.ipv6_failover_independent),
        check_type: (["tcp", "icmp", "dns", "http", "none"].includes(
          String(gw.check_type),
        )
          ? String(gw.check_type)
          : "tcp") as GatewayConfig["check_type"],
        check_target_v4: String(gw.check_target_v4 || ""),
        check_target_v6: String(gw.check_target_v6 || ""),
        check_interval: Number(gw.check_interval) || 10,
        check_timeout: Number(gw.check_timeout) || 3,
        fail_threshold: Number(gw.fail_threshold) || 3,
        recover_threshold: Number(gw.recover_threshold) || 2,
      }),
    ),
    rules: (candidate.rules as Array<Record<string, unknown>>).map((r, idx) => ({
      id: `imp_rule_${idx}_${Date.now()}`,
      _isNew: true,
      enabled: r.enabled === undefined ? true : Boolean(r.enabled),
      priority: Number(r.priority) || (idx + 1) * 10,
      name: String(r.name || ""),
      action: String(r.action) === "direct" ? "direct" : "gateway",
      gateway: String(r.gateway || ""),
      proto: (["all", "tcp", "udp", "tcpudp", "icmp"].includes(String(r.proto))
        ? String(r.proto)
        : "all") as OpenSplitConfig["rules"][number]["proto"],
      geoip: asStrList(r.geoip),
      geosite: asStrList(r.geosite),
      domain: asStrList(r.domain),
      dst_ip: asStrList(r.dst_ip),
      dst_ip6: asStrList(r.dst_ip6),
      dst_port: asStrList(r.dst_port),
      src_mac: asStrList(r.src_mac),
      src_ip: asStrList(r.src_ip),
      src_ip6: asStrList(r.src_ip6),
    })),
    devices: (candidate.devices as Array<Record<string, unknown>>).map(
      (d, idx) => ({
        id: `imp_dev_${idx}_${Date.now()}`,
        _isNew: true,
        enabled: d.enabled === undefined ? true : Boolean(d.enabled),
        name: String(d.name || ""),
        action: String(d.action) === "gateway" ? "gateway" : "direct",
        gateway: String(d.gateway || ""),
        mac: String(d.mac || ""),
        ipv4: String(d.ipv4 || ""),
        ipv6: String(d.ipv6 || ""),
        ipv6_suffix: String(d.ipv6_suffix || ""),
        comment: String(d.comment || ""),
      }),
    ),
  };

  return { ok: true, config: normalized };
}

export type ScenarioPresetId = "cn_direct" | "selective_proxy" | "dual_ha";

export function applyScenarioPreset(
  current: OpenSplitConfig,
  preset: ScenarioPresetId,
): OpenSplitConfig {
  const primaryGw = current.gateways[0] || {
    id: "gw_main",
    enabled: true,
    name: "Main Bypass Gateway",
    ipv4: "10.10.10.2",
    ipv6: "auto",
    iface: "lan4",
    mac: "",
    topology: "auto" as const,
    dns_server: "",
    priority: 100,
    rt_table: "201",
    fwmark: "0x00010000",
    fallback_gateway: "direct",
    ipv6_failover_independent: true,
    check_type: "tcp" as const,
    check_target_v4: "",
    check_target_v6: "",
    check_interval: 10,
    check_timeout: 3,
    fail_threshold: 3,
    recover_threshold: 2,
  };
  const primaryId = primaryGw.id;

  if (preset === "cn_direct") {
    return {
      ...current,
      global: {
        ...current.global,
        default_policy: primaryId,
        dns_split: true,
      },
      gateways:
        current.gateways.length > 0 ? current.gateways : [{ ...primaryGw }],
      rules: [
        {
          id: `tpl_cn_${Date.now()}`,
          _isNew: true,
          enabled: true,
          priority: 10,
          name: "China Direct",
          action: "direct",
          gateway: "",
          proto: "all",
          geoip: ["cn", "private"],
          geosite: ["cn"],
          domain: [],
          dst_ip: [],
          dst_ip6: [],
          dst_port: [],
          src_mac: [],
          src_ip: [],
          src_ip6: [],
        },
      ],
    };
  }

  if (preset === "selective_proxy") {
    return {
      ...current,
      global: {
        ...current.global,
        default_policy: "direct",
        dns_split: true,
      },
      gateways:
        current.gateways.length > 0 ? current.gateways : [{ ...primaryGw }],
      rules: [
        {
          id: `tpl_proxy_${Date.now()}`,
          _isNew: true,
          enabled: true,
          priority: 10,
          name: "Overseas & AI Services",
          action: "gateway",
          gateway: primaryId,
          proto: "all",
          geoip: ["telegram"],
          geosite: ["geolocation-!cn", "openai", "github", "google"],
          domain: ["openai.com", "claude.ai"],
          dst_ip: [],
          dst_ip6: [],
          dst_port: [],
          src_mac: [],
          src_ip: [],
          src_ip6: [],
        },
      ],
    };
  }

  // dual_ha
  const backupGw: GatewayConfig = current.gateways[1] || {
    id: "gw_backup",
    enabled: true,
    name: "Backup Bypass Gateway",
    ipv4: "192.168.1.3",
    ipv6: "auto",
    iface: "br-lan",
    mac: "",
    topology: "single-arm",
    dns_server: "",
    priority: 200,
    rt_table: "202",
    fwmark: "0x00020000",
    fallback_gateway: "direct",
    ipv6_failover_independent: true,
    check_type: "icmp",
    check_target_v4: "",
    check_target_v6: "",
    check_interval: 10,
    check_timeout: 3,
    fail_threshold: 3,
    recover_threshold: 2,
  };
  const updatedPrimary: GatewayConfig = {
    ...primaryGw,
    enabled: true,
    fallback_gateway: backupGw.id,
    ipv6_failover_independent: true,
  };
  const updatedBackup: GatewayConfig = {
    ...backupGw,
    enabled: true,
    fallback_gateway: "direct",
    ipv6_failover_independent: true,
  };
  return {
    ...current,
    global: {
      ...current.global,
      default_policy: primaryId,
      dns_split: true,
      defunct_on_failover: true,
    },
    gateways: [
      updatedPrimary,
      updatedBackup,
      ...current.gateways.slice(2),
    ],
    rules: [
      {
        id: `tpl_ha_cn_${Date.now()}`,
        _isNew: true,
        enabled: true,
        priority: 10,
        name: "China Direct",
        action: "direct",
        gateway: "",
        proto: "all",
        geoip: ["cn", "private"],
        geosite: ["cn"],
        domain: [],
        dst_ip: [],
        dst_ip6: [],
        dst_port: [],
        src_mac: [],
        src_ip: [],
        src_ip6: [],
      },
    ],
  };
}
