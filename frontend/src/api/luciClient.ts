import type {
  ActionResponse,
  BypassDeviceConfig,
  FlowsRequest,
  FlowsResponse,
  GatewayConfig,
  GlobalConfig,
  LogSource,
  LogsResponse,
  LuciBridge,
  NeighborDevice,
  NetworkInterfaceInfo,
  NssCheckResponse,
  OpenSplitClient,
  OpenSplitConfig,
  ResolveGatewayV6Response,
  RouteTestRequest,
  RouteTestResponse,
  RuleConfig,
  StatusResponse,
  TelemetryResponse,
} from "../types/opensplit";

function asString(val: unknown, fallback = ""): string {
  if (val === undefined || val === null) return fallback;
  return String(val);
}

function asBool(val: unknown, fallback: boolean): boolean {
  if (val === undefined || val === null || val === "") return fallback;
  return String(val) === "1" || val === true;
}

function asNumber(val: unknown, fallback: number): number {
  if (val === undefined || val === null || val === "") return fallback;
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
}

function asStringList(val: unknown): string[] {
  if (Array.isArray(val)) {
    return val.map((item) => String(item).trim()).filter(Boolean);
  }
  if (typeof val === "string" && val.trim()) {
    return [val.trim()];
  }
  return [];
}

function setOrUnset(
  uci: LuciBridge["uci"],
  sid: string,
  opt: string,
  val: string | string[] | number | undefined,
): void {
  if (Array.isArray(val)) {
    const cleaned = val.map((v) => v.trim()).filter(Boolean);
    if (cleaned.length === 0) {
      uci.unset("opensplit", sid, opt);
    } else {
      uci.set("opensplit", sid, opt, cleaned);
    }
    return;
  }
  const str = val === undefined || val === null ? "" : String(val).trim();
  if (!str) {
    uci.unset("opensplit", sid, opt);
  } else {
    uci.set("opensplit", sid, opt, str);
  }
}

export function createLuciClient(bridge: LuciBridge): OpenSplitClient {
  const { rpc, uci } = bridge;

  return {
    isMock: false,

    async getStatus(): Promise<StatusResponse> {
      try {
        return (await rpc.status()) || {};
      } catch {
        return {};
      }
    },

    async getNssCheck(): Promise<NssCheckResponse> {
      try {
        return (await rpc.nssCheck()) || {};
      } catch {
        return {};
      }
    },

    async updateGeo(force = true, asyncMode = true): Promise<ActionResponse> {
      return (await rpc.updateGeo(force, asyncMode)) || { ok: true };
    },

    async testRoute(req: RouteTestRequest): Promise<RouteTestResponse> {
      return (await rpc.testRoute(req)) || { ok: false, error: "Empty response" };
    },

    async resolveGatewayV6(
      ipv4: string,
      iface = "",
      mac = "",
    ): Promise<ResolveGatewayV6Response> {
      return (await rpc.resolveGatewayV6(ipv4, iface, mac)) || { ok: false };
    },

    async listNeighbors(): Promise<NeighborDevice[]> {
      try {
        const list = await rpc.listNeighbors();
        return Array.isArray(list) ? list : [];
      } catch {
        return [];
      }
    },

    async getLogs(lines = 150, source: LogSource = "all"): Promise<LogsResponse> {
      if (!rpc.logs) {
        return { ok: false, error: "Logs RPC method is unavailable." };
      }
      try {
        return (await rpc.logs(lines, source)) || { ok: true, lines: [] };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    },

    async getTelemetry(): Promise<TelemetryResponse> {
      if (!rpc.telemetry) {
        return { ok: true, rtt_history: {}, events: [] };
      }
      try {
        return (await rpc.telemetry()) || { ok: true, rtt_history: {}, events: [] };
      } catch {
        return { ok: true, rtt_history: {}, events: [] };
      }
    },

    async getFlows(req: FlowsRequest = {}): Promise<FlowsResponse> {
      if (!rpc.flows) {
        return { ok: false, error: "Flows RPC method is unavailable." };
      }
      try {
        return (await rpc.flows(req)) || { ok: true, flows: [] };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    },

    async reload(): Promise<ActionResponse> {
      return (await rpc.reload()) || { ok: true };
    },

    async listNetworkInterfaces(): Promise<NetworkInterfaceInfo[]> {
      try {
        const list = await rpc.networkDump();
        return Array.isArray(list) ? list : [];
      } catch {
        return [];
      }
    },

    async loadConfig(): Promise<OpenSplitConfig> {
      try {
        uci.unload("opensplit");
      } catch {
        // Ignore if not yet loaded
      }
      await uci.load("opensplit");

      const mainSec = (uci.sections("opensplit", "global")[0] || {}) as Record<
        string,
        unknown
      >;
      const mainSid = asString(mainSec[".name"], "main");
      const getMain = (opt: string) => uci.get("opensplit", mainSid, opt);

      const globalCfg: GlobalConfig = {
        enabled: asBool(getMain("enabled"), false),
        lan_ifaces: (() => {
          const list = asStringList(getMain("lan_ifaces"));
          return list.length > 0 ? list : ["br-lan"];
        })(),
        wan_ifaces: (() => {
          const list = asStringList(getMain("wan_ifaces"));
          return list.length > 0 ? list : ["wan"];
        })(),
        wan6_ifaces: (() => {
          const list = asStringList(getMain("wan6_ifaces"));
          return list.length > 0 ? list : ["wan6"];
        })(),
        default_policy: asString(getMain("default_policy"), "direct"),
        dns_split: asBool(getMain("dns_split"), true),
        direct_dns: asStringList(getMain("direct_dns")),
        geo_dir: asString(getMain("geo_dir"), "/etc/opensplit/geo"),
        geo_mirror: asString(
          getMain("geo_mirror"),
          "jsdelivr",
        ) as GlobalConfig["geo_mirror"],
        geo_custom_base_url: asString(getMain("geo_custom_base_url"), ""),
        auto_update: asBool(getMain("auto_update"), true),
        auto_update_cron: asString(getMain("auto_update_cron"), "30 4 * * 1"),
        geosite_timeout: asString(getMain("geosite_timeout"), "6h"),
        dnsmasq_conf_dir: asString(getMain("dnsmasq_conf_dir"), "auto"),
        nss_mode: asString(getMain("nss_mode"), "auto") as GlobalConfig["nss_mode"],
        defunct_on_failover: asBool(getMain("defunct_on_failover"), true),
        defunct_on_failback: asBool(getMain("defunct_on_failback"), false),
        mark_mask: asString(getMain("mark_mask"), "0x00ff0000"),
        direct_mark: asString(getMain("direct_mark"), "0x00fe0000"),
        log_level: asString(getMain("log_level"), "info") as GlobalConfig["log_level"],
      };

      const gateways: GatewayConfig[] = (
        uci.sections("opensplit", "gateway") || []
      ).map((sec) => {
        const id = asString(sec[".name"]);
        return {
          id,
          _originalId: id,
          enabled: asBool(sec.enabled, true),
          name: asString(sec.name),
          ipv4: asString(sec.ipv4),
          ipv6: asString(sec.ipv6),
          iface: asString(sec.iface),
          mac: asString(sec.mac),
          topology: asString(sec.topology, "auto") as GatewayConfig["topology"],
          dns_server: asString(sec.dns_server),
          priority: asNumber(sec.priority, 100),
          rt_table: asString(sec.rt_table),
          fwmark: asString(sec.fwmark),
          fallback_gateway: asString(sec.fallback_gateway, "direct"),
          ipv6_failover_independent: asBool(sec.ipv6_failover_independent, true),
          check_type: asString(sec.check_type, "tcp") as GatewayConfig["check_type"],
          check_target_v4: asString(sec.check_target_v4),
          check_target_v6: asString(sec.check_target_v6),
          check_interval: asNumber(sec.check_interval, 10),
          check_timeout: asNumber(sec.check_timeout, 3),
          fail_threshold: asNumber(sec.fail_threshold, 3),
          recover_threshold: asNumber(sec.recover_threshold, 2),
        };
      });

      const rules: RuleConfig[] = (uci.sections("opensplit", "rule") || []).map(
        (sec) => ({
          id: asString(sec[".name"]),
          enabled: asBool(sec.enabled, true),
          priority: asNumber(sec.priority, 100),
          name: asString(sec.name),
          action: asString(sec.action, "gateway") as RuleConfig["action"],
          gateway: asString(sec.gateway),
          proto: asString(sec.proto, "all") as RuleConfig["proto"],
          geoip: asStringList(sec.geoip),
          geosite: asStringList(sec.geosite),
          domain: asStringList(sec.domain),
          dst_ip: asStringList(sec.dst_ip),
          dst_ip6: asStringList(sec.dst_ip6),
          dst_port: asStringList(sec.dst_port),
          src_mac: asStringList(sec.src_mac),
          src_ip: asStringList(sec.src_ip),
          src_ip6: asStringList(sec.src_ip6),
        }),
      );

      const devices: BypassDeviceConfig[] = (
        uci.sections("opensplit", "bypass_device") || []
      ).map((sec) => ({
        id: asString(sec[".name"]),
        enabled: asBool(sec.enabled, true),
        name: asString(sec.name),
        action: asString(sec.action, "direct") === "gateway" ? "gateway" : "direct",
        gateway: asString(sec.gateway),
        mac: asString(sec.mac),
        ipv4: asString(sec.ipv4),
        ipv6: asString(sec.ipv6),
        ipv6_suffix: asString(sec.ipv6_suffix),
        comment: asString(sec.comment),
      }));

      return { global: globalCfg, gateways, rules, devices };
    },

    async saveConfig(config: OpenSplitConfig, apply: boolean): Promise<ActionResponse> {
      await uci.load("opensplit");

      // 1. Global section ('main')
      const existingGlobal = uci.sections("opensplit", "global");
      const mainSid =
        existingGlobal.length > 0
          ? asString(existingGlobal[0][".name"], "main")
          : uci.add("opensplit", "global", "main");

      const g = config.global;
      uci.set("opensplit", mainSid, "enabled", g.enabled ? "1" : "0");
      setOrUnset(uci, mainSid, "lan_ifaces", g.lan_ifaces);
      setOrUnset(uci, mainSid, "wan_ifaces", g.wan_ifaces);
      setOrUnset(uci, mainSid, "wan6_ifaces", g.wan6_ifaces);
      uci.set("opensplit", mainSid, "default_policy", g.default_policy || "direct");
      uci.set("opensplit", mainSid, "dns_split", g.dns_split ? "1" : "0");
      setOrUnset(uci, mainSid, "direct_dns", g.direct_dns);
      setOrUnset(
        uci,
        mainSid,
        "geo_dir",
        g.geo_dir.trim() || "/etc/opensplit/geo",
      );
      uci.set("opensplit", mainSid, "geo_mirror", g.geo_mirror);
      setOrUnset(
        uci,
        mainSid,
        "geo_custom_base_url",
        g.geo_mirror === "custom" ? g.geo_custom_base_url : "",
      );
      uci.set("opensplit", mainSid, "auto_update", g.auto_update ? "1" : "0");
      setOrUnset(uci, mainSid, "auto_update_cron", g.auto_update_cron);
      setOrUnset(uci, mainSid, "geosite_timeout", g.geosite_timeout);
      setOrUnset(uci, mainSid, "dnsmasq_conf_dir", g.dnsmasq_conf_dir);
      uci.set("opensplit", mainSid, "nss_mode", g.nss_mode);
      uci.set(
        "opensplit",
        mainSid,
        "defunct_on_failover",
        g.defunct_on_failover ? "1" : "0",
      );
      uci.set(
        "opensplit",
        mainSid,
        "defunct_on_failback",
        g.defunct_on_failback ? "1" : "0",
      );
      uci.set("opensplit", mainSid, "mark_mask", g.mark_mask || "0x00ff0000");
      uci.set("opensplit", mainSid, "direct_mark", g.direct_mark || "0x00fe0000");
      uci.set("opensplit", mainSid, "log_level", g.log_level || "info");

      // 2. Gateways (named sections)
      const existingGwIds = new Set(
        (uci.sections("opensplit", "gateway") || []).map((s) => asString(s[".name"])),
      );
      const nextGwIds = new Set(config.gateways.map((gw) => gw.id));
      for (const oldId of existingGwIds) {
        if (!nextGwIds.has(oldId)) {
          uci.remove("opensplit", oldId);
        }
      }
      for (const gw of config.gateways) {
        const sid = existingGwIds.has(gw.id)
          ? gw.id
          : uci.add("opensplit", "gateway", gw.id);
        uci.set("opensplit", sid, "enabled", gw.enabled ? "1" : "0");
        setOrUnset(uci, sid, "name", gw.name);
        setOrUnset(uci, sid, "ipv4", gw.ipv4);
        const v6 = gw.ipv6.trim();
        setOrUnset(uci, sid, "ipv6", v6.toLowerCase() === "auto" ? "auto" : v6);
        setOrUnset(uci, sid, "iface", gw.iface);
        setOrUnset(uci, sid, "mac", gw.mac);
        uci.set("opensplit", sid, "topology", gw.topology || "auto");
        const dnsSrv = gw.dns_server.trim();
        setOrUnset(
          uci,
          sid,
          "dns_server",
          dnsSrv.toLowerCase() === "auto" ? "" : dnsSrv,
        );
        uci.set("opensplit", sid, "priority", String(gw.priority));
        setOrUnset(uci, sid, "rt_table", gw.rt_table);
        setOrUnset(uci, sid, "fwmark", gw.fwmark);
        uci.set("opensplit", sid, "fallback_gateway", gw.fallback_gateway || "direct");
        uci.set(
          "opensplit",
          sid,
          "ipv6_failover_independent",
          gw.ipv6_failover_independent ? "1" : "0",
        );
        uci.set("opensplit", sid, "check_type", gw.check_type || "tcp");
        setOrUnset(uci, sid, "check_target_v4", gw.check_target_v4);
        setOrUnset(uci, sid, "check_target_v6", gw.check_target_v6);
        uci.set("opensplit", sid, "check_interval", String(gw.check_interval));
        uci.set("opensplit", sid, "check_timeout", String(gw.check_timeout));
        uci.set("opensplit", sid, "fail_threshold", String(gw.fail_threshold));
        uci.set("opensplit", sid, "recover_threshold", String(gw.recover_threshold));
      }

      // 3. Rules
      const existingRuleIds = new Set(
        (uci.sections("opensplit", "rule") || []).map((s) => asString(s[".name"])),
      );
      const retainedRuleIds = new Set(
        config.rules.filter((r) => !r._isNew).map((r) => r.id),
      );
      for (const oldId of existingRuleIds) {
        if (!retainedRuleIds.has(oldId)) {
          uci.remove("opensplit", oldId);
        }
      }
      for (const rule of config.rules) {
        const sid =
          !rule._isNew && existingRuleIds.has(rule.id)
            ? rule.id
            : uci.add("opensplit", "rule");
        uci.set("opensplit", sid, "enabled", rule.enabled ? "1" : "0");
        uci.set("opensplit", sid, "priority", String(rule.priority));
        setOrUnset(uci, sid, "name", rule.name);
        uci.set("opensplit", sid, "action", rule.action);
        setOrUnset(
          uci,
          sid,
          "gateway",
          rule.action === "gateway" ? rule.gateway : "",
        );
        uci.set("opensplit", sid, "proto", rule.proto || "all");
        setOrUnset(uci, sid, "geoip", rule.geoip);
        setOrUnset(uci, sid, "geosite", rule.geosite);
        setOrUnset(uci, sid, "domain", rule.domain);
        setOrUnset(uci, sid, "dst_ip", rule.dst_ip);
        setOrUnset(uci, sid, "dst_ip6", rule.dst_ip6);
        setOrUnset(uci, sid, "dst_port", rule.dst_port);
        setOrUnset(uci, sid, "src_mac", rule.src_mac);
        setOrUnset(uci, sid, "src_ip", rule.src_ip);
        setOrUnset(uci, sid, "src_ip6", rule.src_ip6);
      }

      // 4. Direct bypass devices
      const existingDevIds = new Set(
        (uci.sections("opensplit", "bypass_device") || []).map((s) =>
          asString(s[".name"]),
        ),
      );
      const retainedDevIds = new Set(
        config.devices.filter((d) => !d._isNew).map((d) => d.id),
      );
      for (const oldId of existingDevIds) {
        if (!retainedDevIds.has(oldId)) {
          uci.remove("opensplit", oldId);
        }
      }
      for (const dev of config.devices) {
        const sid =
          !dev._isNew && existingDevIds.has(dev.id)
            ? dev.id
            : uci.add("opensplit", "bypass_device");
        uci.set("opensplit", sid, "enabled", dev.enabled ? "1" : "0");
        setOrUnset(uci, sid, "name", dev.name);
        uci.set("opensplit", sid, "action", dev.action === "gateway" ? "gateway" : "direct");
        setOrUnset(
          uci,
          sid,
          "gateway",
          dev.action === "gateway" ? dev.gateway : "",
        );
        setOrUnset(uci, sid, "mac", dev.mac.toLowerCase());
        setOrUnset(uci, sid, "ipv4", dev.ipv4);
        setOrUnset(uci, sid, "ipv6", dev.ipv6);
        setOrUnset(uci, sid, "ipv6_suffix", dev.ipv6_suffix);
        setOrUnset(uci, sid, "comment", dev.comment);
      }

      await uci.save();
      if (apply) {
        await uci.apply();
        try {
          await rpc.reload();
        } catch {
          // uci.apply already triggers reload_config in OpenWrt
        }
      }
      bridge.notifyChanges?.();

      return {
        ok: true,
        message: apply ? "Configuration saved and applied." : "Configuration saved.",
      };
    },
  };
}
