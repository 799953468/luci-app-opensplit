import { describe, expect, it } from "vitest";
import {
  applyScenarioPreset,
  lintOpenSplitConfig,
  parseImportedConfig,
  serializeExportConfig,
} from "./configLint";
import {
  formatBytes,
  formatLatency,
  isLinkLocalV6,
  isValidCidr4,
  isValidCidr6,
  isValidDnsServer,
  isValidGeoDir,
  isValidIpv4,
  isValidIpv6,
  isValidMac,
  parseHex32,
  resolveEffectiveTarget,
  validateFwmark,
  validateGatewayId,
  validateIpv6Suffix,
  validatePortExpr,
  validateRtTable,
} from "./validators";

const identityT = (key: string, ...args: Array<string | number>) => {
  let i = 0;
  return key.replace(/%[sd]/g, () => String(args[i++] ?? ""));
};

describe("IP & CIDR & MAC validators", () => {
  it("validates IPv4 addresses strictly", () => {
    expect(isValidIpv4("10.10.10.2")).toBe(true);
    expect(isValidIpv4("0.0.0.0")).toBe(true);
    expect(isValidIpv4("255.255.255.255")).toBe(true);
    expect(isValidIpv4("192.168.01.1")).toBe(false);
    expect(isValidIpv4("256.1.1.1")).toBe(false);
    expect(isValidIpv4("10.0.0")).toBe(false);
    expect(isValidIpv4("")).toBe(false);
  });

  it("validates IPv6 addresses including compressed and link-local forms", () => {
    expect(isValidIpv6("fd00:10:10::2")).toBe(true);
    expect(isValidIpv6("fe80::2e0:4cff:fe68:1234")).toBe(true);
    expect(isValidIpv6("2408:820c:8f4a:1994:0:0:0:1")).toBe(true);
    expect(isValidIpv6("::1")).toBe(true);
    expect(isValidIpv6("fe80:::1")).toBe(false);
    expect(isValidIpv6("2001::1::2")).toBe(false);
    expect(isValidIpv6("1:2:3:4:5:6:7")).toBe(false);
    expect(isValidIpv6("1:2:3:4:5:6:7:8:9")).toBe(false);
    expect(isLinkLocalV6("fe80::1")).toBe(true);
    expect(isLinkLocalV6("FEBF::abcd")).toBe(true);
    expect(isLinkLocalV6("fd00::1")).toBe(false);
  });

  it("validates IPv4/IPv6 CIDRs and MAC addresses", () => {
    expect(isValidCidr4("1.1.1.0/24")).toBe(true);
    expect(isValidCidr4("192.168.1.100")).toBe(true);
    expect(isValidCidr4("1.1.1.0/33")).toBe(false);
    expect(isValidCidr6("2606:4700::/32")).toBe(true);
    expect(isValidCidr6("fd00::100")).toBe(true);
    expect(isValidCidr6("fd00::/129")).toBe(false);
    expect(isValidMac("aa:bb:cc:dd:ee:01")).toBe(true);
    expect(isValidMac("AA:BB:CC:DD:EE:FF")).toBe(true);
    expect(isValidMac("aa-bb-cc-dd-ee-ff")).toBe(false);
    expect(isValidMac("aa:bb:cc:dd:ee")).toBe(false);
  });
});

describe("DNS server & port & IPv6 suffix validators", () => {
  it("accepts IPv4/IPv6 DNS servers with optional ports and IPv6 zone IDs", () => {
    expect(isValidDnsServer("223.5.5.5")).toBe(true);
    expect(isValidDnsServer("10.10.10.2#1053")).toBe(true);
    expect(isValidDnsServer("10.10.10.2:5353")).toBe(true);
    expect(isValidDnsServer("[2400:3200::1]#53")).toBe(true);
    expect(isValidDnsServer("[fe80::1%lan4]#53")).toBe(true);
    expect(isValidDnsServer("223.5.5.5#0")).toBe(false);
    expect(isValidDnsServer("223.5.5.5#70000")).toBe(false);
    expect(isValidDnsServer("not-an-ip")).toBe(false);
  });

  it("validates persistent Geo storage directory paths strictly", () => {
    expect(isValidGeoDir("/etc/opensplit/geo")).toBe(true);
    expect(isValidGeoDir("/mnt/sda1/opensplit/geo/")).toBe(true);
    expect(isValidGeoDir("/tmp/opensplit/geo")).toBe(true);
    expect(isValidGeoDir("")).toBe(false);
    expect(isValidGeoDir("/")).toBe(false);
    expect(isValidGeoDir("///")).toBe(false);
    expect(isValidGeoDir("etc/opensplit/geo")).toBe(false);
    expect(isValidGeoDir("/etc/opensplit/../tmp")).toBe(false);
    expect(isValidGeoDir("/etc/opensplit/..")).toBe(false);
    expect(isValidGeoDir("/etc/open split/geo")).toBe(false);
    expect(isValidGeoDir("/etc/opensplit;rm")).toBe(false);
  });

  it("validates port expressions (single, list, range)", () => {
    expect(validatePortExpr("443")).toBeNull();
    expect(validatePortExpr("80, 443, 8000-8999")).toBeNull();
    expect(validatePortExpr("0")).not.toBeNull();
    expect(validatePortExpr("9000-8000")).not.toBeNull();
    expect(validatePortExpr("80,")).not.toBeNull();
    expect(validatePortExpr("https")).not.toBeNull();
  });

  it("validates lower 64-bit IPv6 interface-ID suffixes", () => {
    expect(validateIpv6Suffix("::1234:5678:9abc:def0")).toBeNull();
    expect(validateIpv6Suffix("::100")).toBeNull();
    expect(validateIpv6Suffix("1234::1")).not.toBeNull();
    expect(validateIpv6Suffix("::1:2:3:4:5")).not.toBeNull();
    expect(validateIpv6Suffix(":::1")).not.toBeNull();
    expect(validateIpv6Suffix("::1:")).not.toBeNull();
  });
});

describe("Gateway UCI invariants & formatters", () => {
  it("enforces gateway ID, routing table, and fwmark constraints", () => {
    expect(validateGatewayId("gw_main")).toBeNull();
    expect(validateGatewayId("direct")).not.toBeNull();
    expect(validateGatewayId("main")).not.toBeNull();
    expect(validateGatewayId("1gw")).not.toBeNull();
    expect(validateGatewayId("GW_UPPER")).not.toBeNull();

    expect(validateRtTable("201")).toBeNull();
    expect(validateRtTable("350")).toBeNull();
    expect(validateRtTable("254")).not.toBeNull();
    expect(validateRtTable("199")).not.toBeNull();
    expect(validateRtTable("260")).not.toBeNull();

    expect(parseHex32("0x00ff0000")).toBe(0x00ff0000);
    expect(parseHex32("00ff0000")).toBeNull();
    expect(validateFwmark("0x00010000", "0x00ff0000", "0x00fe0000")).toBeNull();
    expect(validateFwmark("0x00fe0000", "0x00ff0000", "0x00fe0000")?.key).toContain(
      "direct_mark",
    );
    expect(validateFwmark("0x00000001", "0x00ff0000", "0x00fe0000")?.key).toContain(
      "mark_mask",
    );
  });

  it("resolves failover chains and breaks cycles safely", () => {
    const map = {
      gw_a: { enabled: true, status: "down", fallback_gateway: "gw_b", name: "A" },
      gw_b: { enabled: true, status: "up", fallback_gateway: "direct", name: "B" },
      gw_c: { enabled: true, status: "down", fallback_gateway: "gw_d", name: "C" },
      gw_d: { enabled: true, status: "down", fallback_gateway: "gw_c", name: "D" },
    };
    expect(resolveEffectiveTarget("gw_a", map.gw_a, map, identityT)).toBe(
      "Failover -> B (gw_b)",
    );
    expect(resolveEffectiveTarget("gw_c", map.gw_c, map, identityT)).toBe(
      "Direct WAN (fallback cycle)",
    );
  });

  it("formats bytes and latency cleanly", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024 * 1024 * 2.5)).toBe("2.50 MiB");
    expect(formatLatency(0.74)).toBe("0.7 ms");
    expect(formatLatency(14.6)).toBe("15 ms");
    expect(formatLatency(null)).toBe("-");
  });
});

describe("Config lint, import/export, and scenario wizard", () => {
  const baseConfig = applyScenarioPreset(
    {
      global: {
        enabled: true,
        lan_ifaces: ["br-lan"],
        wan_ifaces: ["wan"],
        wan6_ifaces: ["wan6"],
        default_policy: "direct",
        dns_split: true,
        direct_dns: [],
        geo_dir: "/etc/opensplit/geo",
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
      gateways: [],
      rules: [],
      devices: [],
    },
    "cn_direct",
  );

  it("round-trips exported JSON configuration cleanly", () => {
    const exported = serializeExportConfig(baseConfig);
    const parsed = parseImportedConfig(exported);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.config.global.geo_dir).toBe("/etc/opensplit/geo");
      expect(parsed.config.gateways[0].id).toBe("gw_main");
      expect(parsed.config.rules[0].geoip).toContain("cn");
    }
    expect(parseImportedConfig("{bad json").ok).toBe(false);
    expect(parseImportedConfig('{"global":{}}').ok).toBe(false);
  });

  it("flags broken gateway references and missing IPv6 PD coverage", () => {
    const broken = {
      ...baseConfig,
      gateways: [{ ...baseConfig.gateways[0], ipv6: "" }],
      devices: [
        {
          id: "d1",
          enabled: true,
          name: "TV",
          action: "gateway" as const,
          gateway: "gw_missing",
          mac: "aa:bb:cc:dd:ee:01",
          ipv4: "",
          ipv6: "",
          ipv6_suffix: "",
          comment: "",
        },
      ],
    };
    const issues = lintOpenSplitConfig(
      broken,
      { lan_ipv6_prefixes: ["2408:820c::/56"] },
      identityT,
    );
    expect(issues.some((i) => i.level === "error" && i.page === "devices")).toBe(true);
    expect(issues.some((i) => i.level === "warning" && i.page === "gateways")).toBe(true);
  });

  it("builds dual_ha scenario with primary -> backup -> direct failover chain", () => {
    const ha = applyScenarioPreset(baseConfig, "dual_ha");
    expect(ha.gateways.length).toBeGreaterThanOrEqual(2);
    expect(ha.gateways[0].fallback_gateway).toBe(ha.gateways[1].id);
    expect(ha.gateways[1].fallback_gateway).toBe("direct");
  });
});
