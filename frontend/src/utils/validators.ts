import type { GatewayRuntimeStatus } from "../types/opensplit";

export function parseHex32(val: string | undefined | null): number | null {
  if (!val || !/^0x[0-9a-fA-F]{1,8}$/.test(val.trim())) {
    return null;
  }
  return parseInt(val.trim(), 16) >>> 0;
}

export function isLinkLocalV6(addr: string | undefined | null): boolean {
  return /^fe[89ab][0-9a-f]:/i.test((addr || "").trim());
}

export function isValidIpv4(addr: string | undefined | null): boolean {
  const s = (addr || "").trim();
  if (!/^[0-9]+(\.[0-9]+){3}$/.test(s)) {
    return false;
  }
  const parts = s.split(".");
  for (let i = 0; i < 4; i++) {
    if (parts[i].length > 1 && parts[i].startsWith("0")) {
      return false;
    }
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return false;
    }
  }
  return true;
}

export function isValidIpv6(addr: string | undefined | null): boolean {
  const s = (addr || "").trim();
  if (!s || /[^0-9a-fA-F:]/.test(s) || /:::/.test(s)) {
    return false;
  }
  const dcMatches = s.match(/::/g);
  if (dcMatches && dcMatches.length > 1) {
    return false;
  }
  if (!dcMatches) {
    const groups = s.split(":");
    if (groups.length !== 8) {
      return false;
    }
    return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
  }
  const idx = s.indexOf("::");
  const left = s.slice(0, idx);
  const right = s.slice(idx + 2);
  const gl = left ? left.split(":") : [];
  const gr = right ? right.split(":") : [];
  if (gl.length + gr.length >= 8) {
    return false;
  }
  return [...gl, ...gr].every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

export function isValidCidr4(val: string | undefined | null): boolean {
  const s = (val || "").trim();
  if (!s) return false;
  const slash = s.indexOf("/");
  if (slash === -1) {
    return isValidIpv4(s);
  }
  const ip = s.slice(0, slash);
  const prefix = s.slice(slash + 1);
  if (!/^[0-9]+$/.test(prefix)) return false;
  const p = Number(prefix);
  return isValidIpv4(ip) && p >= 0 && p <= 32;
}

export function isValidCidr6(val: string | undefined | null): boolean {
  const s = (val || "").trim();
  if (!s) return false;
  const slash = s.indexOf("/");
  if (slash === -1) {
    return isValidIpv6(s);
  }
  const ip = s.slice(0, slash);
  const prefix = s.slice(slash + 1);
  if (!/^[0-9]+$/.test(prefix)) return false;
  const p = Number(prefix);
  return isValidIpv6(ip) && p >= 0 && p <= 128;
}

export function isValidMac(val: string | undefined | null): boolean {
  return /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test((val || "").trim());
}

export function isValidGeoDir(val: string | undefined | null): boolean {
  const s = (val || "").trim();
  if (!s || s.length > 255) return false;
  if (!s.startsWith("/")) return false;
  if (/[^a-zA-Z0-9/_.-]/.test(s)) return false;
  if (/(^|\/)\.\.(\/|$)/.test(s)) return false;
  const trimmed = s.replace(/\/+$/, "");
  return trimmed.length > 0;
}

export function isValidDnsServer(val: string | undefined | null): boolean {
  const s = (val || "").trim();
  if (!s) {
    return false;
  }
  let host = s;
  let port = "53";
  let m: RegExpExecArray | null;
  if ((m = /^\[([^\]]+)\][#:]([0-9]+)$/.exec(s))) {
    host = m[1];
    port = m[2];
  } else if ((m = /^\[([^\]]+)\]$/.exec(s))) {
    host = m[1];
  } else if ((m = /^(.+)#([0-9]+)$/.exec(s))) {
    host = m[1];
    port = m[2];
  } else if ((m = /^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):([0-9]+)$/.exec(s))) {
    host = m[1];
    port = m[2];
  }
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) {
    return false;
  }
  const pct = host.indexOf("%");
  if (pct !== -1) {
    const dev = host.slice(pct + 1);
    host = host.slice(0, pct);
    if (!/^[a-zA-Z0-9._@-]{1,15}$/.test(dev)) {
      return false;
    }
    return isValidIpv6(host);
  }
  return isValidIpv4(host) || isValidIpv6(host);
}

export function validatePortExpr(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const parts = trimmed.split(",");
  for (const raw of parts) {
    const p = raw.trim();
    if (!p) {
      return "Invalid empty port entry.";
    }
    if (/^[0-9]+-[0-9]+$/.test(p)) {
      const [sStr, eStr] = p.split("-");
      const start = Number(sStr);
      const end = Number(eStr);
      if (start < 1 || end > 65535 || start > end) {
        return "Port range must be within 1-65535 with start <= end.";
      }
    } else if (/^[0-9]+$/.test(p)) {
      const port = Number(p);
      if (port < 1 || port > 65535) {
        return "Port number must be between 1 and 65535.";
      }
    } else {
      return "Invalid port expression. Use single ports (443), comma lists (80,443), or ranges (8000-8999).";
    }
  }
  return null;
}

export function validateIpv6Suffix(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (!/^::[0-9a-fA-F:]{1,19}$/.test(trimmed)) {
    return 'IPv6 suffix must start with "::" followed by 1 to 4 hexadecimal groups (e.g. ::1234:5678:9abc:def0 or ::100).';
  }
  if (/:::/.test(trimmed) || /:$/.test(trimmed)) {
    return "Invalid IPv6 suffix syntax.";
  }
  const groups = trimmed.slice(2).split(":");
  if (groups.length < 1 || groups.length > 4) {
    return "IPv6 Interface-ID suffix must have between 1 and 4 16-bit hex groups (lower 64 bits).";
  }
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) {
      return "Each group in IPv6 suffix must be 1 to 4 hex digits.";
    }
  }
  return null;
}

export function validateGatewayId(id: string): string | null {
  const trimmed = id.trim();
  if (!/^[a-z][a-z0-9_]{0,23}$/.test(trimmed)) {
    return "Gateway ID must start with a lowercase letter and contain 1-24 lowercase letters, digits, or underscores (e.g. gw_main).";
  }
  if (trimmed === "direct" || trimmed === "main") {
    return 'Gateway ID cannot be reserved name "direct" or "main".';
  }
  return null;
}

export function validateRtTable(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (!/^[0-9]+$/.test(trimmed)) {
    return "Routing Table ID must be a positive integer.";
  }
  const n = Number(trimmed);
  if (n === 0 || n === 253 || n === 254 || n === 255) {
    return "Linux reserved tables (0, 253, 254, 255) are forbidden.";
  }
  if (!((n >= 200 && n <= 250) || (n >= 300 && n <= 999))) {
    return "Routing Table ID must be within 200..250 or 300..999.";
  }
  return null;
}

export function validateFwmark(
  value: string,
  markMaskHex: string,
  directMarkHex: string,
): { key: string; args?: Array<string | number> } | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const parsed = parseHex32(trimmed);
  if (parsed === null || parsed === 0) {
    return { key: "fwmark must be a non-zero 32-bit hex value (e.g. 0x00010000)." };
  }
  const markMask = parseHex32(markMaskHex) ?? 0x00ff0000;
  const directMark = parseHex32(directMarkHex) ?? 0x00fe0000;
  if (((parsed & markMask) >>> 0) !== parsed) {
    return {
      key: "fwmark must fall inside configured mark_mask (%s).",
      args: [markMaskHex],
    };
  }
  if (parsed === directMark) {
    return {
      key: "fwmark cannot equal direct_mark (%s).",
      args: [directMarkHex],
    };
  }
  return null;
}

export function formatBytes(bytes: number | undefined | null): string {
  let n = Number(bytes) || 0;
  if (n < 1024) {
    return `${n} B`;
  }
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let idx = -1;
  while (n >= 1024 && idx < units.length - 1) {
    n /= 1024;
    idx++;
  }
  return `${n.toFixed(2)} ${units[idx]}`;
}

export function formatLatency(val: number | undefined | null): string {
  if (val === undefined || val === null) return "-";
  const n = Number(val);
  if (Number.isNaN(n) || n < 0) return "-";
  if (n < 10) {
    return `${(Math.round(n * 10) / 10).toFixed(1)} ms`;
  }
  return `${Math.round(n)} ms`;
}

export function formatTimestamp(ts: number | undefined | null, neverLabel: string): string {
  if (!ts || ts <= 0) return neverLabel;
  const d = new Date(ts * 1000);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toLocaleString();
}

export function resolveEffectiveTarget(
  gwId: string,
  gw: GatewayRuntimeStatus,
  gatewaysMap: Record<string, GatewayRuntimeStatus>,
  t: (key: string, ...args: Array<string | number>) => string,
): string {
  if (!gw.enabled) {
    return t("Disabled");
  }
  if (gw.status === "up") {
    return gw.name || gwId;
  }
  const visited: Record<string, boolean> = {};
  let current = gw.fallback_gateway || "direct";
  while (current && current !== "direct") {
    if (visited[current] || current === gwId) {
      return t("Direct WAN (fallback cycle)");
    }
    visited[current] = true;
    const targetGw = gatewaysMap[current];
    if (
      targetGw &&
      targetGw.enabled &&
      (targetGw.status === "up" || targetGw.status === "degraded")
    ) {
      return t("Failover -> %s (%s)", targetGw.name || current, current);
    }
    current = targetGw?.fallback_gateway || "direct";
  }
  return t("Failover -> Direct WAN");
}

export function getLatestSwitchTime(gw: GatewayRuntimeStatus): number {
  const v4Change = gw.v4?.last_change || 0;
  const v6Change = gw.v6?.last_change || 0;
  return Math.max(v4Change, v6Change);
}
