import {
  Alert,
  Button,
  Card,
  Chip,
  Disclosure,
  Input,
  Label,
  ListBox,
  Select,
  Spinner,
  Table,
  TextField,
} from "@heroui/react";
import {
  ArrowRight,
  ChevronDown,
  Cpu,
  Database,
  Download,
  History,
  RefreshCw,
  Route,
  Router,
  ShieldCheck,
  Terminal,
  Zap,
} from "lucide-react";
import React, { useState } from "react";
import { FlowsModal } from "../components/FlowsModal";
import { LogsModal } from "../components/LogsModal";
import { RttSparkline } from "../components/RttSparkline";
import {
  GatewayStatusChip,
  LevelChip,
  StatusChip,
} from "../components/StatusPill";
import { TruncatedCodePill } from "../components/TruncatedText";
import { useI18n } from "../i18n";
import type {
  FlowsRequest,
  FlowsResponse,
  GatewayConfig,
  GeoUpdateState,
  LogSource,
  LogsResponse,
  NssCheckItem,
  NssCheckResponse,
  RouteTestRequest,
  RouteTestResponse,
  RttSample,
  StackHealth,
  StatusResponse,
  TelemetryResponse,
} from "../types/opensplit";
import {
  formatBytes,
  formatLatency,
  formatTimestamp,
  getLatestSwitchTime,
  resolveEffectiveTarget,
} from "../utils/validators";

interface OverviewPageProps {
  status: StatusResponse;
  nss: NssCheckResponse;
  telemetry: TelemetryResponse;
  gateways: GatewayConfig[];
  geoUpdateState: GeoUpdateState | null;
  isUpdatingGeo: boolean;
  isRefreshingNss: boolean;
  onUpdateGeo: () => void;
  onRefreshNss: () => void;
  onTestRoute: (req: RouteTestRequest) => Promise<RouteTestResponse>;
  onFetchLogs: (lines: number, source: LogSource) => Promise<LogsResponse>;
  onFetchFlows: (req: FlowsRequest) => Promise<FlowsResponse>;
  onToast: (
    title: string,
    variant?: "default" | "accent" | "success" | "warning" | "danger",
  ) => void;
}

function findCheckById(
  checks: NssCheckItem[],
  ids: string[],
): NssCheckItem | null {
  return checks.find((chk) => ids.includes(chk.id)) ?? null;
}

function StackBox({
  family,
  stack,
  ipAddr,
  isAuto,
  samples,
}: {
  family: "IPv4" | "IPv6";
  stack?: StackHealth;
  ipAddr?: string;
  isAuto?: boolean;
  samples?: RttSample[];
}) {
  const { t } = useI18n();

  if (!stack || !stack.configured) {
    return (
      <div className="rounded-lg border border-border bg-surface-secondary/50 px-3 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-muted">{family}</span>
          {isAuto ? (
            <>
              <StatusChip label={t("AUTO")} tone="accent" />
              <span className="text-xs text-muted">
                {t("Auto (waiting for neighbor)")}
              </span>
            </>
          ) : (
            <span className="text-xs text-muted">{t("Not configured")}</span>
          )}
        </div>
      </div>
    );
  }

  const tone =
    stack.status === "up"
      ? "success"
      : stack.status === "down"
        ? "danger"
        : "default";
  const label =
    stack.status === "up"
      ? t("UP")
      : stack.status === "down"
        ? t("DOWN")
        : t("UNKNOWN");
  const rtt =
    stack.status === "up" ? formatLatency(stack.latency_ms) : "-";
  const fails = stack.consecutive_fails || 0;
  const failovers = stack.failover_count || 0;

  return (
    <div className="rounded-lg border border-border bg-surface-secondary/50 px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-semibold text-muted">{family}</span>
        <StatusChip label={label} tone={tone} dot={stack.status !== "unknown"} />
        <code className="os-code-pill">{ipAddr || "-"}</code>
        {isAuto ? <StatusChip label={t("AUTO")} tone="accent" /> : null}
      </div>
      <div className="os-num mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted">
        <span>{t("RTT: %s", rtt)}</span>
        {fails > 0 ? (
          <span className="text-danger">{t("Fail: %d", fails)}</span>
        ) : null}
        {failovers > 0 ? (
          <span className="text-warning">{t("Failovers: %d", failovers)}</span>
        ) : null}
      </div>
      <RttSparkline samples={samples} label={`${family} RTT`} />
    </div>
  );
}

export function OverviewPage({
  status,
  nss,
  telemetry,
  gateways,
  geoUpdateState,
  isUpdatingGeo,
  isRefreshingNss,
  onUpdateGeo,
  onRefreshNss,
  onTestRoute,
  onFetchLogs,
  onFetchFlows,
  onToast,
}: OverviewPageProps) {
  const { t } = useI18n();

  const [logsOpen, setLogsOpen] = useState(false);
  const [flowsOpen, setFlowsOpen] = useState(false);
  const [target, setTarget] = useState("");
  const [proto, setProto] = useState("tcp");
  const [port, setPort] = useState("");
  const [srcIp, setSrcIp] = useState("");
  const [srcMac, setSrcMac] = useState("");
  const [isTesting, setIsTesting] = useState(false);
  const [testError, setTestError] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<RouteTestResponse | null>(null);

  const stats = status.stats || {};
  const nssSummary = status.nss || {};
  const directBytes = Number(stats.direct_bytes) || 0;
  const directPackets = Number(stats.direct_packets) || 0;

  let totalGwBytes = 0;
  let totalGwPackets = 0;
  if (stats.gateway_bytes) {
    for (const v of Object.values(stats.gateway_bytes)) {
      totalGwBytes += Number(v) || 0;
    }
  }
  if (stats.gateway_packets) {
    for (const v of Object.values(stats.gateway_packets)) {
      totalGwPackets += Number(v) || 0;
    }
  }
  const totalBytes = directBytes + totalGwBytes;
  const directPct =
    totalBytes > 0 ? Math.round((directBytes / totalBytes) * 100) : 0;
  const gwPct = totalBytes > 0 ? 100 - directPct : 0;

  const defaultPolicy = status.default_policy || "direct";
  const activePolicy = status.active_default_policy || defaultPolicy;
  const lanPrefixes = Array.isArray(status.lan_ipv6_prefixes)
    ? status.lan_ipv6_prefixes
    : [];

  const gatewaysMap = status.gateways || {};
  const gatewayIds = Object.keys(gatewaysMap);

  const nssChecks = Array.isArray(nss.checks) ? nss.checks : [];
  const nssStack = nss.detected_stack || nssSummary.detected_stack || "generic";
  const nssOverall = nss.status || "ok";
  const wifiActive = Boolean(nss.wifi_nss_active ?? nssSummary.wifi_nss_active);
  const hwFlows = Number(nssSummary.hw_offload_flows ?? nss.hw_offload_flows) || 0;
  const flowOffloadCheck = findCheckById(nssChecks, [
    "fw4_flow_offloading",
    "fw4_flow_offloading_conflict",
  ]);
  const bridgeNfCheck = findCheckById(nssChecks, ["bridge_nf_call"]);
  const wifiCheck = findCheckById(nssChecks, ["wifi_nss_ppe", "wifi_nss_ecm"]);
  const issueChecks = nssChecks.filter(
    (c) => c.level === "warn" || c.level === "error",
  );

  const nssVerdictLabel =
    nssOverall === "error"
      ? t("Action Required")
      : nssOverall === "warn"
        ? t("Warnings")
        : t("Healthy");

  const nssGuidance =
    nssStack === "ppe-nss"
      ? t(
          "openwrt-ppe-nss requires fw4 flow_offloading=1 & flow_offloading_hw=1, bridge-nf-call=0, and no NAT66.",
        )
      : nssStack === "nss-ecm"
        ? t(
            "Classic qca-nss-ecm requires fw4 flow_offloading=0 & flow_offloading_hw=0 to avoid nf_flow_table conflicts.",
          )
        : t(
            "Standard OpenWrt routing stack detected. OpenSplit never modifies fw4 flowtable or offload flags.",
          );

  const geo = status.geo || {};
  const dns = status.dns || {};
  const geoSets = geo.sets || {};
  const geoSetKeys = Object.keys(geoSets).sort();

  const stageLabels: Record<string, string> = {
    anti_loop: t("Gateway Anti-Loop"),
    local_reserved: t("Local / Reserved / LAN PD"),
    bypass_device: t("Per-Device Direct Bypass"),
    rule: t("Split-Routing Rule"),
    default_policy: t("Default Policy"),
  };

  const handleRunTest = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = target.trim();
    if (!cleaned) {
      setTestError(t("Please enter a destination IPv4, IPv6, or domain name."));
      setTestResult(null);
      return;
    }
    setTestError(null);
    setIsTesting(true);
    try {
      const parsedPort = Number.parseInt(port, 10);
      const res = await onTestRoute({
        target: cleaned,
        src_ip: srcIp.trim(),
        src_mac: srcMac.trim(),
        proto,
        port:
          Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535
            ? parsedPort
            : 0,
      });
      if (res.ok === false || res.error) {
        setTestError(res.error || t("Route test failed"));
        setTestResult(null);
      } else {
        setTestResult(res);
      }
    } catch (err) {
      setTestError(
        t("Route test error: %s", err instanceof Error ? err.message : String(err)),
      );
      setTestResult(null);
    } finally {
      setIsTesting(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {/* Page Header Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <h2 className="m-0 text-base font-semibold text-foreground">
            {t("Service & Runtime Status")}
          </h2>
          {status.pid && status.pid > 0 ? (
            <span className="os-mono text-xs text-muted">
              {t("PID: %d", status.pid)}
            </span>
          ) : null}
          {status.updated_at ? (
            <span className="os-num text-xs text-muted">
              {t("Last Updated")}: {formatTimestamp(status.updated_at, t("Never"))}
            </span>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="sm"
            variant="secondary"
            isDisabled={isUpdatingGeo || Boolean(geoUpdateState?.running)}
            onPress={onUpdateGeo}
            className="gap-1.5"
          >
            {isUpdatingGeo || geoUpdateState?.running ? (
              <Spinner size="sm" />
            ) : (
              <Download aria-hidden="true" className="size-3.5" />
            )}
            {t("Update Geo Now")}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            isDisabled={isRefreshingNss}
            onPress={onRefreshNss}
            className="gap-1.5"
          >
            {isRefreshingNss ? (
              <Spinner size="sm" />
            ) : (
              <RefreshCw aria-hidden="true" className="size-3.5" />
            )}
            {t("Refresh NSS Audit")}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            onPress={() => setFlowsOpen(true)}
            className="gap-1.5"
          >
            <Zap aria-hidden="true" className="size-3.5 text-success" />
            {t("Inspect Flows")}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            onPress={() => setLogsOpen(true)}
            className="gap-1.5"
          >
            <Terminal aria-hidden="true" className="size-3.5" />
            {t("View Logs")}
          </Button>
        </div>
      </div>

      {/* Telemetry Instrument Strip */}
      <Card className="overflow-hidden border border-border bg-surface p-0 shadow-xs">
        <div className="grid grid-cols-1 divide-y divide-border sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
          <div className="p-4 sm:border-b sm:border-border lg:border-b-0">
            <div className="text-xs font-medium text-muted">
              {t("Direct WAN Traffic")}
            </div>
            <div className="os-num mt-1 text-2xl font-semibold tracking-tight text-foreground">
              {formatBytes(directBytes)}
            </div>
            <div className="os-num mt-1 text-xs text-muted">
              {t("%s packets", directPackets.toLocaleString())}
            </div>
          </div>

          <div className="p-4 sm:border-b sm:border-l sm:border-border lg:border-b-0 lg:border-l-0">
            <div className="text-xs font-medium text-muted">
              {t("Gateway Split Traffic")}
            </div>
            <div className="os-num mt-1 text-2xl font-semibold tracking-tight text-foreground">
              {formatBytes(totalGwBytes)}
            </div>
            <div className="os-num mt-1 text-xs text-muted">
              {t("%s packets", totalGwPackets.toLocaleString())}
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs font-medium text-muted">
              {t("Hardware Offloaded Flows")}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-2">
              <span className="os-num text-2xl font-semibold tracking-tight text-foreground">
                {hwFlows}
              </span>
              <StatusChip
                label={`${t("Wi-Fi NSS")}: ${wifiActive ? t("Active") : t("Inactive")}`}
                tone={wifiActive ? "success" : "default"}
                dot={wifiActive}
              />
            </div>
          </div>

          <div className="p-4 sm:border-l sm:border-border lg:border-l-0">
            <div className="text-xs font-medium text-muted">
              {t("Default Policy")}
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-2">
              <code className="os-code-pill text-sm font-semibold">
                {activePolicy}
              </code>
              {activePolicy !== defaultPolicy ? (
                <StatusChip
                  label={t("Active: %s", activePolicy)}
                  tone="warning"
                />
              ) : null}
            </div>
            <div className="os-num mt-1.5 text-xs text-muted">
              {t(
                "%d rules / %d bypass devices",
                Number(stats.rules_count) || 0,
                Number(stats.bypass_devices_count) || 0,
              )}
            </div>
          </div>
        </div>

        {/* Proportional Traffic Split Bar & IPv6 PD Prefixes */}
        <div className="border-t border-border bg-surface-secondary/45 px-4 py-3">
          <div
            role="img"
            aria-label={`${t("Direct WAN vs Gateway traffic share")}: ${t("Direct WAN: %d%%", directPct)}, ${t("Gateway Split: %d%%", gwPct)}`}
            className="flex h-2.5 w-full overflow-hidden rounded-full bg-surface-tertiary"
          >
            <div
              className="os-transition-bar h-full transition-[width] duration-300"
              style={{
                width: `${directPct}%`,
                backgroundColor: "var(--os-direct-bar)",
              }}
            />
            <div
              className="os-transition-bar h-full transition-[width] duration-300"
              style={{
                width: `${gwPct}%`,
                backgroundColor: "var(--os-gateway-bar)",
              }}
            />
          </div>

          <div className="mt-2.5 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 text-xs">
            <div className="os-num flex flex-wrap items-center gap-4 text-muted">
              <span className="inline-flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  className="inline-block size-2.5 rounded-xs"
                  style={{ backgroundColor: "var(--os-direct-bar)" }}
                />
                {t("Direct WAN: %d%%", directPct)}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  className="inline-block size-2.5 rounded-xs"
                  style={{ backgroundColor: "var(--os-gateway-bar)" }}
                />
                {t("Gateway Split: %d%%", gwPct)}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-muted">
              <span>{t("LAN IPv6 PD Prefixes")}:</span>
              {lanPrefixes.length > 0 ? (
                lanPrefixes.map((pfx) => (
                  <code key={pfx} className="os-code-pill">
                    {pfx}
                  </code>
                ))
              ) : (
                <span>{t("None detected")}</span>
              )}
            </div>
          </div>
        </div>
      </Card>

      {/* Gateway Health & Dual-Stack Failover */}
      <Card className="overflow-hidden border border-border bg-surface p-0 shadow-xs">
        <Card.Header className="flex flex-row items-center justify-between border-b border-border bg-surface-secondary/45 px-4 py-3">
          <div className="flex items-center gap-2">
            <Router aria-hidden="true" className="size-4 text-accent" />
            <Card.Title className="text-sm font-semibold">
              {t("Gateway Health & Dual-Stack Failover")}
            </Card.Title>
          </div>
          <Chip size="sm" variant="secondary" className="os-num">
            <Chip.Label>{gatewayIds.length}</Chip.Label>
          </Chip>
        </Card.Header>
        <Card.Content className="p-0">
          {gatewayIds.length === 0 ? (
            <div className="px-4 py-8 text-center text-sm text-muted">
              {t(
                "No gateways active or configured yet. Configure a gateway in the Gateways tab and enable OpenSplit.",
              )}
            </div>
          ) : (
            <div className="divide-y divide-border">
              {gatewayIds.map((gwId) => {
                const gw = gatewaysMap[gwId] || { enabled: false, status: "disabled" };
                const topoLabel =
                  gw.topology === "single-arm"
                    ? t("single-arm")
                    : t("dedicated");
                const switchTs = getLatestSwitchTime(gw);

                return (
                  <div key={gwId} className="p-4">
                    <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-foreground">
                          {gw.name || gwId}
                        </span>
                        <GatewayStatusChip status={gw.status} />
                        <code className="os-code-pill">{gw.iface || "-"}</code>
                        <span className="text-xs text-muted">{topoLabel}</span>
                        {gw.rt_table || gw.fwmark ? (
                          <span className="os-mono text-xs text-muted">
                            T{gw.rt_table || "-"} · {gw.fwmark || "-"}
                          </span>
                        ) : null}
                      </div>

                      <div className="flex flex-wrap items-center gap-3 text-xs text-muted">
                        {gw.status !== "up" ? (
                          <span>
                            {t("Effective Target")}:{" "}
                            <strong className="font-semibold text-foreground">
                              {resolveEffectiveTarget(gwId, gw, gatewaysMap, t)}
                            </strong>
                          </span>
                        ) : null}
                        {switchTs > 0 ? (
                          <span className="os-num">
                            {t("Last Switch")}:{" "}
                            {formatTimestamp(switchTs, t("Never"))}
                          </span>
                        ) : null}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                      <StackBox
                        family="IPv4"
                        stack={gw.v4}
                        ipAddr={gw.ipv4}
                        samples={telemetry.rtt_history?.[gwId]?.v4}
                      />
                      <StackBox
                        family="IPv6"
                        stack={gw.v6}
                        ipAddr={gw.ipv6}
                        isAuto={Boolean(gw.ipv6_auto)}
                        samples={telemetry.rtt_history?.[gwId]?.v6}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
          {Array.isArray(telemetry.events) && telemetry.events.length > 0 ? (
            <div className="border-t border-border p-3">
              <Disclosure className="rounded-lg border border-border bg-surface-secondary/35">
                <Disclosure.Heading>
                  <Disclosure.Trigger className="flex w-full items-center justify-between px-3 py-2 text-xs font-medium text-foreground">
                    <span className="flex items-center gap-1.5">
                      <History aria-hidden="true" className="size-3.5 text-muted" />
                      {t(
                        "Failover & Recovery Timeline (%d)",
                        telemetry.events.length,
                      )}
                    </span>
                    <Disclosure.Indicator>
                      <ChevronDown aria-hidden="true" className="size-4 text-muted" />
                    </Disclosure.Indicator>
                  </Disclosure.Trigger>
                </Disclosure.Heading>
                <Disclosure.Content>
                  <Disclosure.Body className="divide-y divide-border border-t border-border p-0">
                    {telemetry.events.slice(0, 15).map((ev, idx) => (
                      <div
                        key={`${ev.ts}-${ev.gateway}-${ev.family}-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="os-num text-muted">
                            {formatTimestamp(ev.ts, t("Never"))}
                          </span>
                          <code className="os-code-pill">{ev.gateway}</code>
                          <StatusChip
                            label={ev.family === "v6" ? "IPv6" : "IPv4"}
                            tone="default"
                          />
                          <StatusChip
                            label={ev.from.toUpperCase()}
                            tone={ev.from === "up" ? "success" : "danger"}
                          />
                          <ArrowRight
                            aria-hidden="true"
                            className="size-3 text-muted"
                          />
                          <StatusChip
                            label={ev.to.toUpperCase()}
                            tone={ev.to === "up" ? "success" : "danger"}
                            dot
                          />
                        </div>
                        <div className="text-muted">
                          {t("Effective")}:{" "}
                          <code className="os-code-pill">
                            {ev.effective === "direct"
                              ? t("Direct WAN")
                              : ev.effective}
                          </code>
                        </div>
                      </div>
                    ))}
                  </Disclosure.Body>
                </Disclosure.Content>
              </Disclosure>
            </div>
          ) : null}
        </Card.Content>
      </Card>

      {/* Diagnostics 2-Column Grid: NSS Health Doctor & GeoIP/GeoSite */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Qualcomm NSS Health Doctor */}
        <Card className="overflow-hidden border border-border bg-surface p-0 shadow-xs">
          <Card.Header className="flex flex-row flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-secondary/45 px-4 py-3">
            <div className="flex items-center gap-2">
              <Cpu aria-hidden="true" className="size-4 text-success" />
              <Card.Title className="text-sm font-semibold">
                {t("Qualcomm NSS / Wi-Fi NSS Health Doctor")}
              </Card.Title>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <LevelChip level={nssOverall} label={nssVerdictLabel} />
              {nss.summary &&
              ((nss.summary.warn || 0) > 0 || (nss.summary.error || 0) > 0) ? (
                <span className="os-num text-xs text-muted">
                  {t(
                    "%d OK / %d Warn / %d Error",
                    nss.summary.ok || 0,
                    nss.summary.warn || 0,
                    nss.summary.error || 0,
                  )}
                </span>
              ) : null}
              <Button
                type="button"
                size="sm"
                variant="secondary"
                onPress={() => setFlowsOpen(true)}
                className="gap-1 text-xs"
              >
                <Zap aria-hidden="true" className="size-3.5 text-success" />
                {t("Inspect Flows")}
              </Button>
            </div>
          </Card.Header>

          <Card.Content className="flex flex-col gap-3 p-4">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              <div className="rounded-lg border border-border bg-surface-secondary/45 p-3">
                <div className="mb-1.5 text-xs text-muted">
                  {t("fw4 flow_offloading_hw")}
                </div>
                {flowOffloadCheck ? (
                  <LevelChip level={flowOffloadCheck.level} />
                ) : (
                  <StatusChip label={t("N/A")} tone="default" />
                )}
              </div>

              <div className="rounded-lg border border-border bg-surface-secondary/45 p-3">
                <div className="mb-1.5 text-xs text-muted">
                  {t("ath11k nss_offload / Wi-Fi NSS")}
                </div>
                <StatusChip
                  label={wifiActive ? t("Active") : t("Inactive")}
                  tone={
                    wifiActive
                      ? "success"
                      : wifiCheck?.level === "warn"
                        ? "warning"
                        : wifiCheck?.level === "error"
                          ? "danger"
                          : "default"
                  }
                  dot={wifiActive}
                />
              </div>

              <div className="rounded-lg border border-border bg-surface-secondary/45 p-3">
                <div className="mb-1.5 text-xs text-muted">
                  {t("bridge-nf-call Guard")}
                </div>
                {bridgeNfCheck ? (
                  <LevelChip level={bridgeNfCheck.level} />
                ) : (
                  <StatusChip label={t("OK (0)")} tone="success" />
                )}
              </div>
            </div>

            {nssOverall !== "ok" ? (
              <Alert status={nssOverall === "error" ? "danger" : "warning"}>
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Description className="text-xs">
                    {nssGuidance}
                  </Alert.Description>
                </Alert.Content>
              </Alert>
            ) : null}

            {issueChecks.length > 0 ? (
              <div className="divide-y divide-border rounded-lg border border-border">
                {issueChecks.map((chk) => (
                  <div
                    key={chk.id}
                    className="flex items-start gap-2.5 p-3 text-xs"
                  >
                    <LevelChip level={chk.level} />
                    <div className="min-w-0 flex-1">
                      <div className="text-foreground">{chk.message}</div>
                      {chk.remediation ? (
                        <div className="mt-1 text-muted">{chk.remediation}</div>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
            ) : null}

            {nssChecks.length === 0 ? (
              <div className="py-4 text-center text-xs text-muted">
                {t("No NSS audit details reported.")}
              </div>
            ) : (
              <Disclosure className="rounded-lg border border-border bg-surface-secondary/35">
                <Disclosure.Heading>
                  <Disclosure.Trigger className="flex w-full items-center justify-between px-3 py-2 text-xs font-medium text-foreground">
                    <span className="flex items-center gap-1.5">
                      <ShieldCheck
                        aria-hidden="true"
                        className="size-3.5 text-muted"
                      />
                      {t("All diagnostic checks (%d)", nssChecks.length)}
                    </span>
                    <Disclosure.Indicator>
                      <ChevronDown aria-hidden="true" className="size-4 text-muted" />
                    </Disclosure.Indicator>
                  </Disclosure.Trigger>
                </Disclosure.Heading>
                <Disclosure.Content>
                  <Disclosure.Body className="divide-y divide-border border-t border-border p-0">
                    {nssChecks.map((chk) => (
                      <div
                        key={chk.id}
                        className="flex items-start gap-2.5 px-3 py-2.5 text-xs"
                      >
                        <LevelChip level={chk.level} />
                        <div className="min-w-0 flex-1">
                          <div className="text-foreground">{chk.message}</div>
                          {chk.remediation ? (
                            <div className="mt-1 text-muted">
                              {chk.remediation}
                            </div>
                          ) : null}
                        </div>
                      </div>
                    ))}
                  </Disclosure.Body>
                </Disclosure.Content>
              </Disclosure>
            )}
          </Card.Content>
        </Card>

        {/* GeoIP / GeoSite Database */}
        <Card className="flex flex-col overflow-hidden border border-border bg-surface p-0 shadow-xs">
          <Card.Header className="flex flex-row flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-secondary/45 px-4 py-3">
            <div className="flex items-center gap-2">
              <Database aria-hidden="true" className="size-4 text-accent" />
              <Card.Title className="text-sm font-semibold">
                {t("GeoIP / GeoSite Database")}
              </Card.Title>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <code className="os-code-pill">{geo.mirror || "jsdelivr"}</code>
              <StatusChip
                label={
                  geo.dnsmasq_nftset_supported ? "nftset" : t("Unsupported")
                }
                tone={geo.dnsmasq_nftset_supported ? "success" : "warning"}
                dot={Boolean(geo.dnsmasq_nftset_supported)}
              />
              <StatusChip
                label={
                  dns.enabled
                    ? dns.default_mode === "gateway" && dns.default_server
                      ? `${t("DNS Split")}: ${dns.default_server}`
                      : t("DNS Split")
                    : t("DNS Off")
                }
                tone={dns.enabled ? "success" : "default"}
                dot={Boolean(dns.enabled)}
              />
            </div>
          </Card.Header>

          <Card.Content className="flex-1 p-0">
            {geoUpdateState && (geoUpdateState.running || !geoUpdateState.ok) ? (
              <div className="border-b border-border px-4 py-2.5">
                {geoUpdateState.running ? (
                  <div className="flex items-start gap-2.5 text-xs">
                    <Spinner size="sm" className="mt-0.5 shrink-0" />
                    <div className="min-w-0 flex-1">
                      <div className="font-medium text-accent">
                        {t("Updating GeoIP/GeoSite lists in background...")}
                      </div>
                      {geoUpdateState.log_tail &&
                      geoUpdateState.log_tail.length > 0 ? (
                        <div className="os-mono mt-1 truncate text-[11px] text-muted">
                          {
                            geoUpdateState.log_tail[
                              geoUpdateState.log_tail.length - 1
                            ]
                          }
                        </div>
                      ) : null}
                    </div>
                  </div>
                ) : !geoUpdateState.ok ? (
                  <Alert status="danger">
                    <Alert.Indicator />
                    <Alert.Content>
                      <Alert.Title className="text-xs font-semibold">
                        {t("Geo update failed")}
                      </Alert.Title>
                      {geoUpdateState.message ? (
                        <Alert.Description className="os-mono text-[11px]">
                          {geoUpdateState.message}
                        </Alert.Description>
                      ) : null}
                    </Alert.Content>
                  </Alert>
                ) : null}
              </div>
            ) : null}
            {geoSetKeys.length === 0 ? (
              <div className="px-4 py-8 text-center text-sm text-muted">
                {t(
                  'No GeoIP/GeoSite sets cached yet. Click "Update Geo Now" to download lists.',
                )}
              </div>
            ) : (
              <Table>
                <Table.ScrollContainer className="os-scroll-area os-sticky-head max-h-80 overflow-y-auto">
                  <Table.Content
                    aria-label={t("GeoIP / GeoSite Database")}
                    className="min-w-[400px] w-full overflow-visible"
                  >
                    <Table.Header>
                      <Table.Column isRowHeader id="set" className="whitespace-nowrap">
                        {t("Geo Set")}
                      </Table.Column>
                      <Table.Column id="v4" className="text-end whitespace-nowrap">
                        {t("IPv4 CIDRs")}
                      </Table.Column>
                      <Table.Column id="v6" className="text-end whitespace-nowrap">
                        {t("IPv6 CIDRs")}
                      </Table.Column>
                      <Table.Column id="domains" className="text-end whitespace-nowrap">
                        {t("Domains")}
                      </Table.Column>
                    </Table.Header>
                    <Table.Body>
                      {geoSetKeys.map((key) => {
                        const info = geoSets[key] || {};
                        return (
                          <Table.Row key={key} id={key}>
                            <Table.Cell>
                              <TruncatedCodePill
                                text={key}
                                maxWidthClass="max-w-[200px]"
                              />
                            </Table.Cell>
                            <Table.Cell className="os-num text-end text-sm">
                              {info.v4_count !== undefined
                                ? info.v4_count.toLocaleString()
                                : "-"}
                            </Table.Cell>
                            <Table.Cell className="os-num text-end text-sm">
                              {info.v6_count !== undefined
                                ? info.v6_count.toLocaleString()
                                : "-"}
                            </Table.Cell>
                            <Table.Cell className="os-num text-end text-sm">
                              {info.domain_count !== undefined
                                ? info.domain_count.toLocaleString()
                                : "-"}
                            </Table.Cell>
                          </Table.Row>
                        );
                      })}
                    </Table.Body>
                  </Table.Content>
                </Table.ScrollContainer>
              </Table>
            )}
          </Card.Content>
          {geo.last_updated || geo.geo_dir ? (
            <Card.Footer className="flex flex-wrap items-center justify-between gap-2 border-t border-border bg-surface-secondary/30 px-4 py-2 text-xs text-muted os-num">
              {geo.last_updated ? (
                <span>
                  {t("Last Updated")}:{" "}
                  {formatTimestamp(geo.last_updated, t("Never"))}
                </span>
              ) : (
                <span />
              )}
              {geo.geo_dir ? (
                <span className="inline-flex items-center gap-1.5">
                  <span>{t("Storage")}:</span>
                  <code className="os-code-pill">{geo.geo_dir}</code>
                </span>
              ) : null}
            </Card.Footer>
          ) : null}
        </Card>
      </div>

      {/* Interactive Route Tester */}
      <Card className="overflow-hidden border border-border bg-surface p-0 shadow-xs">
        <Card.Header className="flex flex-row items-center gap-2 border-b border-border bg-surface-secondary/45 px-4 py-3">
          <Route aria-hidden="true" className="size-4 text-accent" />
          <Card.Title className="text-sm font-semibold">
            {t("Interactive Route Tester")}
          </Card.Title>
        </Card.Header>
        <Card.Content className="flex flex-col gap-3 p-4">
          <form
            onSubmit={handleRunTest}
            className="flex flex-col gap-3"
            aria-label={t("Interactive Route Tester")}
          >
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-12 sm:items-end">
              <div className="sm:col-span-6">
                <TextField
                  name="target"
                  value={target}
                  onChange={setTarget}
                  className="w-full"
                >
                  <Label className="text-xs font-medium text-muted">
                    {t("Destination IP or Domain")}
                  </Label>
                  <Input
                    placeholder="8.8.8.8 / 2606:4700:4700::1111 / openai.com"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    className="os-mono text-sm"
                  />
                </TextField>
              </div>

              <div className="sm:col-span-2">
                <Select
                  name="proto"
                  value={proto}
                  onChange={(val) => setProto(String(val || "tcp"))}
                  className="w-full"
                >
                  <Label className="text-xs font-medium text-muted">
                    {t("Protocol")}
                  </Label>
                  <Select.Trigger>
                    <Select.Value />
                    <Select.Indicator />
                  </Select.Trigger>
                  <Select.Popover>
                    <ListBox>
                      <ListBox.Item id="tcp" textValue="TCP">
                        TCP
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                      <ListBox.Item id="udp" textValue="UDP">
                        UDP
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                      <ListBox.Item id="icmp" textValue="ICMP">
                        ICMP
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                      <ListBox.Item id="all" textValue="ALL">
                        ALL
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                    </ListBox>
                  </Select.Popover>
                </Select>
              </div>

              <div className="sm:col-span-2">
                <TextField
                  name="port"
                  value={port}
                  onChange={setPort}
                  className="w-full"
                >
                  <Label className="text-xs font-medium text-muted">
                    {t("Port")}
                  </Label>
                  <Input
                    type="text"
                    inputMode="numeric"
                    placeholder="443"
                    className="os-mono text-sm"
                  />
                </TextField>
              </div>

              <div className="sm:col-span-2">
                <Button
                  type="submit"
                  variant="primary"
                  fullWidth
                  isDisabled={isTesting}
                  className="gap-1.5"
                >
                  {isTesting ? <Spinner size="sm" /> : null}
                  {t("Test Route")}
                </Button>
              </div>
            </div>

            <Disclosure className="rounded-lg border border-border bg-surface-secondary/35">
              <Disclosure.Heading>
                <Disclosure.Trigger className="flex w-full items-center justify-between px-3 py-2 text-xs font-medium text-muted">
                  <span>
                    {t("Optional source filters (Source IP / Source MAC)")}
                  </span>
                  <Disclosure.Indicator>
                    <ChevronDown aria-hidden="true" className="size-4" />
                  </Disclosure.Indicator>
                </Disclosure.Trigger>
              </Disclosure.Heading>
              <Disclosure.Content>
                <Disclosure.Body className="grid grid-cols-1 gap-3 border-t border-border p-3 sm:grid-cols-2">
                  <TextField name="src_ip" value={srcIp} onChange={setSrcIp}>
                    <Label className="text-xs text-muted">
                      {t("Optional Source IP")}
                    </Label>
                    <Input
                      placeholder="192.168.1.100"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      className="os-mono text-sm"
                    />
                  </TextField>
                  <TextField name="src_mac" value={srcMac} onChange={setSrcMac}>
                    <Label className="text-xs text-muted">
                      {t("Optional Source MAC")}
                    </Label>
                    <Input
                      placeholder="aa:bb:cc:dd:ee:01"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      className="os-mono text-sm"
                    />
                  </TextField>
                </Disclosure.Body>
              </Disclosure.Content>
            </Disclosure>
          </form>

          {testError ? (
            <Alert status="warning">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Description className="text-sm">
                  {testError}
                </Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}

          {testResult ? (
            <div className="rounded-lg border border-border bg-surface-secondary/45 p-4">
              {/* Visual Packet Decision Path */}
              <div className="flex flex-wrap items-center gap-2 pb-3 border-b border-border">
                <code className="os-code-pill font-semibold">
                  {testResult.target || "-"}
                </code>
                <ArrowRight aria-hidden="true" className="size-3.5 text-muted" />
                <code className="os-code-pill">
                  {testResult.resolved_ip || "-"}
                </code>
                {testResult.family ? (
                  <StatusChip
                    label={testResult.family.toUpperCase()}
                    tone="accent"
                  />
                ) : null}
                <ArrowRight aria-hidden="true" className="size-3.5 text-muted" />
                <StatusChip
                  label={
                    stageLabels[testResult.matched_stage || ""] ||
                    testResult.matched_stage ||
                    "-"
                  }
                  tone="default"
                />
                <ArrowRight aria-hidden="true" className="size-3.5 text-muted" />
                <strong className="text-sm font-semibold text-foreground">
                  {testResult.effective_action === "direct"
                    ? t("Direct WAN")
                    : testResult.effective_gateway ||
                      testResult.effective_action ||
                      "-"}
                </strong>
                <StatusChip
                  label={
                    testResult.failover_active
                      ? t("Failover Active")
                      : t("Normal")
                  }
                  tone={testResult.failover_active ? "warning" : "success"}
                  dot
                />
              </div>

              <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <div className="text-xs text-muted">
                    {t("Matched Stage / Rule")}
                  </div>
                  <div className="mt-1">
                    <code className="os-code-pill">
                      {testResult.matched_rule || "-"}
                    </code>
                  </div>
                </div>
                <div>
                  <div className="text-xs text-muted">
                    {t("Configured Target")}
                  </div>
                  <div className="mt-1">
                    <code className="os-code-pill">
                      {testResult.configured_action === "direct"
                        ? t("Direct WAN")
                        : testResult.configured_gateway ||
                          testResult.configured_action ||
                          "-"}
                    </code>
                  </div>
                </div>
                <div>
                  <div className="text-xs text-muted">
                    {t("fwmark / Routing Table")}
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-1.5">
                    <code className="os-code-pill">
                      {testResult.fwmark || "0x0"}
                    </code>
                    <span className="text-xs text-muted">/</span>
                    <code className="os-code-pill">
                      {testResult.rt_table ? String(testResult.rt_table) : "main"}
                    </code>
                  </div>
                </div>
                <div className="sm:col-span-3">
                  <div className="text-xs text-muted">
                    {t("Kernel Route Path")}
                  </div>
                  <div className="mt-1">
                    <code className="os-code-pill">
                      {testResult.kernel_route || "-"}
                    </code>
                  </div>
                </div>
                {testResult.dns_upstream ? (
                  <div className="sm:col-span-3">
                    <div className="text-xs text-muted">{t("DNS Upstream")}</div>
                    <div className="mt-1">
                      <code className="os-code-pill">
                        {testResult.dns_upstream}
                      </code>
                    </div>
                  </div>
                ) : null}
              </div>
            </div>
          ) : null}
        </Card.Content>
      </Card>

      <LogsModal
        isOpen={logsOpen}
        onClose={() => setLogsOpen(false)}
        onFetchLogs={onFetchLogs}
        onToast={onToast}
      />

      <FlowsModal
        isOpen={flowsOpen}
        onClose={() => setFlowsOpen(false)}
        gateways={gateways}
        onFetchFlows={onFetchFlows}
      />
    </div>
  );
}
