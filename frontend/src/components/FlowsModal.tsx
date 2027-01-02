import {
  Alert,
  Button,
  Chip,
  Input,
  ListBox,
  Modal,
  Select,
  Spinner,
  Switch,
  Table,
} from "@heroui/react";
import { Activity, RefreshCw, Search, Zap } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useI18n } from "../i18n";
import type {
  FlowEntry,
  FlowsRequest,
  FlowsResponse,
  FlowsSummary,
  GatewayConfig,
} from "../types/opensplit";
import { formatBytes } from "../utils/validators";
import { StatusChip } from "./StatusPill";
import { TruncatedText } from "./TruncatedText";

interface FlowsModalProps {
  isOpen: boolean;
  onClose: () => void;
  gateways: GatewayConfig[];
  onFetchFlows: (req: FlowsRequest) => Promise<FlowsResponse>;
}

const EMPTY_SUMMARY: FlowsSummary = {
  total_flows: 0,
  offloaded_flows: 0,
  direct_flows: 0,
  direct_offloaded: 0,
  gateway_flows: 0,
  gateway_offloaded: 0,
};

export function FlowsModal({
  isOpen,
  onClose,
  gateways,
  onFetchFlows,
}: FlowsModalProps) {
  const { t } = useI18n();
  const [srcIp, setSrcIp] = useState("");
  const [bucket, setBucket] = useState("all");
  const [offload, setOffload] = useState<"all" | "offloaded" | "software">(
    "all",
  );
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [summary, setSummary] = useState<FlowsSummary>(EMPTY_SUMMARY);
  const [flows, setFlows] = useState<FlowEntry[]>([]);

  const loadFlows = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setError(null);
      try {
        const res = await onFetchFlows({
          src_ip: srcIp.trim(),
          bucket,
          offload,
          limit: 80,
        });
        if (res.ok === false && res.error) {
          setError(res.error);
        } else {
          setSummary(res.summary || EMPTY_SUMMARY);
          setFlows(Array.isArray(res.flows) ? res.flows : []);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [onFetchFlows, srcIp, bucket, offload],
  );

  useEffect(() => {
    if (!isOpen) return;
    void loadFlows(false);
  }, [isOpen, loadFlows]);

  useEffect(() => {
    if (!isOpen || !autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadFlows(true);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [isOpen, autoRefresh, loadFlows]);

  const directOffloadPct =
    summary.direct_flows > 0
      ? Math.round((summary.direct_offloaded / summary.direct_flows) * 100)
      : 0;
  const overallOffloadPct =
    summary.total_flows > 0
      ? Math.round((summary.offloaded_flows / summary.total_flows) * 100)
      : 0;

  return (
    <Modal>
      <Modal.Backdrop
        isOpen={isOpen}
        onOpenChange={(open) => {
          if (!open) onClose();
        }}
      >
        <Modal.Container placement="center" size="lg">
          <Modal.Dialog className="max-h-[90vh] sm:max-w-5xl">
            <Modal.CloseTrigger />
            <Modal.Header>
              <div className="flex flex-wrap items-center gap-2">
                <Zap aria-hidden="true" className="size-4 text-success" />
                <Modal.Heading>
                  {t("Hardware Offload Flow Inspector")}
                </Modal.Heading>
                <Chip size="sm" variant="secondary" className="os-num">
                  <Chip.Label>{flows.length}</Chip.Label>
                </Chip>
              </div>
            </Modal.Header>

            <Modal.Body className="flex flex-col gap-3 overflow-hidden px-5 py-3">
              {/* Summary Strip */}
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                <div className="rounded-lg border border-border bg-surface-secondary/50 p-3">
                  <div className="text-xs text-muted">{t("Total Flows")}</div>
                  <div className="os-num mt-1 text-lg font-semibold text-foreground">
                    {summary.total_flows}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-surface-secondary/50 p-3">
                  <div className="text-xs text-muted">{t("HW Offloaded")}</div>
                  <div className="os-num mt-1 flex items-baseline gap-1.5 text-lg font-semibold text-success">
                    <span>{summary.offloaded_flows}</span>
                    <span className="text-xs font-normal text-muted">
                      ({overallOffloadPct}%)
                    </span>
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-surface-secondary/50 p-3">
                  <div className="text-xs text-muted">
                    {t("Direct WAN Offload")}
                  </div>
                  <div className="os-num mt-1 flex items-baseline gap-1.5 text-lg font-semibold text-foreground">
                    <span>
                      {summary.direct_offloaded}/{summary.direct_flows}
                    </span>
                    <span className="text-xs font-normal text-success">
                      ({directOffloadPct}%)
                    </span>
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-surface-secondary/50 p-3">
                  <div className="text-xs text-muted">{t("Gateway Flows")}</div>
                  <div className="os-num mt-1 flex items-baseline gap-1.5 text-lg font-semibold text-accent">
                    <span>{summary.gateway_flows}</span>
                    <span className="text-xs font-normal text-muted">
                      ({summary.gateway_offloaded} HW)
                    </span>
                  </div>
                </div>
              </div>

              {/* Filters Toolbar */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <search className="w-56">
                    <div className="relative flex items-center">
                      <Search
                        aria-hidden="true"
                        className="pointer-events-none absolute start-2.5 size-3.5 text-muted"
                      />
                      <Input
                        type="search"
                        aria-label={t("Filter by source IP...")}
                        value={srcIp}
                        onChange={(e) => setSrcIp(e.target.value)}
                        placeholder={t("Filter by source IP...")}
                        className="os-mono w-full ps-8 text-xs"
                      />
                    </div>
                  </search>

                  <Select
                    aria-label={t("Target")}
                    value={bucket}
                    onChange={(v) => setBucket(String(v || "all"))}
                    className="w-40"
                  >
                    <Select.Trigger>
                      <Select.Value />
                      <Select.Indicator />
                    </Select.Trigger>
                    <Select.Popover>
                      <ListBox>
                        <ListBox.Item id="all" textValue={t("All Targets")}>
                          {t("All Targets")}
                          <ListBox.ItemIndicator />
                        </ListBox.Item>
                        <ListBox.Item id="direct" textValue={t("Direct WAN")}>
                          {t("Direct WAN")}
                          <ListBox.ItemIndicator />
                        </ListBox.Item>
                        <ListBox.Item
                          id="gateway"
                          textValue={t("Gateway Only")}
                        >
                          {t("Gateway Only")}
                          <ListBox.ItemIndicator />
                        </ListBox.Item>
                        <ListBox.Item
                          id="unmarked"
                          textValue={t("Unmarked")}
                        >
                          {t("Unmarked")}
                          <ListBox.ItemIndicator />
                        </ListBox.Item>
                        {gateways.map((gw) => (
                          <ListBox.Item
                            key={gw.id}
                            id={gw.id}
                            textValue={gw.name || gw.id}
                          >
                            {gw.name || gw.id}
                            <ListBox.ItemIndicator />
                          </ListBox.Item>
                        ))}
                      </ListBox>
                    </Select.Popover>
                  </Select>

                  <Select
                    aria-label={t("Offload")}
                    value={offload}
                    onChange={(v) =>
                      setOffload(
                        String(v || "all") as "all" | "offloaded" | "software",
                      )
                    }
                    className="w-44"
                  >
                    <Select.Trigger>
                      <Select.Value />
                      <Select.Indicator />
                    </Select.Trigger>
                    <Select.Popover>
                      <ListBox>
                        <ListBox.Item id="all" textValue={t("All Paths")}>
                          {t("All Paths")}
                          <ListBox.ItemIndicator />
                        </ListBox.Item>
                        <ListBox.Item
                          id="offloaded"
                          textValue={t("HW Offloaded Only")}
                        >
                          {t("HW Offloaded Only")}
                          <ListBox.ItemIndicator />
                        </ListBox.Item>
                        <ListBox.Item
                          id="software"
                          textValue={t("Slow Path Only")}
                        >
                          {t("Slow Path Only")}
                          <ListBox.ItemIndicator />
                        </ListBox.Item>
                      </ListBox>
                    </Select.Popover>
                  </Select>
                </div>

                <div className="flex items-center gap-2">
                  <Switch
                    size="sm"
                    aria-label={t("Auto-refresh")}
                    isSelected={autoRefresh}
                    onChange={setAutoRefresh}
                  >
                    <Switch.Content className="gap-1.5 text-xs text-muted">
                      <Switch.Control>
                        <Switch.Thumb />
                      </Switch.Control>
                      <span>{t("Auto-refresh")}</span>
                    </Switch.Content>
                  </Switch>

                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    isDisabled={loading}
                    onPress={() => void loadFlows(false)}
                    className="gap-1"
                  >
                    {loading ? (
                      <Spinner size="sm" />
                    ) : (
                      <RefreshCw aria-hidden="true" className="size-3.5" />
                    )}
                    {t("Refresh")}
                  </Button>
                </div>
              </div>

              {error ? (
                <Alert status="warning">
                  <Alert.Indicator />
                  <Alert.Content>
                    <Alert.Description className="text-xs">
                      {error}
                    </Alert.Description>
                  </Alert.Content>
                </Alert>
              ) : null}

              {/* Flows Table */}
              <div className="max-h-[48vh] overflow-auto rounded-lg border border-border">
                {loading && flows.length === 0 ? (
                  <div className="flex items-center justify-center py-12">
                    <Spinner size="md" />
                  </div>
                ) : flows.length === 0 ? (
                  <div className="flex flex-col items-center justify-center gap-2 py-12 text-sm text-muted">
                    <Activity aria-hidden="true" className="size-5" />
                    <span>
                      {t("No active conntrack flows match current filters.")}
                    </span>
                  </div>
                ) : (
                  <Table>
                    <Table.ScrollContainer>
                      <Table.Content
                        aria-label={t("Hardware Offload Flow Inspector")}
                        className="w-full"
                      >
                        <Table.Header>
                          <Table.Column id="proto" className="w-24 whitespace-nowrap">
                            {t("Protocol")}
                          </Table.Column>
                          <Table.Column isRowHeader id="tuple">
                            {t("Source -> Destination")}
                          </Table.Column>
                          <Table.Column id="traffic" className="text-end whitespace-nowrap">
                            {t("Traffic")}
                          </Table.Column>
                          <Table.Column id="target" className="whitespace-nowrap">
                            {t("Target")}
                          </Table.Column>
                          <Table.Column id="offload" className="whitespace-nowrap">
                            {t("Offload")}
                          </Table.Column>
                          <Table.Column id="mark" className="whitespace-nowrap">
                            {t("fwmark")}
                          </Table.Column>
                        </Table.Header>
                        <Table.Body>
                          {flows.map((f, idx) => (
                            <Table.Row
                              key={`${f.src}:${f.sport}-${f.dst}:${f.dport}-${idx}`}
                              id={`${idx}`}
                            >
                              <Table.Cell className="whitespace-nowrap">
                                <div className="flex items-center gap-1">
                                  <code className="os-code-pill whitespace-nowrap uppercase">
                                    {f.proto}
                                  </code>
                                  <span className="text-[11px] uppercase text-muted">
                                    {f.family === "ipv6" ? "v6" : "v4"}
                                  </span>
                                </div>
                              </Table.Cell>
                              <Table.Cell className="max-w-[360px]">
                                <div className="os-mono flex flex-col gap-0.5 text-xs leading-snug text-foreground">
                                  <TruncatedText
                                    text={`${f.src}${f.sport ? `:${f.sport}` : ""}`}
                                    className="os-mono max-w-[320px] text-xs leading-snug text-foreground"
                                    mono
                                  />
                                  <TruncatedText
                                    text={`→ ${f.dst}${f.dport ? `:${f.dport}` : ""}`}
                                    tooltipContent={
                                      <span className="os-mono block whitespace-pre-wrap wrap-anywhere">
                                        {`${f.dst}${f.dport ? `:${f.dport}` : ""}`}
                                      </span>
                                    }
                                    className="os-mono max-w-[320px] text-xs leading-snug text-muted"
                                    mono
                                  />
                                </div>
                              </Table.Cell>
                              <Table.Cell className="os-num text-end whitespace-nowrap">
                                <div className="text-xs font-medium text-foreground">
                                  {formatBytes(f.bytes)}
                                </div>
                                <div className="text-[11px] text-muted">
                                  {t("%s pkts", f.packets.toLocaleString())}
                                </div>
                              </Table.Cell>
                              <Table.Cell>
                                {f.bucket === "direct" ? (
                                  <StatusChip
                                    label={t("Direct WAN")}
                                    tone="success"
                                    dot
                                  />
                                ) : f.bucket === "unmarked" ? (
                                  <StatusChip
                                    label={t("Unmarked")}
                                    tone="default"
                                  />
                                ) : (
                                  <StatusChip
                                    label={f.bucket}
                                    tone="accent"
                                    dot
                                  />
                                )}
                              </Table.Cell>
                              <Table.Cell>
                                <StatusChip
                                  label={
                                    f.offloaded ? "OFFLOAD" : t("Slow Path")
                                  }
                                  tone={f.offloaded ? "success" : "default"}
                                  dot={f.offloaded}
                                />
                              </Table.Cell>
                              <Table.Cell>
                                <code className="os-code-pill">{f.mark}</code>
                              </Table.Cell>
                            </Table.Row>
                          ))}
                        </Table.Body>
                      </Table.Content>
                    </Table.ScrollContainer>
                  </Table>
                )}
              </div>
            </Modal.Body>

            <Modal.Footer>
              <Button type="button" variant="secondary" onPress={onClose}>
                {t("Close")}
              </Button>
            </Modal.Footer>
          </Modal.Dialog>
        </Modal.Container>
      </Modal.Backdrop>
    </Modal>
  );
}
