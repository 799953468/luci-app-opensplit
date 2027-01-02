import {
  Button,
  Card,
  Chip,
  FieldError,
  Input,
  Label,
  ListBox,
  Modal,
  Select,
  Switch,
  Table,
  Tabs,
  TextField,
  Tooltip,
} from "@heroui/react";
import { ArrowDown, ArrowUp, GitFork, Pencil, Plus, Search, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { StatusChip } from "../components/StatusPill";
import { TagListEditor } from "../components/TagListEditor";
import {
  TABLE_TOOLTIP_CONFIG,
  TruncatedText,
  useIsElementOverflowing,
} from "../components/TruncatedText";
import { useI18n } from "../i18n";
import type {
  GatewayConfig,
  GlobalConfig,
  RuleConfig,
  TrafficStats,
} from "../types/opensplit";
import {
  formatBytes,
  isValidCidr4,
  isValidCidr6,
  isValidMac,
  validatePortExpr,
} from "../utils/validators";

interface RulesPageProps {
  rules: RuleConfig[];
  gateways: GatewayConfig[];
  globalCfg: GlobalConfig;
  stats?: TrafficStats;
  onChange: (next: RuleConfig[]) => void;
}

function isValidGeoSource(raw: string): boolean {
  const s = raw.trim();
  if (!s) return false;
  if (/^https?:\/\/[^\s]+$/i.test(s)) return true;
  if (/^url:https?:\/\/[^\s]+$/i.test(s)) return true;
  if (/^file:\/[^\s]+$/i.test(s)) return true;
  return /^[a-zA-Z0-9][a-zA-Z0-9._!@-]{0,63}$/.test(s);
}

function formatGeoToken(raw: string): string {
  const s = raw.trim();
  const cleanUrl = s.startsWith("url:") ? s.slice(4) : s;
  if (/^https?:\/\//i.test(cleanUrl)) {
    try {
      const u = new URL(cleanUrl);
      const lastSeg = u.pathname.split("/").filter(Boolean).pop() || "";
      return lastSeg ? `URL:${u.hostname}/${lastSeg}` : `URL:${u.hostname}`;
    } catch {
      return `URL:${cleanUrl.slice(0, 28)}`;
    }
  }
  if (s.startsWith("file:")) {
    const fname = s.slice(5).split("/").filter(Boolean).pop() || s.slice(5);
    return `FILE:${fname}`;
  }
  return s;
}

const GEOIP_SUGGESTIONS = [
  "cn",
  "private",
  "telegram",
  "cloudflare",
  "google",
  "netflix",
  "twitter",
  "facebook",
  "hk",
  "jp",
  "sg",
  "tw",
  "us",
];

const GEOSITE_SUGGESTIONS = [
  "cn",
  "private",
  "apple-cn",
  "microsoft@cn",
  "steam@cn",
  "category-games@cn",
  "geolocation-!cn",
  "gfw",
  "category-ai-!cn",
  "openai",
  "anthropic",
  "google",
  "github",
  "youtube",
  "telegram",
  "netflix",
  "apple",
  "microsoft",
  "steam",
];

function createBlankRule(
  existing: RuleConfig[],
  gateways: GatewayConfig[],
): RuleConfig {
  const maxPrio = existing.reduce((acc, r) => Math.max(acc, r.priority), 0);
  return {
    id: `new_rule_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    _isNew: true,
    enabled: true,
    priority: maxPrio > 0 ? maxPrio + 10 : 100,
    name: "",
    action: "gateway",
    gateway: gateways[0]?.id || "",
    proto: "all",
    geoip: [],
    geosite: [],
    domain: [],
    dst_ip: [],
    dst_ip6: [],
    dst_port: [],
    src_mac: [],
    src_ip: [],
    src_ip6: [],
  };
}

function MatchChip({
  label,
  values,
  formattedValues,
  maxWidthClass = "max-w-[200px]",
}: {
  label: string;
  values: string[];
  formattedValues: string[];
  maxWidthClass?: string;
}) {
  const displayText = formattedValues.join(", ");
  const hasShortenedToken = formattedValues.some((val, idx) => {
    return val !== values[idx];
  });
  const { ref, isOverflowing, checkOverflow } = useIsElementOverflowing(
    `${displayText}\0${maxWidthClass}`,
    hasShortenedToken,
  );
  const shouldShowTooltip = hasShortenedToken || isOverflowing;

  const chipNode = (
    <span
      onMouseEnter={checkOverflow}
      className={`inline-flex ${maxWidthClass} items-center gap-1 rounded-md border border-border bg-surface-secondary/70 px-2 py-0.5 text-xs`}
    >
      <span className="shrink-0 font-semibold text-muted">{label}</span>
      <span ref={ref} className="os-mono min-w-0 truncate text-foreground">
        {displayText}
      </span>
    </span>
  );

  if (!shouldShowTooltip) {
    return chipNode;
  }

  return (
    <Tooltip
      delay={TABLE_TOOLTIP_CONFIG.openDelayMs}
      closeDelay={TABLE_TOOLTIP_CONFIG.closeDelayMs}
    >
      <Tooltip.Trigger className="inline-flex max-w-full min-w-0 cursor-default rounded-md outline-none">
        {chipNode}
      </Tooltip.Trigger>
      <Tooltip.Content
        showArrow
        placement="top"
        className={TABLE_TOOLTIP_CONFIG.contentClassName}
      >
        <Tooltip.Arrow />
        <div className="flex max-w-[320px] flex-col gap-1">
          <div className="flex items-center justify-between gap-2 text-[11px] font-semibold text-muted">
            <span>{label}</span>
            {values.length > 1 ? (
              <span className="os-num">{values.length}</span>
            ) : null}
          </div>
          <div className="os-mono max-h-52 overflow-y-auto whitespace-pre-wrap wrap-anywhere text-xs text-overlay-foreground">
            {values.join(", ")}
          </div>
        </div>
      </Tooltip.Content>
    </Tooltip>
  );
}

function MatchChipGroup({
  items,
  emptyLabel,
  chipMaxWidthClass = "max-w-[200px]",
}: {
  items: Array<{ key: string; values: string[] }>;
  emptyLabel: string;
  chipMaxWidthClass?: string;
}) {
  const active = items.filter((item) => item.values.length > 0);
  if (active.length === 0) {
    return <span className="whitespace-nowrap text-xs text-muted">{emptyLabel}</span>;
  }
  return (
    <div className="flex flex-wrap gap-1.5">
      {active.map(({ key, values }) => {
        const formatted = values.map((v) =>
          key === "GeoIP" || key === "GeoSite" ? formatGeoToken(v) : v,
        );
        return (
          <MatchChip
            key={key}
            label={key}
            values={values}
            formattedValues={formatted}
            maxWidthClass={chipMaxWidthClass}
          />
        );
      })}
    </div>
  );
}

export function RulesPage({
  rules,
  gateways,
  globalCfg,
  stats,
  onChange,
}: RulesPageProps) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<{
    isNew: boolean;
    draft: RuleConfig;
  } | null>(null);
  const [modalTab, setModalTab] = useState("general");
  const [submitAttempted, setSubmitAttempted] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<RuleConfig | null>(null);

  const gatewayNameMap = useMemo(() => {
    const map: Record<string, string> = {};
    for (const gw of gateways) {
      map[gw.id] = gw.name || gw.id;
    }
    return map;
  }, [gateways]);

  const sortedAndFiltered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...rules]
      .sort((a, b) => a.priority - b.priority)
      .filter((r) => {
        if (!q) return true;
        const hay = [
          r.name,
          r.id,
          r.action,
          r.gateway,
          gatewayNameMap[r.gateway] || "",
          r.proto,
          ...r.geoip,
          ...r.geosite,
          ...r.domain,
          ...r.dst_ip,
          ...r.dst_ip6,
          ...r.dst_port,
          ...r.src_mac,
          ...r.src_ip,
          ...r.src_ip6,
        ]
          .join(" ")
          .toLowerCase();
        return hay.includes(q);
      });
  }, [rules, query, gatewayNameMap]);

  const defaultLabel =
    globalCfg.default_policy === "direct"
      ? t("Direct WAN")
      : gatewayNameMap[globalCfg.default_policy] || globalCfg.default_policy;

  const modalErrors = useMemo(() => {
    if (!editing) return {} as Record<string, string>;
    const errs: Record<string, string> = {};
    if (editing.draft.action === "gateway" && !editing.draft.gateway.trim()) {
      errs.gateway = t(
        'Target Gateway is required when Action is "Route via Gateway".',
      );
    }
    return errs;
  }, [editing, t]);

  const openAdd = () => {
    setModalTab("general");
    setSubmitAttempted(false);
    setEditing({ isNew: true, draft: createBlankRule(rules, gateways) });
  };

  const openEdit = (rule: RuleConfig) => {
    setModalTab("general");
    setSubmitAttempted(false);
    setEditing({ isNew: false, draft: { ...rule } });
  };

  const updateDraft = <K extends keyof RuleConfig>(
    key: K,
    val: RuleConfig[K],
  ) => {
    setEditing((prev) =>
      prev ? { ...prev, draft: { ...prev.draft, [key]: val } } : null,
    );
  };

  const handleSaveModal = () => {
    if (!editing) return;
    setSubmitAttempted(true);
    if (Object.keys(modalErrors).length > 0) {
      setModalTab("general");
      return;
    }
    const cleaned: RuleConfig = {
      ...editing.draft,
      name: editing.draft.name.trim(),
      priority: Math.max(0, Math.round(editing.draft.priority)),
      gateway:
        editing.draft.action === "gateway" ? editing.draft.gateway.trim() : "",
    };
    if (editing.isNew) {
      onChange([...rules, cleaned]);
    } else {
      onChange(rules.map((r) => (r.id === cleaned.id ? cleaned : r)));
    }
    setEditing(null);
  };

  const toggleEnabled = (id: string, enabled: boolean) => {
    onChange(rules.map((r) => (r.id === id ? { ...r, enabled } : r)));
  };

  const moveRule = (id: string, direction: -1 | 1) => {
    const ordered = [...rules].sort((a, b) => a.priority - b.priority);
    const idx = ordered.findIndex((r) => r.id === id);
    const targetIdx = idx + direction;
    if (idx < 0 || targetIdx < 0 || targetIdx >= ordered.length) return;
    const swapped = [...ordered];
    const [moved] = swapped.splice(idx, 1);
    swapped.splice(targetIdx, 0, moved);
    const renumbered = swapped.map((r, i) => ({
      ...r,
      priority: (i + 1) * 10,
    }));
    onChange(renumbered);
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="m-0 text-base font-semibold text-foreground">
            {t("Split-Routing Rules")}
          </h2>
          <p className="mt-1 text-sm text-muted">
            {t(
              "Evaluated in ascending priority order after Per-Device Direct Bypass. Unmatched traffic falls through to Default Policy.",
            )}
          </p>
        </div>
        <Button
          type="button"
          size="sm"
          variant="primary"
          onPress={openAdd}
          className="gap-1.5"
        >
          <Plus aria-hidden="true" className="size-4" />
          {t("Add Rule")}
        </Button>
      </div>

      <Card className="overflow-hidden border border-border bg-surface p-0 shadow-xs">
        <Card.Header className="flex flex-row flex-wrap items-center justify-between gap-3 border-b border-border bg-surface-secondary/45 px-4 py-3">
          <div className="flex items-center gap-2">
            <GitFork aria-hidden="true" className="size-4 text-accent" />
            <Card.Title className="text-sm font-semibold">
              {t("Routing Rules")}
            </Card.Title>
            <Chip size="sm" variant="secondary" className="os-num">
              <Chip.Label>{rules.length}</Chip.Label>
            </Chip>
          </div>

          <search className="w-full sm:w-72">
            <div className="relative flex items-center">
              <Search
                aria-hidden="true"
                className="pointer-events-none absolute start-2.5 size-3.5 text-muted"
              />
              <Input
                type="search"
                aria-label={t("Filter rules...")}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("Filter rules...")}
                className="w-full ps-8 text-sm"
              />
            </div>
          </search>
        </Card.Header>

        <Card.Content className="p-0">
          {sortedAndFiltered.length === 0 ? (
            <div className="px-4 py-10 text-center text-sm text-muted">
              {t("No split-routing rules configured.")}
            </div>
          ) : (
            <Table className="os-dense-table">
              <Table.ScrollContainer className="os-scroll-area">
                <Table.Content
                  aria-label={t("Routing Rules")}
                  className="min-w-[820px]"
                >
                  <Table.Header>
                    <Table.Column id="enabled" className="w-14 whitespace-nowrap">
                      {t("Enabled")}
                    </Table.Column>
                    <Table.Column id="priority" className="w-16 whitespace-nowrap">
                      {t("Priority")}
                    </Table.Column>
                    <Table.Column isRowHeader id="name" className="whitespace-nowrap">
                      {t("Rule Name")}
                    </Table.Column>
                    <Table.Column id="action" className="whitespace-nowrap">
                      {t("Action")}
                    </Table.Column>
                    <Table.Column id="proto" className="whitespace-nowrap">
                      {t("Protocol")}
                    </Table.Column>
                    <Table.Column id="dst" className="whitespace-nowrap">
                      {t("Destination Summary")}
                    </Table.Column>
                    <Table.Column id="src" className="whitespace-nowrap">
                      {t("Source Summary")}
                    </Table.Column>
                    <Table.Column id="hits" className="text-end whitespace-nowrap">
                      {t("Hits")}
                    </Table.Column>
                    <Table.Column id="actions" className="text-end whitespace-nowrap">
                      {t("Actions")}
                    </Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {sortedAndFiltered.map((rule, rowIdx) => (
                      <Table.Row key={rule.id} id={rule.id}>
                        <Table.Cell className="whitespace-nowrap">
                          <Switch
                            size="sm"
                            aria-label={`${t("Enabled")} ${rule.name || rule.id}`}
                            isSelected={rule.enabled}
                            onChange={(checked) =>
                              toggleEnabled(rule.id, checked)
                            }
                          >
                            <Switch.Content>
                              <Switch.Control>
                                <Switch.Thumb />
                              </Switch.Control>
                            </Switch.Content>
                          </Switch>
                        </Table.Cell>
                        <Table.Cell className="whitespace-nowrap">
                          <code className="os-code-pill os-num whitespace-nowrap">
                            {rule.priority}
                          </code>
                        </Table.Cell>
                        <Table.Cell>
                          <TruncatedText
                            text={rule.name || rule.id}
                            className="max-w-[160px] text-sm font-medium text-foreground"
                          />
                        </Table.Cell>
                        <Table.Cell>
                          {rule.action === "direct" ? (
                            <StatusChip
                              label={t("Direct WAN")}
                              tone="success"
                              dot
                            />
                          ) : !rule.gateway ? (
                            <StatusChip
                              label={t("Gateway (Unassigned)")}
                              tone="warning"
                            />
                          ) : (
                            <StatusChip
                              label={t(
                                "Gateway: %s",
                                gatewayNameMap[rule.gateway] || rule.gateway,
                              )}
                              tone="accent"
                              dot
                              truncateMaxWidthClass="max-w-[155px]"
                            />
                          )}
                        </Table.Cell>
                        <Table.Cell className="whitespace-nowrap">
                          <code className="os-code-pill whitespace-nowrap uppercase">
                            {rule.proto === "all"
                              ? t("All")
                              : rule.proto === "tcpudp"
                                ? "TCP+UDP"
                                : rule.proto}
                          </code>
                        </Table.Cell>
                        <Table.Cell>
                          <MatchChipGroup
                            emptyLabel={t("Any Destination")}
                            chipMaxWidthClass="max-w-[200px]"
                            items={[
                              { key: "GeoIP", values: rule.geoip },
                              { key: "GeoSite", values: rule.geosite },
                              { key: t("Domain"), values: rule.domain },
                              { key: "IPv4", values: rule.dst_ip },
                              { key: "IPv6", values: rule.dst_ip6 },
                              { key: t("Port"), values: rule.dst_port },
                            ]}
                          />
                        </Table.Cell>
                        <Table.Cell>
                          <MatchChipGroup
                            emptyLabel={t("Any Source")}
                            chipMaxWidthClass="max-w-[140px]"
                            items={[
                              { key: "MAC", values: rule.src_mac },
                              { key: "IPv4", values: rule.src_ip },
                              { key: "IPv6", values: rule.src_ip6 },
                            ]}
                          />
                        </Table.Cell>
                        <Table.Cell className="os-num text-end whitespace-nowrap">
                          {(() => {
                            const pkts = stats?.rule_packets?.[rule.id] || 0;
                            const bytes = stats?.rule_bytes?.[rule.id] || 0;
                            if (pkts === 0 && bytes === 0) {
                              return (
                                <span className="text-xs text-muted">
                                  {t("No hits yet")}
                                </span>
                              );
                            }
                            return (
                              <div className="flex flex-col items-end">
                                <span className="text-xs font-medium text-foreground">
                                  {formatBytes(bytes)}
                                </span>
                                <span className="text-[11px] text-muted">
                                  {t("%s pkts", pkts.toLocaleString())}
                                </span>
                              </div>
                            );
                          })()}
                        </Table.Cell>
                        <Table.Cell className="whitespace-nowrap">
                          <div className="flex items-center justify-end gap-0.5">
                            {!query.trim() ? (
                              <>
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="ghost"
                                  isIconOnly
                                  isDisabled={rowIdx === 0}
                                  aria-label={`${t("Move up")} ${rule.name || rule.id}`}
                                  onPress={() => moveRule(rule.id, -1)}
                                >
                                  <ArrowUp aria-hidden="true" className="size-3.5" />
                                </Button>
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="ghost"
                                  isIconOnly
                                  isDisabled={rowIdx === sortedAndFiltered.length - 1}
                                  aria-label={`${t("Move down")} ${rule.name || rule.id}`}
                                  onPress={() => moveRule(rule.id, 1)}
                                >
                                  <ArrowDown aria-hidden="true" className="size-3.5" />
                                </Button>
                              </>
                            ) : null}
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              isIconOnly
                              aria-label={`${t("Edit")} ${rule.name || rule.id}`}
                              onPress={() => openEdit(rule)}
                            >
                              <Pencil aria-hidden="true" className="size-4" />
                            </Button>
                            <Button
                              type="button"
                              size="sm"
                              variant="danger-soft"
                              isIconOnly
                              aria-label={`${t("Delete")} ${rule.name || rule.id}`}
                              onPress={() => setDeleteTarget(rule)}
                            >
                              <Trash2 aria-hidden="true" className="size-4" />
                            </Button>
                          </div>
                        </Table.Cell>
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table.Content>
              </Table.ScrollContainer>
            </Table>
          )}
        </Card.Content>

        <Card.Footer className="flex flex-wrap items-center justify-between gap-2 border-t border-border bg-surface-secondary/35 px-4 py-2.5 text-xs">
          <span className="text-muted">
            {t("Default fallback after all rules")}:
          </span>
          <StatusChip
            label={defaultLabel}
            tone={globalCfg.default_policy === "direct" ? "success" : "accent"}
            dot
          />
        </Card.Footer>
      </Card>

      {/* Add / Edit Rule Modal */}
      <Modal>
        <Modal.Backdrop
          isOpen={Boolean(editing)}
          onOpenChange={(open) => {
            if (!open) setEditing(null);
          }}
        >
          <Modal.Container placement="center" size="lg">
            <Modal.Dialog className="max-h-[88vh] sm:max-w-2xl">
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>
                  {editing?.isNew
                    ? t("Add Rule")
                    : editing?.draft.name
                      ? t("Edit Rule: %s", editing.draft.name)
                      : t("Edit Rule")}
                </Modal.Heading>
              </Modal.Header>

              {editing ? (
                <Modal.Body className="flex flex-col gap-4 overflow-y-auto px-5 py-4">
                  <Tabs
                    selectedKey={modalTab}
                    onSelectionChange={(key) => setModalTab(String(key))}
                    className="w-full"
                  >
                    <Tabs.ListContainer className="w-fit max-w-full overflow-hidden rounded-full bg-surface-secondary">
                      <Tabs.List
                        aria-label={t("Split-Routing Rules")}
                        className="inline-flex min-w-max gap-1 p-1"
                      >
                        <Tabs.Tab id="general" className="w-auto shrink-0 px-3.5 py-1.5 text-xs whitespace-nowrap">
                          {t("General")}
                          <Tabs.Indicator />
                        </Tabs.Tab>
                        <Tabs.Tab
                          id="destination"
                          className="w-auto shrink-0 px-3.5 py-1.5 text-xs whitespace-nowrap"
                        >
                          {t("Destination Match")}
                          <Tabs.Indicator />
                        </Tabs.Tab>
                        <Tabs.Tab id="source" className="w-auto shrink-0 px-3.5 py-1.5 text-xs whitespace-nowrap">
                          {t("Source Match")}
                          <Tabs.Indicator />
                        </Tabs.Tab>
                      </Tabs.List>
                    </Tabs.ListContainer>

                    {/* General Tab */}
                    <Tabs.Panel
                      id="general"
                      className="flex flex-col gap-4 pt-4"
                    >
                      <div className="flex items-center justify-between rounded-lg border border-border bg-surface-secondary/40 px-3.5 py-2.5">
                        <span className="text-sm font-medium text-foreground">
                          {t("Enabled")}
                        </span>
                        <Switch
                          aria-label={t("Enabled")}
                          isSelected={editing.draft.enabled}
                          onChange={(checked) => updateDraft("enabled", checked)}
                        >
                          <Switch.Content>
                            <Switch.Control>
                              <Switch.Thumb />
                            </Switch.Control>
                          </Switch.Content>
                        </Switch>
                      </div>

                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                        <TextField
                          name="rule_priority"
                          value={String(editing.draft.priority)}
                          onChange={(v) =>
                            updateDraft("priority", Number.parseInt(v, 10) || 0)
                          }
                        >
                          <Label>{t("Priority")}</Label>
                          <Input
                            type="text"
                            inputMode="numeric"
                            className="os-mono text-sm"
                          />
                        </TextField>

                        <div className="sm:col-span-2">
                          <TextField
                            name="rule_name"
                            value={editing.draft.name}
                            onChange={(v) => updateDraft("name", v)}
                          >
                            <Label>{t("Rule Name")}</Label>
                            <Input placeholder="China Direct" />
                          </TextField>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                        <Select
                          name="rule_action"
                          value={editing.draft.action}
                          onChange={(val) =>
                            updateDraft(
                              "action",
                              String(val || "gateway") as RuleConfig["action"],
                            )
                          }
                        >
                          <Label>{t("Action")}</Label>
                          <Select.Trigger>
                            <Select.Value />
                            <Select.Indicator />
                          </Select.Trigger>
                          <Select.Popover>
                            <ListBox>
                              <ListBox.Item
                                id="direct"
                                textValue={t("Direct WAN")}
                              >
                                {t("Direct WAN")}
                                <ListBox.ItemIndicator />
                              </ListBox.Item>
                              <ListBox.Item
                                id="gateway"
                                textValue={t("Route via Gateway")}
                              >
                                {t("Route via Gateway")}
                                <ListBox.ItemIndicator />
                              </ListBox.Item>
                            </ListBox>
                          </Select.Popover>
                        </Select>

                        <Select
                          name="rule_proto"
                          value={editing.draft.proto}
                          onChange={(val) =>
                            updateDraft(
                              "proto",
                              String(val || "all") as RuleConfig["proto"],
                            )
                          }
                        >
                          <Label>{t("Protocol")}</Label>
                          <Select.Trigger>
                            <Select.Value />
                            <Select.Indicator />
                          </Select.Trigger>
                          <Select.Popover>
                            <ListBox>
                              <ListBox.Item id="all" textValue={t("All")}>
                                {t("All")}
                                <ListBox.ItemIndicator />
                              </ListBox.Item>
                              <ListBox.Item id="tcp" textValue="TCP">
                                TCP
                                <ListBox.ItemIndicator />
                              </ListBox.Item>
                              <ListBox.Item id="udp" textValue="UDP">
                                UDP
                                <ListBox.ItemIndicator />
                              </ListBox.Item>
                              <ListBox.Item id="tcpudp" textValue="TCP + UDP">
                                TCP + UDP
                                <ListBox.ItemIndicator />
                              </ListBox.Item>
                              <ListBox.Item id="icmp" textValue="ICMP">
                                ICMP
                                <ListBox.ItemIndicator />
                              </ListBox.Item>
                            </ListBox>
                          </Select.Popover>
                        </Select>
                      </div>

                      {editing.draft.action === "gateway" ? (
                        <Select
                          name="rule_gateway"
                          value={editing.draft.gateway || null}
                          isInvalid={
                            submitAttempted && Boolean(modalErrors.gateway)
                          }
                          isRequired
                          onChange={(val) =>
                            updateDraft("gateway", String(val || ""))
                          }
                        >
                          <Label>{t("Target Gateway")}</Label>
                          <Select.Trigger>
                            <Select.Value />
                            <Select.Indicator />
                          </Select.Trigger>
                          <Select.Popover>
                            <ListBox>
                              {gateways.map((gw) => {
                                const lbl = `${gw.name || gw.id} (${gw.id})`;
                                return (
                                  <ListBox.Item
                                    key={gw.id}
                                    id={gw.id}
                                    textValue={lbl}
                                  >
                                    {lbl}
                                    <ListBox.ItemIndicator />
                                  </ListBox.Item>
                                );
                              })}
                            </ListBox>
                          </Select.Popover>
                          {submitAttempted && modalErrors.gateway ? (
                            <FieldError>{modalErrors.gateway}</FieldError>
                          ) : null}
                        </Select>
                      ) : null}
                    </Tabs.Panel>

                    {/* Destination Match Tab */}
                    <Tabs.Panel
                      id="destination"
                      className="flex flex-col gap-4 pt-4"
                    >
                      <TagListEditor
                        label={t("GeoIP Tags / Sources")}
                        description={t(
                          "Supports built-in tags (cn, openai), remote URLs (https://...), or local files (file:/etc/opensplit/...).",
                        )}
                        values={editing.draft.geoip}
                        onChange={(v) => updateDraft("geoip", v)}
                        suggestions={GEOIP_SUGGESTIONS}
                        placeholder="cn / https://example.com/cidr.list"
                        validateItem={(v) =>
                          isValidGeoSource(v)
                            ? null
                            : t(
                                "Invalid source: use a tag name, http(s):// URL, url:https://..., or file:/path.",
                              )
                        }
                      />
                      <TagListEditor
                        label={t("GeoSite Tags / Sources")}
                        description={t(
                          "Supports built-in tags (cn, openai), remote URLs (https://...), or local files (file:/etc/opensplit/...).",
                        )}
                        values={editing.draft.geosite}
                        onChange={(v) => updateDraft("geosite", v)}
                        suggestions={GEOSITE_SUGGESTIONS}
                        placeholder="cn / https://example.com/domains.list"
                        validateItem={(v) =>
                          isValidGeoSource(v)
                            ? null
                            : t(
                                "Invalid source: use a tag name, http(s):// URL, url:https://..., or file:/path.",
                              )
                        }
                      />
                      <TagListEditor
                        label={t("Custom Domains")}
                        values={editing.draft.domain}
                        onChange={(v) => updateDraft("domain", v)}
                        placeholder="openai.com"
                      />
                      <TagListEditor
                        label={t("Destination IPv4 / CIDR")}
                        values={editing.draft.dst_ip}
                        onChange={(v) => updateDraft("dst_ip", v)}
                        placeholder="1.1.1.0/24"
                        validateItem={(v) =>
                          isValidCidr4(v)
                            ? null
                            : t(
                                "Must be a valid IPv4 address or CIDR (e.g. 1.1.1.0/24).",
                              )
                        }
                      />
                      <TagListEditor
                        label={t("Destination IPv6 / CIDR")}
                        values={editing.draft.dst_ip6}
                        onChange={(v) => updateDraft("dst_ip6", v)}
                        placeholder="2606:4700::/32"
                        validateItem={(v) =>
                          isValidCidr6(v)
                            ? null
                            : t(
                                "Must be a valid IPv6 address or CIDR (e.g. 2606:4700::/32).",
                              )
                        }
                      />
                      <TagListEditor
                        label={t("Destination Ports")}
                        values={editing.draft.dst_port}
                        onChange={(v) => updateDraft("dst_port", v)}
                        placeholder="443 or 8000-8999"
                        validateItem={(v) => {
                          const err = validatePortExpr(v);
                          return err ? t(err) : null;
                        }}
                      />
                    </Tabs.Panel>

                    {/* Source Match Tab */}
                    <Tabs.Panel id="source" className="flex flex-col gap-4 pt-4">
                      <TagListEditor
                        label={t("Source MAC Addresses")}
                        values={editing.draft.src_mac}
                        onChange={(v) =>
                          updateDraft(
                            "src_mac",
                            v.map((m) => m.toLowerCase()),
                          )
                        }
                        placeholder="aa:bb:cc:dd:ee:ff"
                        validateItem={(v) =>
                          isValidMac(v)
                            ? null
                            : t(
                                "Must be a valid MAC address (e.g. aa:bb:cc:dd:ee:ff).",
                              )
                        }
                      />
                      <TagListEditor
                        label={t("Source IPv4 / CIDR")}
                        values={editing.draft.src_ip}
                        onChange={(v) => updateDraft("src_ip", v)}
                        placeholder="192.168.1.0/24"
                        validateItem={(v) =>
                          isValidCidr4(v)
                            ? null
                            : t(
                                "Must be a valid IPv4 address or CIDR (e.g. 1.1.1.0/24).",
                              )
                        }
                      />
                      <TagListEditor
                        label={t("Source IPv6 / CIDR")}
                        values={editing.draft.src_ip6}
                        onChange={(v) => updateDraft("src_ip6", v)}
                        placeholder="fd00::/64"
                        validateItem={(v) =>
                          isValidCidr6(v)
                            ? null
                            : t(
                                "Must be a valid IPv6 address or CIDR (e.g. 2606:4700::/32).",
                              )
                        }
                      />
                    </Tabs.Panel>
                  </Tabs>
                </Modal.Body>
              ) : null}

              <Modal.Footer>
                <Button
                  type="button"
                  variant="secondary"
                  onPress={() => setEditing(null)}
                >
                  {t("Cancel")}
                </Button>
                <Button
                  type="button"
                  variant="primary"
                  onPress={handleSaveModal}
                >
                  {t("Confirm")}
                </Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>
      </Modal>

      <ConfirmDialog
        isOpen={Boolean(deleteTarget)}
        title={t("Delete")}
        message={t(
          'Delete rule "%s"?',
          deleteTarget?.name || deleteTarget?.id || "",
        )}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (deleteTarget) {
            onChange(rules.filter((r) => r.id !== deleteTarget.id));
          }
        }}
      />
    </div>
  );
}
