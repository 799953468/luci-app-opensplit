import {
  Alert,
  Button,
  Card,
  Chip,
  Description,
  FieldError,
  Input,
  Label,
  ListBox,
  Modal,
  Select,
  Spinner,
  Switch,
  Table,
  Tabs,
  TextField,
} from "@heroui/react";
import { Pencil, Plus, Router, Search, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { StatusChip } from "../components/StatusPill";
import {
  TruncatedCodePill,
  TruncatedText,
} from "../components/TruncatedText";
import { useI18n } from "../i18n";
import type {
  GatewayConfig,
  GlobalConfig,
  NeighborDevice,
  NetworkInterfaceInfo,
  ResolveGatewayV6Response,
} from "../types/opensplit";
import {
  isLinkLocalV6,
  isValidDnsServer,
  isValidIpv4,
  isValidIpv6,
  isValidMac,
  validateFwmark,
  validateGatewayId,
  validateRtTable,
} from "../utils/validators";

interface GatewaysPageProps {
  gateways: GatewayConfig[];
  globalCfg: GlobalConfig;
  interfaces: NetworkInterfaceInfo[];
  neighbors: NeighborDevice[];
  onChange: (next: GatewayConfig[]) => void;
  onResolveV6: (
    ipv4: string,
    iface: string,
    mac: string,
  ) => Promise<ResolveGatewayV6Response>;
  onToast: (
    title: string,
    variant?: "default" | "accent" | "success" | "warning" | "danger",
    description?: string,
  ) => void;
}

function createBlankGateway(existing: GatewayConfig[]): GatewayConfig {
  let idx = existing.length + 1;
  while (existing.some((g) => g.id === `gw_${idx}`)) {
    idx++;
  }
  return {
    id: `gw_${idx}`,
    enabled: true,
    name: "",
    ipv4: "",
    ipv6: "auto",
    iface: "lan4",
    mac: "",
    topology: "auto",
    dns_server: "",
    priority: (existing.length + 1) * 100,
    rt_table: "",
    fwmark: "",
    fallback_gateway: "direct",
    ipv6_failover_independent: true,
    check_type: "tcp",
    check_target_v4: "",
    check_target_v6: "",
    check_interval: 10,
    check_timeout: 3,
    fail_threshold: 3,
    recover_threshold: 2,
  };
}

export function GatewaysPage({
  gateways,
  globalCfg,
  interfaces,
  neighbors,
  onChange,
  onResolveV6,
  onToast,
}: GatewaysPageProps) {
  const { t } = useI18n();
  const [editing, setEditing] = useState<{
    isNew: boolean;
    draft: GatewayConfig;
  } | null>(null);
  const [modalTab, setModalTab] = useState("network");
  const [isLookingUpV6, setIsLookingUpV6] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<GatewayConfig | null>(null);
  const [submitAttempted, setSubmitAttempted] = useState(false);

  const ifaceSuggestions = useMemo(() => {
    const set = new Set<string>(["br-lan", "lan4"]);
    for (const iface of interfaces) {
      if (iface.l3_device) set.add(iface.l3_device);
      if (iface.device) set.add(iface.device);
    }
    return Array.from(set).sort();
  }, [interfaces]);

  const validateDraft = (
    draft: GatewayConfig,
    isNew: boolean,
  ): Record<string, string> => {
    const errs: Record<string, string> = {};
    if (isNew) {
      const idErr = validateGatewayId(draft.id);
      if (idErr) {
        errs.id = t(idErr);
      } else if (gateways.some((g) => g.id === draft.id.trim())) {
        errs.id = t("Gateway ID already exists.");
      }
    }
    const v4 = draft.ipv4.trim();
    if (v4 && !isValidIpv4(v4)) {
      errs.ipv4 = t("Must be a valid IPv4 address.");
    }
    const v6 = draft.ipv6.trim();
    if (v6) {
      if (v6.toLowerCase() === "auto") {
        if (!v4 && !draft.mac.trim()) {
          errs.ipv6 = t(
            'IPv4 Next-Hop or Gateway MAC Address is required when IPv6 Next-Hop is set to "auto".',
          );
        }
      } else if (!isValidIpv6(v6)) {
        errs.ipv6 = t(
          'Must be a valid IPv6 address, "auto", or empty to disable IPv6.',
        );
      }
    }
    if (isLinkLocalV6(v6) && !draft.iface.trim()) {
      errs.iface = t(
        "Egress Interface is mandatory when IPv6 Next-Hop is a link-local (fe80::) address.",
      );
    }
    if (draft.mac.trim() && !isValidMac(draft.mac)) {
      errs.mac = t("Must be a valid MAC address (e.g. aa:bb:cc:dd:ee:ff).");
    }
    const dnsSrv = draft.dns_server.trim();
    if (dnsSrv && dnsSrv.toLowerCase() !== "auto" && !isValidDnsServer(dnsSrv)) {
      errs.dns_server = t(
        'Must be empty, "auto", or a valid IPv4/IPv6 DNS server with optional port (e.g. 10.10.10.2#1053 or 8.8.8.8#53).',
      );
    }
    const rtErr = validateRtTable(draft.rt_table);
    if (rtErr) errs.rt_table = t(rtErr);

    const fwErr = validateFwmark(
      draft.fwmark,
      globalCfg.mark_mask || "0x00ff0000",
      globalCfg.direct_mark || "0x00fe0000",
    );
    if (fwErr) {
      errs.fwmark = t(fwErr.key, ...(fwErr.args || []));
    }

    if (!Number.isFinite(draft.check_interval) || draft.check_interval < 2) {
      errs.check_interval = t("Probe Interval must be at least 2 seconds.");
    }
    if (
      !Number.isFinite(draft.check_timeout) ||
      draft.check_timeout < 1 ||
      draft.check_timeout > 60
    ) {
      errs.check_timeout = t("Timeout must be at least 1 second.");
    } else if (draft.check_timeout > draft.check_interval) {
      errs.check_timeout = t(
        "Probe Timeout cannot be greater than Probe Interval.",
      );
    }
    if (!Number.isFinite(draft.fail_threshold) || draft.fail_threshold < 1) {
      errs.fail_threshold = t("Threshold must be at least 1.");
    }
    if (
      !Number.isFinite(draft.recover_threshold) ||
      draft.recover_threshold < 1
    ) {
      errs.recover_threshold = t("Threshold must be at least 1.");
    }
    return errs;
  };

  const modalErrors = useMemo(
    () => (editing ? validateDraft(editing.draft, editing.isNew) : {}),
    [editing, gateways, globalCfg.mark_mask, globalCfg.direct_mark, t],
  );

  const openAdd = () => {
    setModalTab("network");
    setSubmitAttempted(false);
    setEditing({ isNew: true, draft: createBlankGateway(gateways) });
  };

  const openEdit = (gw: GatewayConfig) => {
    setModalTab("network");
    setSubmitAttempted(false);
    setEditing({ isNew: false, draft: { ...gw } });
  };

  const updateDraft = <K extends keyof GatewayConfig>(
    key: K,
    val: GatewayConfig[K],
  ) => {
    setEditing((prev) =>
      prev ? { ...prev, draft: { ...prev.draft, [key]: val } } : null,
    );
  };

  const handleLookupV6 = async () => {
    if (!editing) return;
    const v4 = editing.draft.ipv4.trim();
    if (!v4 || !isValidIpv4(v4)) {
      onToast(t("Please enter a valid IPv4 Next-Hop address first."), "warning");
      return;
    }
    setIsLookingUpV6(true);
    try {
      const res = await onResolveV6(
        v4,
        editing.draft.iface.trim(),
        editing.draft.mac.trim(),
      );
      if (res.ok && res.ipv6) {
        setEditing((prev) =>
          prev
            ? {
                ...prev,
                draft: {
                  ...prev.draft,
                  ipv6: res.ipv6 || prev.draft.ipv6,
                  iface: prev.draft.iface.trim()
                    ? prev.draft.iface
                    : res.iface || prev.draft.iface,
                  mac: prev.draft.mac.trim()
                    ? prev.draft.mac
                    : res.mac || prev.draft.mac,
                },
              }
            : null,
        );
        const others = (res.candidates || []).filter((c) => c !== res.ipv6);
        onToast(
          t("Resolved IPv6 %s (%s) from %s.", res.ipv6, res.scope || "unknown", v4),
          "success",
          others.length > 0
            ? t("Other candidates: %s", others.join(", "))
            : undefined,
        );
      } else {
        onToast(
          res.error ||
            t(
              'Could not find an IPv6 neighbor for %s. Ensure the gateway is reachable and has IPv6 enabled, or set IPv6 Next-Hop to "auto" to retry automatically.',
              v4,
            ),
          "warning",
        );
      }
    } catch (err) {
      onToast(
        t("IPv6 lookup failed: %s", err instanceof Error ? err.message : String(err)),
        "danger",
      );
    } finally {
      setIsLookingUpV6(false);
    }
  };

  const handleSaveModal = () => {
    if (!editing) return;
    setSubmitAttempted(true);
    if (Object.keys(modalErrors).length > 0) {
      // Switch to tab containing first error
      const netKeys = ["id", "ipv4", "ipv6", "iface", "mac", "dns_server"];
      const routeKeys = ["rt_table", "fwmark"];
      const firstErrKey = Object.keys(modalErrors)[0];
      if (netKeys.includes(firstErrKey)) setModalTab("network");
      else if (routeKeys.includes(firstErrKey)) setModalTab("routing");
      else setModalTab("health");
      return;
    }

    const cleaned: GatewayConfig = {
      ...editing.draft,
      id: editing.draft.id.trim(),
      name: editing.draft.name.trim(),
      ipv4: editing.draft.ipv4.trim(),
      ipv6:
        editing.draft.ipv6.trim().toLowerCase() === "auto"
          ? "auto"
          : editing.draft.ipv6.trim(),
      iface: editing.draft.iface.trim(),
      mac: editing.draft.mac.trim().toLowerCase(),
      dns_server:
        editing.draft.dns_server.trim().toLowerCase() === "auto"
          ? ""
          : editing.draft.dns_server.trim(),
      rt_table: editing.draft.rt_table.trim(),
      fwmark: editing.draft.fwmark.trim(),
      check_target_v4: editing.draft.check_target_v4.trim(),
      check_target_v6: editing.draft.check_target_v6.trim(),
    };

    if (editing.isNew) {
      onChange([...gateways, cleaned]);
    } else {
      onChange(gateways.map((g) => (g.id === cleaned.id ? cleaned : g)));
    }
    setEditing(null);
  };

  const toggleEnabled = (id: string, enabled: boolean) => {
    onChange(gateways.map((g) => (g.id === id ? { ...g, enabled } : g)));
  };

  const handleDelete = (gw: GatewayConfig) => {
    onChange(gateways.filter((g) => g.id !== gw.id));
  };

  const isSingleArmEffective = (draft: GatewayConfig) =>
    draft.topology === "single-arm" ||
    (draft.topology === "auto" &&
      globalCfg.lan_ifaces.includes(draft.iface.trim()));

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="m-0 text-base font-semibold text-foreground">
            {t("Bypass Gateways")}
          </h2>
          <p className="mt-1 text-sm text-muted">
            {t(
              "Define one or more bypass / side-router gateways with dual-stack IPv4/IPv6 routing and independent health probing.",
            )}
          </p>
        </div>
        <Button type="button" size="sm" variant="primary" onPress={openAdd} className="gap-1.5">
          <Plus aria-hidden="true" className="size-4" />
          {t("Add Gateway")}
        </Button>
      </div>

      <Card className="overflow-hidden border border-border bg-surface p-0 shadow-xs">
        <Card.Header className="flex flex-row items-center justify-between border-b border-border bg-surface-secondary/45 px-4 py-3">
          <div className="flex items-center gap-2">
            <Router aria-hidden="true" className="size-4 text-accent" />
            <Card.Title className="text-sm font-semibold">
              {t("Configured Gateways")}
            </Card.Title>
          </div>
          <Chip size="sm" variant="secondary" className="os-num">
            <Chip.Label>{gateways.length}</Chip.Label>
          </Chip>
        </Card.Header>

        <Card.Content className="p-0">
          {gateways.length === 0 ? (
            <div className="px-4 py-10 text-center text-sm text-muted">
              {t("No gateways configured yet.")}
            </div>
          ) : (
            <Table className="os-dense-table">
              <Table.ScrollContainer className="os-scroll-area">
                <Table.Content
                  aria-label={t("Configured Gateways")}
                  className="min-w-[820px]"
                >
                  <Table.Header>
                    <Table.Column id="enabled" className="w-20">
                      {t("Enabled")}
                    </Table.Column>
                    <Table.Column isRowHeader id="name">
                      {t("Display Name")}
                    </Table.Column>
                    <Table.Column id="ipv4">{t("IPv4 Next-Hop")}</Table.Column>
                    <Table.Column id="ipv6">{t("IPv6 Next-Hop")}</Table.Column>
                    <Table.Column id="iface">
                      {t("Egress Interface")}
                    </Table.Column>
                    <Table.Column id="fallback">
                      {t("Fallback on Failover")}
                    </Table.Column>
                    <Table.Column id="probe">{t("Probe Method")}</Table.Column>
                    <Table.Column id="actions" className="text-end">
                      {t("Actions")}
                    </Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {gateways.map((gw) => {
                      const fbGw = gateways.find(
                        (item) => item.id === gw.fallback_gateway,
                      );
                      const fbLabel =
                        gw.fallback_gateway === "direct"
                          ? t("Direct WAN")
                          : fbGw
                            ? `${fbGw.name || fbGw.id} (${fbGw.id})`
                            : gw.fallback_gateway;
                      return (
                        <Table.Row key={gw.id} id={gw.id}>
                          <Table.Cell>
                            <Switch
                              size="sm"
                              aria-label={`${t("Enabled")} ${gw.name || gw.id}`}
                              isSelected={gw.enabled}
                              onChange={(checked) =>
                                toggleEnabled(gw.id, checked)
                              }
                            >
                              <Switch.Content>
                                <Switch.Control>
                                  <Switch.Thumb />
                                </Switch.Control>
                              </Switch.Content>
                            </Switch>
                          </Table.Cell>
                          <Table.Cell>
                            <div className="flex flex-col gap-0.5">
                              <TruncatedText
                                text={gw.name || gw.id}
                                className="max-w-[200px] text-sm font-medium text-foreground"
                              />
                              <TruncatedText
                                text={gw.id}
                                className="os-mono max-w-[200px] text-xs text-muted"
                                mono
                              />
                            </div>
                          </Table.Cell>
                          <Table.Cell className="whitespace-nowrap">
                            {gw.ipv4 ? (
                              <code className="os-code-pill whitespace-nowrap">{gw.ipv4}</code>
                            ) : (
                              <span className="text-xs text-muted">-</span>
                            )}
                          </Table.Cell>
                          <Table.Cell>
                            {gw.ipv6.trim().toLowerCase() === "auto" ? (
                              <StatusChip
                                label={t("Auto (from IPv4)")}
                                tone="accent"
                              />
                            ) : gw.ipv6 ? (
                              <TruncatedCodePill
                                text={gw.ipv6}
                                maxWidthClass="max-w-[200px]"
                              />
                            ) : (
                              <span className="text-xs text-muted">-</span>
                            )}
                          </Table.Cell>
                          <Table.Cell className="whitespace-nowrap">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <code className="os-code-pill whitespace-nowrap">
                                {gw.iface || "-"}
                              </code>
                              <span className="whitespace-nowrap text-xs text-muted">
                                {gw.topology === "single-arm"
                                  ? t("single-arm")
                                  : gw.topology === "dedicated"
                                    ? t("dedicated")
                                    : t("Auto")}
                              </span>
                            </div>
                          </Table.Cell>
                          <Table.Cell>
                            <TruncatedText
                              text={fbLabel}
                              className="max-w-[180px] text-xs text-foreground"
                            />
                          </Table.Cell>
                          <Table.Cell className="whitespace-nowrap">
                            <code className="os-code-pill whitespace-nowrap uppercase">
                              {gw.check_type}
                            </code>
                          </Table.Cell>
                          <Table.Cell>
                            <div className="flex items-center justify-end gap-1">
                              <Button
                                type="button"
                                size="sm"
                                variant="ghost"
                                isIconOnly
                                aria-label={`${t("Edit")} ${gw.name || gw.id}`}
                                onPress={() => openEdit(gw)}
                              >
                                <Pencil aria-hidden="true" className="size-4" />
                              </Button>
                              <Button
                                type="button"
                                size="sm"
                                variant="danger-soft"
                                isIconOnly
                                aria-label={`${t("Delete")} ${gw.name || gw.id}`}
                                onPress={() => setDeleteTarget(gw)}
                              >
                                <Trash2 aria-hidden="true" className="size-4" />
                              </Button>
                            </div>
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
      </Card>

      {/* Add / Edit Gateway Modal */}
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
                    ? t("Add Gateway")
                    : t(
                        "Edit Gateway: %s",
                        editing?.draft.name || editing?.draft.id || "",
                      )}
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
                        aria-label={t("Bypass Gateways")}
                        className="inline-flex min-w-max gap-1 p-1"
                      >
                        <Tabs.Tab id="network" className="w-auto shrink-0 px-3.5 py-1.5 text-xs whitespace-nowrap">
                          {t("Network & Topology")}
                          <Tabs.Indicator />
                        </Tabs.Tab>
                        <Tabs.Tab id="routing" className="w-auto shrink-0 px-3.5 py-1.5 text-xs whitespace-nowrap">
                          {t("Routing & Failover")}
                          <Tabs.Indicator />
                        </Tabs.Tab>
                        <Tabs.Tab id="health" className="w-auto shrink-0 px-3.5 py-1.5 text-xs whitespace-nowrap">
                          {t("Health Probe")}
                          <Tabs.Indicator />
                        </Tabs.Tab>
                      </Tabs.List>
                    </Tabs.ListContainer>

                    {/* Tab 1: Network & Topology */}
                    <Tabs.Panel
                      id="network"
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

                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                        <TextField
                          name="gw_id"
                          value={editing.draft.id}
                          isDisabled={!editing.isNew}
                          isInvalid={
                            (submitAttempted || Boolean(editing.draft.id)) &&
                            Boolean(modalErrors.id)
                          }
                          isRequired
                          onChange={(v) => updateDraft("id", v)}
                        >
                          <Label>{t("Gateway ID")}</Label>
                          <Input
                            placeholder="gw_main"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            className="os-mono text-sm"
                          />
                          {modalErrors.id ? (
                            <FieldError>{modalErrors.id}</FieldError>
                          ) : (
                            <Description className="text-xs text-muted">
                              {t("Unique UCI section identifier (e.g. gw_main).")}
                            </Description>
                          )}
                        </TextField>

                        <TextField
                          name="gw_name"
                          value={editing.draft.name}
                          onChange={(v) => updateDraft("name", v)}
                        >
                          <Label>{t("Display Name")}</Label>
                          <Input placeholder="Main Bypass Gateway" />
                        </TextField>
                      </div>

                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                        <div className="flex flex-col gap-1.5">
                          <TextField
                            name="gw_ipv4"
                            value={editing.draft.ipv4}
                            isInvalid={Boolean(modalErrors.ipv4)}
                            onChange={(v) => updateDraft("ipv4", v)}
                          >
                            <Label>{t("IPv4 Next-Hop")}</Label>
                            <Input
                              placeholder="10.10.10.2"
                              autoCorrect="off"
                              autoCapitalize="none"
                              spellCheck={false}
                              className="os-mono text-sm"
                            />
                            {modalErrors.ipv4 ? (
                              <FieldError>{modalErrors.ipv4}</FieldError>
                            ) : null}
                          </TextField>
                          {neighbors.length > 0 ? (
                            <div className="flex flex-wrap gap-1">
                              {neighbors
                                .flatMap((n) =>
                                  n.ipv4.map((ip) => ({
                                    ip,
                                    label: n.hostname ? `${ip} (${n.hostname})` : ip,
                                  })),
                                )
                                .slice(0, 4)
                                .map((item) => (
                                  <button
                                    key={item.ip}
                                    type="button"
                                    onClick={() => updateDraft("ipv4", item.ip)}
                                    className="os-mono rounded border border-dashed border-border bg-surface-secondary/50 px-1.5 py-0.5 text-[11px] text-muted hover:text-foreground"
                                  >
                                    {item.label}
                                  </button>
                                ))}
                            </div>
                          ) : null}
                        </div>

                        <div className="flex flex-col gap-1.5">
                          <TextField
                            name="gw_ipv6"
                            value={editing.draft.ipv6}
                            isInvalid={Boolean(modalErrors.ipv6)}
                            onChange={(v) => updateDraft("ipv6", v)}
                          >
                            <Label>{t("IPv6 Next-Hop")}</Label>
                            <Input
                              placeholder="auto"
                              autoCorrect="off"
                              autoCapitalize="none"
                              spellCheck={false}
                              className="os-mono text-sm"
                            />
                            {modalErrors.ipv6 ? (
                              <FieldError>{modalErrors.ipv6}</FieldError>
                            ) : null}
                          </TextField>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Button
                              type="button"
                              size="sm"
                              variant="secondary"
                              isDisabled={isLookingUpV6}
                              onPress={handleLookupV6}
                              className="gap-1.5 text-xs"
                            >
                              {isLookingUpV6 ? (
                                <Spinner size="sm" />
                              ) : (
                                <Search aria-hidden="true" className="size-3.5" />
                              )}
                              {t("Lookup IPv6 from IPv4")}
                            </Button>
                            <button
                              type="button"
                              onClick={() => updateDraft("ipv6", "auto")}
                              className="os-mono rounded border border-dashed border-border bg-surface-secondary/50 px-1.5 py-0.5 text-[11px] text-muted hover:text-foreground"
                            >
                              auto
                            </button>
                          </div>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                        <div className="flex flex-col gap-1.5">
                          <TextField
                            name="gw_iface"
                            value={editing.draft.iface}
                            isInvalid={Boolean(modalErrors.iface)}
                            onChange={(v) => updateDraft("iface", v)}
                          >
                            <Label>{t("Egress Interface")}</Label>
                            <Input
                              placeholder="lan4"
                              autoCorrect="off"
                              autoCapitalize="none"
                              spellCheck={false}
                              className="os-mono text-sm"
                            />
                            {modalErrors.iface ? (
                              <FieldError>{modalErrors.iface}</FieldError>
                            ) : null}
                          </TextField>
                          <div className="flex flex-wrap gap-1">
                            {ifaceSuggestions.slice(0, 5).map((dev) => (
                              <button
                                key={dev}
                                type="button"
                                onClick={() => updateDraft("iface", dev)}
                                className="os-mono rounded border border-dashed border-border bg-surface-secondary/50 px-1.5 py-0.5 text-[11px] text-muted hover:text-foreground"
                              >
                                {dev}
                              </button>
                            ))}
                          </div>
                        </div>

                        <TextField
                          name="gw_mac"
                          value={editing.draft.mac}
                          isInvalid={Boolean(modalErrors.mac)}
                          onChange={(v) => updateDraft("mac", v)}
                        >
                          <Label>{t("Gateway MAC Address")}</Label>
                          <Input
                            placeholder="00:e0:4c:68:12:34"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            className="os-mono text-sm"
                          />
                          {modalErrors.mac ? (
                            <FieldError>{modalErrors.mac}</FieldError>
                          ) : null}
                        </TextField>
                      </div>

                      <Select
                        name="gw_topology"
                        value={editing.draft.topology}
                        onChange={(val) =>
                          updateDraft(
                            "topology",
                            String(val || "auto") as GatewayConfig["topology"],
                          )
                        }
                      >
                        <Label>{t("Topology Mode")}</Label>
                        <Select.Trigger>
                          <Select.Value />
                          <Select.Indicator />
                        </Select.Trigger>
                        <Select.Popover>
                          <ListBox>
                            <ListBox.Item
                              id="auto"
                              textValue={t("Auto-detect")}
                            >
                              {t("Auto-detect")}
                              <ListBox.ItemIndicator />
                            </ListBox.Item>
                            <ListBox.Item
                              id="dedicated"
                              textValue={t("Dedicated Port / VLAN (Recommended)")}
                            >
                              {t("Dedicated Port / VLAN (Recommended)")}
                              <ListBox.ItemIndicator />
                            </ListBox.Item>
                            <ListBox.Item
                              id="single-arm"
                              textValue={t(
                                "Single-Arm on LAN (Requires Gateway SNAT)",
                              )}
                            >
                              {t("Single-Arm on LAN (Requires Gateway SNAT)")}
                              <ListBox.ItemIndicator />
                            </ListBox.Item>
                          </ListBox>
                        </Select.Popover>
                      </Select>

                      {isSingleArmEffective(editing.draft) ? (
                        <Alert status="warning">
                          <Alert.Indicator />
                          <Alert.Content>
                            <Alert.Description className="text-xs">
                              {t(
                                "Single-arm warning: enable SNAT/MASQUERADE on the bypass gateway to prevent asymmetric triangle routing and preserve PPE/NSS offload.",
                              )}
                            </Alert.Description>
                          </Alert.Content>
                        </Alert>
                      ) : null}

                      <TextField
                        name="gw_dns_server"
                        value={editing.draft.dns_server}
                        isInvalid={Boolean(modalErrors.dns_server)}
                        onChange={(v) => updateDraft("dns_server", v)}
                      >
                        <Label>{t("Gateway DNS Server")}</Label>
                        <Description className="text-xs text-muted">
                          {t(
                            'Optional DNS upstream for domains routed via this gateway. Empty or "auto" queries gateway IP:53. Supports custom port (10.10.10.2#1053) or external DNS (8.8.8.8#53).',
                          )}
                        </Description>
                        <Input
                          placeholder="auto"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          className="os-mono text-sm"
                        />
                        {modalErrors.dns_server ? (
                          <FieldError>{modalErrors.dns_server}</FieldError>
                        ) : null}
                      </TextField>
                    </Tabs.Panel>

                    {/* Tab 2: Routing & Failover */}
                    <Tabs.Panel
                      id="routing"
                      className="flex flex-col gap-4 pt-4"
                    >
                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                        <TextField
                          name="gw_priority"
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

                        <TextField
                          name="gw_rt_table"
                          value={editing.draft.rt_table}
                          isInvalid={Boolean(modalErrors.rt_table)}
                          onChange={(v) => updateDraft("rt_table", v)}
                        >
                          <Label>{t("Routing Table ID")}</Label>
                          <Input
                            placeholder={t("Auto (201..250)")}
                            autoCorrect="off"
                            className="os-mono text-sm"
                          />
                          {modalErrors.rt_table ? (
                            <FieldError>{modalErrors.rt_table}</FieldError>
                          ) : null}
                        </TextField>

                        <TextField
                          name="gw_fwmark"
                          value={editing.draft.fwmark}
                          isInvalid={Boolean(modalErrors.fwmark)}
                          onChange={(v) => updateDraft("fwmark", v)}
                        >
                          <Label>{t("fwmark")}</Label>
                          <Input
                            placeholder={t("Auto (0x00010000..)")}
                            autoCorrect="off"
                            className="os-mono text-sm"
                          />
                          {modalErrors.fwmark ? (
                            <FieldError>{modalErrors.fwmark}</FieldError>
                          ) : null}
                        </TextField>
                      </div>

                      <Select
                        name="gw_fallback"
                        value={editing.draft.fallback_gateway}
                        onChange={(val) =>
                          updateDraft(
                            "fallback_gateway",
                            String(val || "direct"),
                          )
                        }
                      >
                        <Label>{t("Fallback on Failover")}</Label>
                        <Select.Trigger>
                          <Select.Value />
                          <Select.Indicator />
                        </Select.Trigger>
                        <Select.Popover>
                          <ListBox>
                            <ListBox.Item
                              id="direct"
                              textValue={t("Direct WAN (direct)")}
                            >
                              {t("Direct WAN (direct)")}
                              <ListBox.ItemIndicator />
                            </ListBox.Item>
                            {gateways
                              .filter((g) => g.id !== editing.draft.id)
                              .map((g) => {
                                const lbl = `${g.name || g.id} (${g.id})`;
                                return (
                                  <ListBox.Item
                                    key={g.id}
                                    id={g.id}
                                    textValue={lbl}
                                  >
                                    {lbl}
                                    <ListBox.ItemIndicator />
                                  </ListBox.Item>
                                );
                              })}
                          </ListBox>
                        </Select.Popover>
                      </Select>

                      <div className="flex items-start justify-between gap-4 rounded-lg border border-border bg-surface-secondary/40 p-3.5">
                        <div>
                          <div className="text-sm font-medium text-foreground">
                            {t("Independent IPv4 / IPv6 Failover")}
                          </div>
                          <p className="mt-1 text-xs text-muted">
                            {t(
                              "When enabled, IPv4 and IPv6 fail over and recover independently. When disabled, failure of either stack fails over both together.",
                            )}
                          </p>
                        </div>
                        <Switch
                          aria-label={t("Independent IPv4 / IPv6 Failover")}
                          isSelected={editing.draft.ipv6_failover_independent}
                          onChange={(checked) =>
                            updateDraft("ipv6_failover_independent", checked)
                          }
                        >
                          <Switch.Content>
                            <Switch.Control>
                              <Switch.Thumb />
                            </Switch.Control>
                          </Switch.Content>
                        </Switch>
                      </div>
                    </Tabs.Panel>

                    {/* Tab 3: Health Probe */}
                    <Tabs.Panel id="health" className="flex flex-col gap-4 pt-4">
                      <Select
                        name="gw_check_type"
                        value={editing.draft.check_type}
                        onChange={(val) =>
                          updateDraft(
                            "check_type",
                            String(val || "tcp") as GatewayConfig["check_type"],
                          )
                        }
                      >
                        <Label>{t("Probe Method")}</Label>
                        <Select.Trigger>
                          <Select.Value />
                          <Select.Indicator />
                        </Select.Trigger>
                        <Select.Popover>
                          <ListBox>
                            <ListBox.Item id="tcp" textValue={t("TCP Connect")}>
                              {t("TCP Connect")}
                              <ListBox.ItemIndicator />
                            </ListBox.Item>
                            <ListBox.Item id="icmp" textValue={t("ICMP Ping")}>
                              {t("ICMP Ping")}
                              <ListBox.ItemIndicator />
                            </ListBox.Item>
                            <ListBox.Item id="dns" textValue={t("DNS Query")}>
                              {t("DNS Query")}
                              <ListBox.ItemIndicator />
                            </ListBox.Item>
                            <ListBox.Item
                              id="http"
                              textValue={t("HTTP 204 Check")}
                            >
                              {t("HTTP 204 Check")}
                              <ListBox.ItemIndicator />
                            </ListBox.Item>
                            <ListBox.Item
                              id="none"
                              textValue={t("Disabled (Always UP)")}
                            >
                              {t("Disabled (Always UP)")}
                              <ListBox.ItemIndicator />
                            </ListBox.Item>
                          </ListBox>
                        </Select.Popover>
                      </Select>

                      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                        <TextField
                          name="gw_target_v4"
                          value={editing.draft.check_target_v4}
                          onChange={(v) => updateDraft("check_target_v4", v)}
                        >
                          <Label>{t("IPv4 Probe Target")}</Label>
                          <Input
                            placeholder="10.10.10.2:7890"
                            autoCorrect="off"
                            className="os-mono text-sm"
                          />
                        </TextField>
                        <TextField
                          name="gw_target_v6"
                          value={editing.draft.check_target_v6}
                          onChange={(v) => updateDraft("check_target_v6", v)}
                        >
                          <Label>{t("IPv6 Probe Target")}</Label>
                          <Input
                            placeholder="[fd00:10:10::2]:7890"
                            autoCorrect="off"
                            className="os-mono text-sm"
                          />
                        </TextField>
                      </div>

                      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                        <TextField
                          name="gw_interval"
                          value={String(editing.draft.check_interval)}
                          isInvalid={Boolean(modalErrors.check_interval)}
                          onChange={(v) =>
                            updateDraft(
                              "check_interval",
                              Number.parseInt(v, 10) || 0,
                            )
                          }
                        >
                          <Label>{t("Probe Interval (s)")}</Label>
                          <Input
                            type="text"
                            inputMode="numeric"
                            className="os-mono text-sm"
                          />
                          {modalErrors.check_interval ? (
                            <FieldError>{modalErrors.check_interval}</FieldError>
                          ) : null}
                        </TextField>

                        <TextField
                          name="gw_timeout"
                          value={String(editing.draft.check_timeout)}
                          isInvalid={Boolean(modalErrors.check_timeout)}
                          onChange={(v) =>
                            updateDraft(
                              "check_timeout",
                              Number.parseInt(v, 10) || 0,
                            )
                          }
                        >
                          <Label>{t("Probe Timeout (s)")}</Label>
                          <Input
                            type="text"
                            inputMode="numeric"
                            className="os-mono text-sm"
                          />
                          {modalErrors.check_timeout ? (
                            <FieldError>{modalErrors.check_timeout}</FieldError>
                          ) : null}
                        </TextField>

                        <TextField
                          name="gw_fail_th"
                          value={String(editing.draft.fail_threshold)}
                          isInvalid={Boolean(modalErrors.fail_threshold)}
                          onChange={(v) =>
                            updateDraft(
                              "fail_threshold",
                              Number.parseInt(v, 10) || 0,
                            )
                          }
                        >
                          <Label>{t("Failure Threshold")}</Label>
                          <Input
                            type="text"
                            inputMode="numeric"
                            className="os-mono text-sm"
                          />
                          {modalErrors.fail_threshold ? (
                            <FieldError>{modalErrors.fail_threshold}</FieldError>
                          ) : null}
                        </TextField>

                        <TextField
                          name="gw_rec_th"
                          value={String(editing.draft.recover_threshold)}
                          isInvalid={Boolean(modalErrors.recover_threshold)}
                          onChange={(v) =>
                            updateDraft(
                              "recover_threshold",
                              Number.parseInt(v, 10) || 0,
                            )
                          }
                        >
                          <Label>{t("Recovery Threshold")}</Label>
                          <Input
                            type="text"
                            inputMode="numeric"
                            className="os-mono text-sm"
                          />
                          {modalErrors.recover_threshold ? (
                            <FieldError>
                              {modalErrors.recover_threshold}
                            </FieldError>
                          ) : null}
                        </TextField>
                      </div>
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
          'Delete gateway "%s"?',
          deleteTarget?.name || deleteTarget?.id || "",
        )}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (deleteTarget) handleDelete(deleteTarget);
        }}
      />
    </div>
  );
}
