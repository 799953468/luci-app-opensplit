import {
  Alert,
  Button,
  Card,
  Chip,
  Disclosure,
  FieldError,
  Input,
  Label,
  ListBox,
  Modal,
  Select,
  Spinner,
  Switch,
  Table,
  TextField,
} from "@heroui/react";
import {
  ChevronDown,
  Info,
  Laptop,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Wifi,
} from "lucide-react";
import { useMemo, useState } from "react";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { NeighborStateChip, StatusChip } from "../components/StatusPill";
import {
  TruncatedCodePill,
  TruncatedText,
} from "../components/TruncatedText";
import { useI18n } from "../i18n";
import type {
  BypassDeviceConfig,
  GatewayConfig,
  NeighborDevice,
  TrafficStats,
} from "../types/opensplit";
import {
  formatBytes,
  isValidCidr4,
  isValidCidr6,
  isValidMac,
  validateIpv6Suffix,
} from "../utils/validators";

interface DevicesPageProps {
  devices: BypassDeviceConfig[];
  gateways: GatewayConfig[];
  neighbors: NeighborDevice[];
  stats?: TrafficStats;
  isRefreshingNeighbors: boolean;
  onChange: (next: BypassDeviceConfig[]) => void;
  onRefreshNeighbors: () => void;
  onToast: (
    title: string,
    variant?: "default" | "accent" | "success" | "warning" | "danger",
  ) => void;
}

function createBlankDevice(): BypassDeviceConfig {
  return {
    id: `new_dev_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    _isNew: true,
    enabled: true,
    name: "",
    action: "direct",
    gateway: "",
    mac: "",
    ipv4: "",
    ipv6: "",
    ipv6_suffix: "",
    comment: "",
  };
}

export function DevicesPage({
  devices,
  gateways,
  neighbors,
  stats,
  isRefreshingNeighbors,
  onChange,
  onRefreshNeighbors,
  onToast,
}: DevicesPageProps) {
  const { t } = useI18n();
  const [filterQuery, setFilterQuery] = useState("");
  const [editing, setEditing] = useState<{
    isNew: boolean;
    draft: BypassDeviceConfig;
  } | null>(null);
  const [submitAttempted, setSubmitAttempted] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<BypassDeviceConfig | null>(
    null,
  );

  const gatewayNameMap = useMemo(() => {
    const map: Record<string, string> = {};
    for (const gw of gateways) {
      map[gw.id] = gw.name || gw.id;
    }
    return map;
  }, [gateways]);

  const primaryGateway = useMemo(
    () => gateways.find((g) => g.enabled) || gateways[0] || null,
    [gateways],
  );

  const configuredMacSet = useMemo(() => {
    const set = new Set<string>();
    for (const dev of devices) {
      if (dev.mac.trim()) {
        set.add(dev.mac.trim().toLowerCase());
      }
    }
    return set;
  }, [devices]);

  const filteredNeighbors = useMemo(() => {
    const q = filterQuery.trim().toLowerCase();
    if (!q) return neighbors;
    return neighbors.filter((n) => {
      const hay = [
        n.hostname,
        n.mac,
        n.iface,
        ...n.ipv4,
        ...n.ipv6,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [neighbors, filterQuery]);

  const modalErrors = useMemo(() => {
    if (!editing) return {} as Record<string, string>;
    const d = editing.draft;
    const errs: Record<string, string> = {};
    const mac = d.mac.trim();
    const v4 = d.ipv4.trim();
    const v6 = d.ipv6.trim();
    const suf = d.ipv6_suffix.trim();

    if (!mac && !v4 && !v6 && !suf) {
      errs._any = t(
        "Specify at least one identifier: MAC Address, IPv4, IPv6, or IPv6 Suffix.",
      );
    }
    if (d.action === "gateway" && !d.gateway.trim()) {
      errs.gateway = t(
        'Target Gateway is required when Action is "Route via Gateway".',
      );
    }
    if (mac && !isValidMac(mac)) {
      errs.mac = t("Must be a valid MAC address (e.g. aa:bb:cc:dd:ee:ff).");
    }
    if (v4 && !isValidCidr4(v4)) {
      errs.ipv4 = t("Must be a valid IPv4 address or CIDR (e.g. 1.1.1.0/24).");
    }
    if (v6 && !isValidCidr6(v6)) {
      errs.ipv6 = t(
        "Must be a valid IPv6 address or CIDR (e.g. 2606:4700::/32).",
      );
    }
    if (suf) {
      const sufErr = validateIpv6Suffix(suf);
      if (sufErr) errs.ipv6_suffix = t(sufErr);
    }
    return errs;
  }, [editing, t]);

  const openAdd = () => {
    setSubmitAttempted(false);
    setEditing({ isNew: true, draft: createBlankDevice() });
  };

  const openEdit = (dev: BypassDeviceConfig) => {
    setSubmitAttempted(false);
    setEditing({ isNew: false, draft: { ...dev } });
  };

  const updateDraft = <K extends keyof BypassDeviceConfig>(
    key: K,
    val: BypassDeviceConfig[K],
  ) => {
    setEditing((prev) =>
      prev ? { ...prev, draft: { ...prev.draft, [key]: val } } : null,
    );
  };

  const handleSaveModal = () => {
    if (!editing) return;
    setSubmitAttempted(true);
    if (Object.keys(modalErrors).length > 0) return;

    const cleaned: BypassDeviceConfig = {
      ...editing.draft,
      name: editing.draft.name.trim(),
      action: editing.draft.action === "gateway" ? "gateway" : "direct",
      gateway:
        editing.draft.action === "gateway" ? editing.draft.gateway.trim() : "",
      mac: editing.draft.mac.trim().toLowerCase(),
      ipv4: editing.draft.ipv4.trim(),
      ipv6: editing.draft.ipv6.trim(),
      ipv6_suffix: editing.draft.ipv6_suffix.trim(),
      comment: editing.draft.comment.trim(),
    };
    if (editing.isNew) {
      onChange([...devices, cleaned]);
    } else {
      onChange(devices.map((d) => (d.id === cleaned.id ? cleaned : d)));
    }
    setEditing(null);
  };

  const handleQuickAddNeighbor = (
    dev: NeighborDevice,
    action: "direct" | "gateway",
    gatewayId = "",
  ) => {
    const mac = dev.mac.trim().toLowerCase();
    const label = dev.hostname || mac;
    const entry: BypassDeviceConfig = {
      id: `new_dev_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      _isNew: true,
      enabled: true,
      name: label,
      action,
      gateway: action === "gateway" ? gatewayId : "",
      mac,
      ipv4: dev.ipv4[0] || "",
      ipv6: "",
      ipv6_suffix: "",
      comment: t("Added via LAN Neighbor Quick-Add"),
    };
    onChange([...devices, entry]);
    if (action === "gateway") {
      onToast(
        t(
          'Added %s (%s) with gateway policy (%s). Click "Save & Apply" to activate.',
          label,
          mac,
          gatewayNameMap[gatewayId] || gatewayId,
        ),
        "success",
      );
    } else {
      onToast(
        t(
          'Added %s (%s) as a direct-bypass device. Click "Save & Apply" to activate.',
          label,
          mac,
        ),
        "success",
      );
    }
  };

  const toggleEnabled = (id: string, enabled: boolean) => {
    onChange(devices.map((d) => (d.id === id ? { ...d, enabled } : d)));
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="m-0 text-base font-semibold text-foreground">
            {t("Per-Device Routing Policies")}
          </h2>
          <p className="mt-1 text-sm text-muted">
            {t(
              "Devices listed here are evaluated before all split-routing rules. Route specific clients 100% direct through main WAN (full PPE/NSS offload) or force all their traffic via a chosen bypass gateway.",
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
          {t("Add Device")}
        </Button>
      </div>

      {/* Collapsible IPv6 Privacy Tip */}
      <Disclosure className="rounded-xl border border-border bg-surface">
        <Disclosure.Heading>
          <Disclosure.Trigger className="flex w-full items-center justify-between px-4 py-2.5 text-xs font-medium text-muted">
            <span className="flex items-center gap-2">
              <Info aria-hidden="true" className="size-3.5 text-accent" />
              {t("Why MAC Address Bypass is Recommended for Dual-Stack IPv6")}
            </span>
            <Disclosure.Indicator>
              <ChevronDown aria-hidden="true" className="size-4" />
            </Disclosure.Indicator>
          </Disclosure.Trigger>
        </Disclosure.Heading>
        <Disclosure.Content>
          <Disclosure.Body className="border-t border-border px-4 py-3 text-xs leading-relaxed text-muted">
            {t(
              "Modern devices rotate temporary IPv6 privacy addresses (RFC 8981) and ISPs periodically change IPv6 PD prefixes. Matching by MAC address (ether saddr) reliably bypasses both IPv4 and all IPv6 addresses of a LAN client at once. For devices behind a downstream L3 router, use Static IPv4/IPv6 or an IPv6 Interface-ID Suffix.",
            )}
          </Disclosure.Body>
        </Disclosure.Content>
      </Disclosure>

      {/* Configured Direct-Bypass Devices */}
      <Card className="overflow-hidden border border-border bg-surface p-0 shadow-xs">
        <Card.Header className="flex flex-row items-center justify-between border-b border-border bg-surface-secondary/45 px-4 py-3">
          <div className="flex items-center gap-2">
            <Laptop aria-hidden="true" className="size-4 text-success" />
            <Card.Title className="text-sm font-semibold">
              {t("Configured Device Policies")}
            </Card.Title>
          </div>
          <Chip size="sm" variant="secondary" className="os-num">
            <Chip.Label>{devices.length}</Chip.Label>
          </Chip>
        </Card.Header>

        <Card.Content className="p-0">
          {devices.length === 0 ? (
            <div className="px-4 py-8 text-center text-sm text-muted">
              {t("No direct-bypass devices configured yet.")}
            </div>
          ) : (
            <Table className="os-dense-table">
              <Table.ScrollContainer className="os-scroll-area">
                <Table.Content
                  aria-label={t("Configured Device Policies")}
                  className="min-w-[860px]"
                >
                  <Table.Header>
                    <Table.Column id="enabled" className="w-20">
                      {t("Enabled")}
                    </Table.Column>
                    <Table.Column isRowHeader id="name">
                      {t("Device Name")}
                    </Table.Column>
                    <Table.Column id="policy">{t("Policy")}</Table.Column>
                    <Table.Column id="mac">{t("MAC Address")}</Table.Column>
                    <Table.Column id="ipv4">
                      {t("Static IPv4 / CIDR")}
                    </Table.Column>
                    <Table.Column id="v6">
                      {t("IPv6 Interface-ID Suffix")}
                    </Table.Column>
                    <Table.Column id="hits" className="text-end whitespace-nowrap">
                      {t("Hits")}
                    </Table.Column>
                    <Table.Column id="actions" className="text-end">
                      {t("Actions")}
                    </Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {devices.map((dev) => (
                      <Table.Row key={dev.id} id={dev.id}>
                        <Table.Cell>
                          <Switch
                            size="sm"
                            aria-label={`${t("Enabled")} ${dev.name || dev.mac || dev.id}`}
                            isSelected={dev.enabled}
                            onChange={(checked) =>
                              toggleEnabled(dev.id, checked)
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
                              text={dev.name || t("Unnamed")}
                              className="max-w-[180px] text-sm font-medium text-foreground"
                            />
                            {dev.comment ? (
                              <TruncatedText
                                text={dev.comment}
                                className="max-w-[180px] text-xs text-muted"
                              />
                            ) : null}
                          </div>
                        </Table.Cell>
                        <Table.Cell>
                          {dev.action === "gateway" ? (
                            <StatusChip
                              label={
                                dev.gateway
                                  ? t(
                                      "Gateway: %s",
                                      gatewayNameMap[dev.gateway] || dev.gateway,
                                    )
                                  : t("Gateway (Unassigned)")
                              }
                              tone={dev.gateway ? "accent" : "warning"}
                              dot={Boolean(dev.gateway)}
                              truncateMaxWidthClass="max-w-[160px]"
                            />
                          ) : (
                            <StatusChip
                              label={t("Direct WAN")}
                              tone="success"
                              dot
                            />
                          )}
                        </Table.Cell>
                        <Table.Cell className="whitespace-nowrap">
                          {dev.mac ? (
                            <code className="os-code-pill whitespace-nowrap">{dev.mac}</code>
                          ) : (
                            <span className="text-xs text-muted">-</span>
                          )}
                        </Table.Cell>
                        <Table.Cell className="whitespace-nowrap">
                          {dev.ipv4 ? (
                            <code className="os-code-pill whitespace-nowrap">{dev.ipv4}</code>
                          ) : (
                            <span className="text-xs text-muted">-</span>
                          )}
                        </Table.Cell>
                        <Table.Cell>
                          <div className="flex flex-col gap-1">
                            {dev.ipv6_suffix ? (
                              <TruncatedCodePill
                                text={dev.ipv6_suffix}
                                maxWidthClass="max-w-[210px]"
                              />
                            ) : null}
                            {dev.ipv6 ? (
                              <TruncatedCodePill
                                text={dev.ipv6}
                                maxWidthClass="max-w-[210px]"
                              />
                            ) : null}
                            {!dev.ipv6_suffix && !dev.ipv6 ? (
                              <span className="text-xs text-muted">-</span>
                            ) : null}
                          </div>
                        </Table.Cell>
                        <Table.Cell className="os-num text-end whitespace-nowrap">
                          {(() => {
                            const pkts = stats?.device_packets?.[dev.id] || 0;
                            const bytes = stats?.device_bytes?.[dev.id] || 0;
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
                        <Table.Cell>
                          <div className="flex items-center justify-end gap-1">
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              isIconOnly
                              aria-label={`${t("Edit")} ${dev.name || dev.mac || dev.id}`}
                              onPress={() => openEdit(dev)}
                            >
                              <Pencil aria-hidden="true" className="size-4" />
                            </Button>
                            <Button
                              type="button"
                              size="sm"
                              variant="danger-soft"
                              isIconOnly
                              aria-label={`${t("Delete")} ${dev.name || dev.mac || dev.id}`}
                              onPress={() => setDeleteTarget(dev)}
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
      </Card>

      {/* Discovered LAN Neighbors Quick-Add */}
      <Card className="overflow-hidden border border-border bg-surface p-0 shadow-xs">
        <Card.Header className="flex flex-row flex-wrap items-center justify-between gap-3 border-b border-border bg-surface-secondary/45 px-4 py-3">
          <div className="flex items-center gap-2">
            <Wifi aria-hidden="true" className="size-4 text-accent" />
            <Card.Title className="text-sm font-semibold">
              {t("Discovered LAN Devices (Quick-Add)")}
            </Card.Title>
            <Chip size="sm" variant="secondary" className="os-num">
              <Chip.Label>{t("%d devices", neighbors.length)}</Chip.Label>
            </Chip>
          </div>

          <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
            <search className="flex-1 sm:w-64">
              <div className="relative flex items-center">
                <Search
                  aria-hidden="true"
                  className="pointer-events-none absolute start-2.5 size-3.5 text-muted"
                />
                <Input
                  type="search"
                  aria-label={t("Filter by hostname, MAC, or IP...")}
                  value={filterQuery}
                  onChange={(e) => setFilterQuery(e.target.value)}
                  placeholder={t("Filter by hostname, MAC, or IP...")}
                  className="w-full ps-8 text-sm"
                />
              </div>
            </search>
            <Button
              type="button"
              size="sm"
              variant="secondary"
              isDisabled={isRefreshingNeighbors}
              onPress={onRefreshNeighbors}
              className="gap-1.5"
            >
              {isRefreshingNeighbors ? (
                <Spinner size="sm" />
              ) : (
                <RefreshCw aria-hidden="true" className="size-3.5" />
              )}
              {t("Refresh LAN Neighbors")}
            </Button>
          </div>
        </Card.Header>

        <Card.Content className="p-0">
          {filteredNeighbors.length === 0 ? (
            <div className="px-4 py-8 text-center text-sm text-muted">
              {filterQuery.trim()
                ? t('No discovered devices match "%s".', filterQuery.trim())
                : t(
                    "No active LAN neighbors discovered from neighbor table or DHCP leases.",
                  )}
            </div>
          ) : (
            <Table className="os-dense-table">
              <Table.ScrollContainer className="os-scroll-area">
                <Table.Content
                  aria-label={t("Discovered LAN Devices (Quick-Add)")}
                  className="min-w-[820px]"
                >
                  <Table.Header>
                    <Table.Column isRowHeader id="host">
                      {t("Hostname")}
                    </Table.Column>
                    <Table.Column id="mac">{t("MAC Address")}</Table.Column>
                    <Table.Column id="ipv4">
                      {t("IPv4 Addresses")}
                    </Table.Column>
                    <Table.Column id="ipv6">
                      {t("IPv6 Addresses")}
                    </Table.Column>
                    <Table.Column id="iface">{t("Interface")}</Table.Column>
                    <Table.Column id="state">{t("State")}</Table.Column>
                    <Table.Column id="quick" className="text-end">
                      {t("Quick Action")}
                    </Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {filteredNeighbors.map((dev) => {
                      const mac = dev.mac.toLowerCase();
                      const alreadyAdded = configuredMacSet.has(mac);
                      return (
                        <Table.Row key={mac} id={mac}>
                          <Table.Cell>
                            {dev.hostname ? (
                              <TruncatedText
                                text={dev.hostname}
                                className="max-w-[180px] text-sm font-medium text-foreground"
                              />
                            ) : (
                              <span className="text-xs text-muted">
                                {t("Unnamed")}
                              </span>
                            )}
                          </Table.Cell>
                          <Table.Cell className="whitespace-nowrap">
                            <code className="os-code-pill whitespace-nowrap">{mac}</code>
                          </Table.Cell>
                          <Table.Cell className="whitespace-nowrap">
                            {dev.ipv4.length > 0 ? (
                              <div className="flex flex-col gap-1">
                                {dev.ipv4.map((ip) => (
                                  <code key={ip} className="os-code-pill whitespace-nowrap">
                                    {ip}
                                  </code>
                                ))}
                              </div>
                            ) : (
                              <span className="text-xs text-muted">-</span>
                            )}
                          </Table.Cell>
                          <Table.Cell>
                            {dev.ipv6.length > 0 ? (
                              <div className="flex flex-col gap-1">
                                {dev.ipv6.map((ip6) => (
                                  <TruncatedCodePill
                                    key={ip6}
                                    text={ip6}
                                    maxWidthClass="max-w-[210px]"
                                  />
                                ))}
                              </div>
                            ) : (
                              <span className="text-xs text-muted">-</span>
                            )}
                          </Table.Cell>
                          <Table.Cell className="whitespace-nowrap">
                            <code className="os-code-pill whitespace-nowrap">
                              {dev.iface || "-"}
                            </code>
                          </Table.Cell>
                          <Table.Cell>
                            <NeighborStateChip state={dev.state} />
                          </Table.Cell>
                          <Table.Cell className="text-end">
                            {alreadyAdded ? (
                              <StatusChip
                                label={t("Already Added")}
                                tone="success"
                                dot
                              />
                            ) : (
                              <div className="flex items-center justify-end gap-1.5">
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="secondary"
                                  onPress={() =>
                                    handleQuickAddNeighbor(dev, "direct")
                                  }
                                  className="gap-1"
                                >
                                  <Plus aria-hidden="true" className="size-3.5" />
                                  {t("Add Direct")}
                                </Button>
                                {primaryGateway ? (
                                  <Button
                                    type="button"
                                    size="sm"
                                    variant="ghost"
                                    onPress={() =>
                                      handleQuickAddNeighbor(
                                        dev,
                                        "gateway",
                                        primaryGateway.id,
                                      )
                                    }
                                    className="text-xs text-accent"
                                  >
                                    {t("Force Gateway")}
                                  </Button>
                                ) : null}
                              </div>
                            )}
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

      {/* Add / Edit Device Modal */}
      <Modal>
        <Modal.Backdrop
          isOpen={Boolean(editing)}
          onOpenChange={(open) => {
            if (!open) setEditing(null);
          }}
        >
          <Modal.Container placement="center" size="md">
            <Modal.Dialog className="max-h-[88vh] sm:max-w-xl">
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>
                  {editing?.isNew
                    ? t("Add Device")
                    : editing?.draft.name
                      ? t("Edit Direct Device: %s", editing.draft.name)
                      : t("Edit Direct Device")}
                </Modal.Heading>
              </Modal.Header>

              {editing ? (
                <Modal.Body className="flex flex-col gap-4 overflow-y-auto px-5 py-4">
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

                  {submitAttempted && modalErrors._any ? (
                    <Alert status="danger">
                      <Alert.Indicator />
                      <Alert.Content>
                        <Alert.Description className="text-xs">
                          {modalErrors._any}
                        </Alert.Description>
                      </Alert.Content>
                    </Alert>
                  ) : null}

                  <TextField
                    name="dev_name"
                    value={editing.draft.name}
                    onChange={(v) => updateDraft("name", v)}
                  >
                    <Label>{t("Device Name")}</Label>
                    <Input placeholder="Home NAS" />
                  </TextField>

                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <Select
                      name="dev_action"
                      value={editing.draft.action}
                      onChange={(val) => {
                        const nextAct =
                          String(val || "direct") === "gateway"
                            ? "gateway"
                            : "direct";
                        updateDraft("action", nextAct);
                        if (
                          nextAct === "gateway" &&
                          !editing.draft.gateway &&
                          primaryGateway
                        ) {
                          updateDraft("gateway", primaryGateway.id);
                        }
                      }}
                    >
                      <Label>{t("Policy Action")}</Label>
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

                    {editing.draft.action === "gateway" ? (
                      <Select
                        name="dev_gateway"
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
                  </div>

                  <div className="flex flex-col gap-1.5">
                    <TextField
                      name="dev_mac"
                      value={editing.draft.mac}
                      isInvalid={Boolean(modalErrors.mac)}
                      onChange={(v) => updateDraft("mac", v)}
                    >
                      <Label>{t("MAC Address (Recommended)")}</Label>
                      <Input
                        placeholder="aa:bb:cc:dd:ee:01"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        className="os-mono text-sm"
                      />
                      {modalErrors.mac ? (
                        <FieldError>{modalErrors.mac}</FieldError>
                      ) : null}
                    </TextField>
                    {neighbors.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        {neighbors.slice(0, 4).map((n) => (
                          <button
                            key={n.mac}
                            type="button"
                            onClick={() => {
                              updateDraft("mac", n.mac.toLowerCase());
                              if (!editing.draft.name && n.hostname) {
                                updateDraft("name", n.hostname);
                              }
                            }}
                            className="os-mono rounded border border-dashed border-border bg-surface-secondary/50 px-1.5 py-0.5 text-[11px] text-muted hover:text-foreground"
                          >
                            {n.hostname ? `${n.hostname} (${n.mac})` : n.mac}
                          </button>
                        ))}
                      </div>
                    ) : null}
                  </div>

                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <TextField
                      name="dev_ipv4"
                      value={editing.draft.ipv4}
                      isInvalid={Boolean(modalErrors.ipv4)}
                      onChange={(v) => updateDraft("ipv4", v)}
                    >
                      <Label>{t("Static IPv4 / CIDR")}</Label>
                      <Input
                        placeholder="192.168.1.100"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        className="os-mono text-sm"
                      />
                      {modalErrors.ipv4 ? (
                        <FieldError>{modalErrors.ipv4}</FieldError>
                      ) : null}
                    </TextField>

                    <TextField
                      name="dev_ipv6"
                      value={editing.draft.ipv6}
                      isInvalid={Boolean(modalErrors.ipv6)}
                      onChange={(v) => updateDraft("ipv6", v)}
                    >
                      <Label>{t("Static IPv6 / CIDR")}</Label>
                      <Input
                        placeholder="fd00::100"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        className="os-mono text-sm"
                      />
                      {modalErrors.ipv6 ? (
                        <FieldError>{modalErrors.ipv6}</FieldError>
                      ) : null}
                    </TextField>
                  </div>

                  <TextField
                    name="dev_v6_suffix"
                    value={editing.draft.ipv6_suffix}
                    isInvalid={Boolean(modalErrors.ipv6_suffix)}
                    onChange={(v) => updateDraft("ipv6_suffix", v)}
                  >
                    <Label>{t("IPv6 Interface-ID Suffix")}</Label>
                    <Input
                      placeholder="::1234:5678:9abc:def0"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      className="os-mono text-sm"
                    />
                    {modalErrors.ipv6_suffix ? (
                      <FieldError>{modalErrors.ipv6_suffix}</FieldError>
                    ) : null}
                  </TextField>

                  <TextField
                    name="dev_comment"
                    value={editing.draft.comment}
                    onChange={(v) => updateDraft("comment", v)}
                  >
                    <Label>{t("Comment")}</Label>
                    <Input placeholder={t("Optional notes")} />
                  </TextField>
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
          'Delete device "%s"?',
          deleteTarget?.name || deleteTarget?.mac || deleteTarget?.id || "",
        )}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (deleteTarget) {
            onChange(devices.filter((d) => d.id !== deleteTarget.id));
          }
        }}
      />
    </div>
  );
}
