import {
  Card,
  Description,
  FieldError,
  Input,
  Label,
  ListBox,
  Select,
  Separator,
  Switch,
  Tabs,
  TextField,
} from "@heroui/react";
import { useMemo, useState } from "react";
import { TagListEditor } from "../components/TagListEditor";
import { useI18n } from "../i18n";
import type {
  GatewayConfig,
  GlobalConfig,
  NetworkInterfaceInfo,
} from "../types/opensplit";
import { isValidDnsServer, isValidGeoDir, parseHex32 } from "../utils/validators";

interface GeneralPageProps {
  globalCfg: GlobalConfig;
  gateways: GatewayConfig[];
  interfaces: NetworkInterfaceInfo[];
  onChange: (next: GlobalConfig) => void;
}

export function validateGlobalConfig(
  g: GlobalConfig,
  t: (key: string, ...args: Array<string | number>) => string,
): Record<string, string> {
  const errors: Record<string, string> = {};

  if (g.lan_ifaces.length === 0) {
    errors.lan_ifaces = t("At least one LAN ingress device is required.");
  }
  if (g.dns_split) {
    for (const srv of g.direct_dns) {
      if (!isValidDnsServer(srv)) {
        errors.direct_dns = t(
          "Must be a valid IPv4 or IPv6 DNS server address with optional port (e.g. 223.5.5.5, 223.5.5.5#53, or [2400:3200::1]#53).",
        );
        break;
      }
    }
  }
  if (!isValidGeoDir(g.geo_dir)) {
    errors.geo_dir = t(
      "Must be an absolute directory path without '..' or spaces (e.g. /etc/opensplit/geo).",
    );
  }
  if (g.geo_mirror === "custom") {
    if (!g.geo_custom_base_url.trim()) {
      errors.geo_custom_base_url = t(
        "Custom base URL is required when mirror is set to Custom.",
      );
    } else if (!/^https?:\/\/[^\s]+$/.test(g.geo_custom_base_url.trim())) {
      errors.geo_custom_base_url = t("Must be a valid http:// or https:// URL.");
    }
  }
  if (g.auto_update) {
    const cron = g.auto_update_cron.trim();
    if (!cron) {
      errors.auto_update_cron = t("Cron schedule cannot be empty.");
    } else if (cron.split(/\s+/).length !== 5) {
      errors.auto_update_cron = t(
        "Cron schedule must contain exactly 5 space-separated fields.",
      );
    }
  }
  if (!/^[1-9][0-9]*[smhd]$/.test(g.geosite_timeout.trim())) {
    errors.geosite_timeout = t(
      "Must be a positive duration ending with s, m, h, or d (e.g. 6h).",
    );
  }
  const mm = parseHex32(g.mark_mask);
  if (mm === null || mm === 0) {
    errors.mark_mask = t(
      "Must be a non-zero 32-bit hexadecimal mask such as 0x00ff0000.",
    );
  }
  const dm = parseHex32(g.direct_mark);
  if (dm === null || dm === 0) {
    errors.direct_mark = t(
      "Must be a non-zero 32-bit hexadecimal value such as 0x00fe0000.",
    );
  } else if (mm !== null && ((dm & mm) >>> 0) !== dm) {
    errors.direct_mark = t("Direct mark must fall completely inside mark_mask.");
  }

  return errors;
}

export function GeneralPage({
  globalCfg,
  gateways,
  interfaces,
  onChange,
}: GeneralPageProps) {
  const { t } = useI18n();
  const [subTab, setSubTab] = useState("basic");

  const errors = useMemo(
    () => validateGlobalConfig(globalCfg, t),
    [globalCfg, t],
  );

  const { lanSuggestions, wanSuggestions } = useMemo(() => {
    const lanSet = new Set<string>(["br-lan"]);
    const wanSet = new Set<string>(["wan", "wan6"]);
    for (const iface of interfaces) {
      if (iface.l3_device) lanSet.add(iface.l3_device);
      if (iface.device) lanSet.add(iface.device);
      if (iface.interface) wanSet.add(iface.interface);
    }
    return {
      lanSuggestions: Array.from(lanSet).sort(),
      wanSuggestions: Array.from(wanSet).sort(),
    };
  }, [interfaces]);

  const update = <K extends keyof GlobalConfig>(
    key: K,
    value: GlobalConfig[K],
  ) => {
    onChange({ ...globalCfg, [key]: value });
  };

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h2 className="m-0 text-base font-semibold text-foreground">
          {t("OpenSplit General Settings")}
        </h2>
        <p className="mt-1 text-sm text-muted">
          {t(
            "Configure global routing behavior, DNS gateway split-routing, GeoIP/GeoSite sync, Qualcomm PPE/NSS mode, and fwmark isolation.",
          )}
        </p>
      </div>

      <Card className="overflow-hidden border border-border bg-surface p-0 shadow-xs">
        <Tabs
          selectedKey={subTab}
          onSelectionChange={(key) => setSubTab(String(key))}
          className="w-full"
        >
          <div className="border-b border-border bg-surface-secondary/45 px-4 py-2.5">
            <Tabs.ListContainer className="w-fit max-w-full overflow-hidden rounded-full bg-surface-tertiary/60">
              <Tabs.List
                aria-label={t("OpenSplit General Settings")}
                className="inline-flex min-w-max gap-1 p-1"
              >
                <Tabs.Tab id="basic" className="w-auto shrink-0 px-3.5 py-1.5 text-sm whitespace-nowrap">
                  {t("Basic")}
                  <Tabs.Indicator />
                </Tabs.Tab>
                <Tabs.Tab id="dns" className="w-auto shrink-0 px-3.5 py-1.5 text-sm whitespace-nowrap">
                  {t("DNS Split-Routing")}
                  <Tabs.Indicator />
                </Tabs.Tab>
                <Tabs.Tab id="geo" className="w-auto shrink-0 px-3.5 py-1.5 text-sm whitespace-nowrap">
                  {t("GeoIP / GeoSite")}
                  <Tabs.Indicator />
                </Tabs.Tab>
                <Tabs.Tab id="nss" className="w-auto shrink-0 px-3.5 py-1.5 text-sm whitespace-nowrap">
                  {t("NSS & Failover")}
                  <Tabs.Indicator />
                </Tabs.Tab>
                <Tabs.Tab id="advanced" className="w-auto shrink-0 px-3.5 py-1.5 text-sm whitespace-nowrap">
                  {t("Advanced")}
                  <Tabs.Indicator />
                </Tabs.Tab>
              </Tabs.List>
            </Tabs.ListContainer>
          </div>

          {/* Basic Tab */}
          <Tabs.Panel id="basic" className="flex flex-col gap-5 p-5">
            <div className="flex items-start justify-between gap-4 rounded-lg border border-border bg-surface-secondary/40 p-4">
              <div className="max-w-2xl">
                <div className="text-sm font-semibold text-foreground">
                  {t("Enable OpenSplit")}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-muted">
                  {t(
                    "Master switch for OpenSplit split-routing. Ensure at least one gateway is configured before enabling.",
                  )}
                </p>
              </div>
              <Switch
                aria-label={t("Enable OpenSplit")}
                isSelected={globalCfg.enabled}
                onChange={(checked) => update("enabled", checked)}
              >
                <Switch.Content>
                  <Switch.Control>
                    <Switch.Thumb />
                  </Switch.Control>
                </Switch.Content>
              </Switch>
            </div>

            <div className="max-w-xl">
              <Select
                name="default_policy"
                value={globalCfg.default_policy}
                onChange={(val) => update("default_policy", String(val || "direct"))}
                className="w-full"
              >
                <Label>{t("Default Policy")}</Label>
                <Description className="text-xs text-muted">
                  {t(
                    "Fallback action when traffic matches neither a direct bypass device nor any split-routing rule.",
                  )}
                </Description>
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    <ListBox.Item id="direct" textValue={t("Direct WAN (direct)")}>
                      {t("Direct WAN (direct)")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    {gateways.map((gw) => {
                      const label = `${gw.name || gw.id} (${gw.id})${
                        !gw.enabled ? ` [${t("Disabled")}]` : ""
                      }`;
                      return (
                        <ListBox.Item key={gw.id} id={gw.id} textValue={label}>
                          {label}
                          <ListBox.ItemIndicator />
                        </ListBox.Item>
                      );
                    })}
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>

            <Separator />

            <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
              <TagListEditor
                label={t("LAN Ingress Devices")}
                description={t(
                  "Only packets arriving on these LAN interfaces enter OpenSplit classification. WAN and dedicated bypass interfaces bypass classification with zero overhead.",
                )}
                values={globalCfg.lan_ifaces}
                onChange={(next) => update("lan_ifaces", next)}
                suggestions={lanSuggestions}
                placeholder="br-lan"
                errorMessage={errors.lan_ifaces}
                isRequired
              />

              <TagListEditor
                label={t("WAN IPv4 Interfaces")}
                description={t(
                  "Primary IPv4 WAN UCI interface names monitored via hotplug for route recovery and diagnostics.",
                )}
                values={globalCfg.wan_ifaces}
                onChange={(next) => update("wan_ifaces", next)}
                suggestions={wanSuggestions}
                placeholder="wan"
              />

              <TagListEditor
                label={t("WAN IPv6 Interfaces")}
                description={t(
                  "Primary IPv6 WAN UCI interface names monitored via hotplug to dynamically refresh LAN IPv6 Prefix Delegation (PD) prefixes in @local_v6.",
                )}
                values={globalCfg.wan6_ifaces}
                onChange={(next) => update("wan6_ifaces", next)}
                suggestions={wanSuggestions}
                placeholder="wan6"
              />
            </div>
          </Tabs.Panel>

          {/* DNS Split-Routing Tab */}
          <Tabs.Panel id="dns" className="flex flex-col gap-5 p-5">
            <div className="flex items-start justify-between gap-4 rounded-lg border border-border bg-surface-secondary/40 p-4">
              <div className="max-w-2xl">
                <div className="text-sm font-semibold text-foreground">
                  {t("Enable DNS Gateway Split-Routing")}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-muted">
                  {t(
                    "Route dnsmasq domain queries to direct WAN DNS or the matching bypass gateway DNS according to split-routing rules and default policy (with automatic failover).",
                  )}
                </p>
              </div>
              <Switch
                aria-label={t("Enable DNS Gateway Split-Routing")}
                isSelected={globalCfg.dns_split}
                onChange={(checked) => update("dns_split", checked)}
              >
                <Switch.Content>
                  <Switch.Control>
                    <Switch.Thumb />
                  </Switch.Control>
                </Switch.Content>
              </Switch>
            </div>

            {globalCfg.dns_split ? (
              <div className="max-w-2xl">
                <TagListEditor
                  label={t("Direct WAN DNS Servers")}
                  description={t(
                    "Optional upstream DNS servers for direct-routed domains (e.g. 223.5.5.5, 119.29.29.29, or [2400:3200::1]#53). Leave empty to auto-detect WAN ISP DNS from resolv.conf.auto.",
                  )}
                  values={globalCfg.direct_dns}
                  onChange={(next) => update("direct_dns", next)}
                  suggestions={[
                    "223.5.5.5",
                    "119.29.29.29",
                    "114.114.114.114",
                    "2400:3200::1",
                  ]}
                  placeholder="223.5.5.5"
                  validateItem={(val) =>
                    isValidDnsServer(val)
                      ? null
                      : t(
                          "Must be a valid IPv4 or IPv6 DNS server address with optional port (e.g. 223.5.5.5, 223.5.5.5#53, or [2400:3200::1]#53).",
                        )
                  }
                  errorMessage={errors.direct_dns}
                />
              </div>
            ) : null}
          </Tabs.Panel>

          {/* GeoIP / GeoSite Tab */}
          <Tabs.Panel id="geo" className="flex flex-col gap-5 p-5">
            <div className="flex max-w-2xl flex-col gap-2">
              <TextField
                name="geo_dir"
                value={globalCfg.geo_dir}
                onChange={(val) => update("geo_dir", val)}
                isInvalid={Boolean(errors.geo_dir)}
                isRequired
              >
                <Label>{t("Geo Storage Directory")}</Label>
                <Description className="text-xs text-muted">
                  {t(
                    "Directory where downloaded GeoIP & GeoSite databases are persisted. Default /etc/opensplit/geo lives on /overlay flash so router reboots never require re-downloading; external mounts (e.g. /mnt/sda1/opensplit/geo) are also supported.",
                  )}
                </Description>
                <Input
                  placeholder="/etc/opensplit/geo"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  className="os-mono text-sm"
                />
                {errors.geo_dir ? (
                  <FieldError>{errors.geo_dir}</FieldError>
                ) : null}
              </TextField>
              <div className="flex flex-wrap gap-1.5">
                {[
                  {
                    path: "/etc/opensplit/geo",
                    label: t("/etc/opensplit/geo (Persistent)"),
                  },
                  {
                    path: "/tmp/opensplit/geo",
                    label: t("/tmp/opensplit/geo (RAM)"),
                  },
                ].map((preset) => (
                  <button
                    key={preset.path}
                    type="button"
                    onClick={() => update("geo_dir", preset.path)}
                    className={`os-mono rounded-md border px-2 py-0.5 text-xs transition-colors ${
                      globalCfg.geo_dir.trim() === preset.path
                        ? "border-accent bg-accent/15 text-accent"
                        : "border-border bg-surface-secondary/60 text-muted hover:text-foreground"
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>

            <Separator />

            <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
              <Select
                name="geo_mirror"
                value={globalCfg.geo_mirror}
                onChange={(val) =>
                  update(
                    "geo_mirror",
                    String(val || "jsdelivr") as GlobalConfig["geo_mirror"],
                  )
                }
              >
                <Label>{t("Geo Feed Mirror")}</Label>
                <Description className="text-xs text-muted">
                  {t(
                    "Upstream mirror used to fetch MetaCubeX GeoIP and GeoSite lists.",
                  )}
                </Description>
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    <ListBox.Item
                      id="jsdelivr"
                      textValue={t("jsDelivr CDN (Recommended)")}
                    >
                      {t("jsDelivr CDN (Recommended)")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    <ListBox.Item id="github" textValue={t("GitHub Raw")}>
                      {t("GitHub Raw")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    <ListBox.Item
                      id="ghproxy"
                      textValue={t("GH-Proxy Mirror")}
                    >
                      {t("GH-Proxy Mirror")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    <ListBox.Item
                      id="custom"
                      textValue={t("Custom Base URL")}
                    >
                      {t("Custom Base URL")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  </ListBox>
                </Select.Popover>
              </Select>

              {globalCfg.geo_mirror === "custom" ? (
                <TextField
                  name="geo_custom_base_url"
                  value={globalCfg.geo_custom_base_url}
                  onChange={(val) => update("geo_custom_base_url", val)}
                  isInvalid={Boolean(errors.geo_custom_base_url)}
                  isRequired
                >
                  <Label>{t("Custom Geo Base URL")}</Label>
                  <Description className="text-xs text-muted">
                    {t(
                      "Base URL prefix expecting <base>/geoip/<tag>.list and <base>/geosite/<tag>.list.",
                    )}
                  </Description>
                  <Input
                    placeholder="https://mirror.example.com/meta-rules-dat/meta/geo"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    className="os-mono text-sm"
                  />
                  {errors.geo_custom_base_url ? (
                    <FieldError>{errors.geo_custom_base_url}</FieldError>
                  ) : null}
                </TextField>
              ) : null}
            </div>

            <Separator />

            <div className="flex items-start justify-between gap-4 rounded-lg border border-border bg-surface-secondary/40 p-4">
              <div className="max-w-2xl">
                <div className="text-sm font-semibold text-foreground">
                  {t("Auto-Update Geo Lists")}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-muted">
                  {t(
                    "Automatically update GeoIP and GeoSite lists on schedule via cron.",
                  )}
                </p>
              </div>
              <Switch
                aria-label={t("Auto-Update Geo Lists")}
                isSelected={globalCfg.auto_update}
                onChange={(checked) => update("auto_update", checked)}
              >
                <Switch.Content>
                  <Switch.Control>
                    <Switch.Thumb />
                  </Switch.Control>
                </Switch.Content>
              </Switch>
            </div>

            <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
              {globalCfg.auto_update ? (
                <TextField
                  name="auto_update_cron"
                  value={globalCfg.auto_update_cron}
                  onChange={(val) => update("auto_update_cron", val)}
                  isInvalid={Boolean(errors.auto_update_cron)}
                >
                  <Label>{t("Auto-Update Cron Schedule")}</Label>
                  <Description className="text-xs text-muted">
                    {t(
                      "Standard 5-field cron expression (minute hour day month weekday). Default: 30 4 * * 1 (Monday 04:30).",
                    )}
                  </Description>
                  <Input
                    placeholder="30 4 * * 1"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    className="os-mono text-sm"
                  />
                  {errors.auto_update_cron ? (
                    <FieldError>{errors.auto_update_cron}</FieldError>
                  ) : null}
                </TextField>
              ) : null}

              <div className="flex flex-col gap-2">
                <TextField
                  name="geosite_timeout"
                  value={globalCfg.geosite_timeout}
                  onChange={(val) => update("geosite_timeout", val)}
                  isInvalid={Boolean(errors.geosite_timeout)}
                >
                  <Label>{t("GeoSite Dynamic Set Timeout")}</Label>
                  <Description className="text-xs text-muted">
                    {t(
                      "nftables element timeout for IPs dynamically populated by dnsmasq-full nftset (e.g. 30m, 6h, 1d).",
                    )}
                  </Description>
                  <Input
                    placeholder="6h"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    className="os-mono text-sm"
                  />
                  {errors.geosite_timeout ? (
                    <FieldError>{errors.geosite_timeout}</FieldError>
                  ) : null}
                </TextField>
                <div className="flex flex-wrap gap-1.5">
                  {["30m", "2h", "6h", "12h", "1d"].map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => update("geosite_timeout", preset)}
                      className={`os-mono rounded-md border px-2 py-0.5 text-xs transition-colors ${
                        globalCfg.geosite_timeout === preset
                          ? "border-accent bg-accent/15 text-accent"
                          : "border-border bg-surface-secondary/60 text-muted hover:text-foreground"
                      }`}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              <TextField
                name="dnsmasq_conf_dir"
                value={globalCfg.dnsmasq_conf_dir}
                onChange={(val) => update("dnsmasq_conf_dir", val)}
              >
                <Label>{t("dnsmasq Config Directory")}</Label>
                <Description className="text-xs text-muted">
                  {t(
                    'Set to "auto" to auto-detect OpenWrt 23.05/24.10 dnsmasq confdir, or specify an explicit directory path.',
                  )}
                </Description>
                <Input
                  placeholder="auto"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  className="os-mono text-sm"
                />
              </TextField>
            </div>
          </Tabs.Panel>

          {/* NSS & Failover Tab */}
          <Tabs.Panel id="nss" className="flex flex-col gap-5 p-5">
            <div className="max-w-xl">
              <Select
                name="nss_mode"
                value={globalCfg.nss_mode}
                onChange={(val) =>
                  update(
                    "nss_mode",
                    String(val || "auto") as GlobalConfig["nss_mode"],
                  )
                }
              >
                <Label>{t("Qualcomm Offload Stack Mode")}</Label>
                <Description className="text-xs text-muted">
                  {t(
                    "Auto-detect distinguishes upstream PPE + NSS Wi-Fi (openwrt-ppe-nss, requires flow_offloading_hw=1) from classic NSS-ECM (qca-nss-ecm, requires flow_offloading=0). OpenSplit audits only and never mutates fw4 offload flags.",
                  )}
                </Description>
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    <ListBox.Item
                      id="auto"
                      textValue={t("Auto-detect (Recommended)")}
                    >
                      {t("Auto-detect (Recommended)")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    <ListBox.Item
                      id="ppe-nss"
                      textValue={t("PPE + NSS (openwrt-ppe-nss)")}
                    >
                      {t("PPE + NSS (openwrt-ppe-nss)")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    <ListBox.Item
                      id="nss-ecm"
                      textValue={t("Classic NSS-ECM (qca-nss-ecm)")}
                    >
                      {t("Classic NSS-ECM (qca-nss-ecm)")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    <ListBox.Item
                      id="generic"
                      textValue={t("Generic OpenWrt")}
                    >
                      {t("Generic OpenWrt")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    <ListBox.Item
                      id="off"
                      textValue={t("Disable NSS Checks")}
                    >
                      {t("Disable NSS Checks")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>

            <div className="flex items-start justify-between gap-4 rounded-lg border border-border bg-surface-secondary/40 p-4">
              <div className="max-w-2xl">
                <div className="text-sm font-semibold text-foreground">
                  {t("Flush Gateway Flows on Failover")}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-muted">
                  {t(
                    "Immediately tear down stale conntrack/hardware flows carrying the failed gateway fwmark so traffic recovers to WAN without waiting for idle timeout. Direct WAN and Wi-Fi NSS flows stay intact.",
                  )}
                </p>
              </div>
              <Switch
                aria-label={t("Flush Gateway Flows on Failover")}
                isSelected={globalCfg.defunct_on_failover}
                onChange={(checked) => update("defunct_on_failover", checked)}
              >
                <Switch.Content>
                  <Switch.Control>
                    <Switch.Thumb />
                  </Switch.Control>
                </Switch.Content>
              </Switch>
            </div>

            <div className="flex items-start justify-between gap-4 rounded-lg border border-border bg-surface-secondary/40 p-4">
              <div className="max-w-2xl">
                <div className="text-sm font-semibold text-foreground">
                  {t("Flush Existing Flows on Failback")}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-muted">
                  {t(
                    "Disabled by default (gentle failback): existing direct connections remain uninterrupted while new connections immediately use the recovered gateway.",
                  )}
                </p>
              </div>
              <Switch
                aria-label={t("Flush Existing Flows on Failback")}
                isSelected={globalCfg.defunct_on_failback}
                onChange={(checked) => update("defunct_on_failback", checked)}
              >
                <Switch.Content>
                  <Switch.Control>
                    <Switch.Thumb />
                  </Switch.Control>
                </Switch.Content>
              </Switch>
            </div>
          </Tabs.Panel>

          {/* Advanced Tab */}
          <Tabs.Panel id="advanced" className="flex flex-col gap-5 p-5">
            <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
              <TextField
                name="mark_mask"
                value={globalCfg.mark_mask}
                onChange={(val) => update("mark_mask", val)}
                isInvalid={Boolean(errors.mark_mask)}
              >
                <Label>{t("fwmark Bitmask")}</Label>
                <Description className="text-xs text-muted">
                  {t(
                    "32-bit hex bitmask reserved for OpenSplit (default 0x00ff0000, bits 16-23, zero conflict with mwan3 0x3f00 and SQM 0x00ff).",
                  )}
                </Description>
                <Input
                  placeholder="0x00ff0000"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  className="os-mono text-sm"
                />
                {errors.mark_mask ? (
                  <FieldError>{errors.mark_mask}</FieldError>
                ) : null}
              </TextField>

              <TextField
                name="direct_mark"
                value={globalCfg.direct_mark}
                onChange={(val) => update("direct_mark", val)}
                isInvalid={Boolean(errors.direct_mark)}
              >
                <Label>{t("Direct WAN Mark")}</Label>
                <Description className="text-xs text-muted">
                  {t(
                    "Value within mark_mask stored in ct mark for explicitly classified direct-WAN connections (default 0x00fe0000).",
                  )}
                </Description>
                <Input
                  placeholder="0x00fe0000"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  className="os-mono text-sm"
                />
                {errors.direct_mark ? (
                  <FieldError>{errors.direct_mark}</FieldError>
                ) : null}
              </TextField>
            </div>

            <div className="max-w-xs">
              <Select
                name="log_level"
                value={globalCfg.log_level}
                onChange={(val) =>
                  update(
                    "log_level",
                    String(val || "info") as GlobalConfig["log_level"],
                  )
                }
              >
                <Label>{t("Log Level")}</Label>
                <Description className="text-xs text-muted">
                  {t("Syslog verbosity (logger -t opensplit).")}
                </Description>
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    <ListBox.Item id="error" textValue={t("Error")}>
                      {t("Error")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    <ListBox.Item id="warn" textValue={t("Warning")}>
                      {t("Warning")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    <ListBox.Item id="info" textValue={t("Info")}>
                      {t("Info")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    <ListBox.Item id="debug" textValue={t("Debug")}>
                      {t("Debug")}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>
          </Tabs.Panel>
        </Tabs>
      </Card>
    </div>
  );
}
