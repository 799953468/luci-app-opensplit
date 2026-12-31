import {
  Alert,
  Button,
  Spinner,
  ToastQueue,
  type ToastContentValue,
} from "@heroui/react";
import { UNSAFE_PortalProvider } from "react-aria";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createClient } from "./api/client";
import { AppShell } from "./components/AppShell";
import { ConfigToolsModal } from "./components/ConfigToolsModal";
import { useTheme } from "./hooks/useTheme";
import { I18nProvider, useI18n } from "./i18n";
import { DevicesPage } from "./pages/DevicesPage";
import { GatewaysPage } from "./pages/GatewaysPage";
import { GeneralPage } from "./pages/GeneralPage";
import { OverviewPage } from "./pages/OverviewPage";
import { RulesPage } from "./pages/RulesPage";
import type {
  FlowsRequest,
  GeoUpdateState,
  LogSource,
  LuciBridge,
  NeighborDevice,
  NetworkInterfaceInfo,
  NssCheckResponse,
  OpenSplitConfig,
  PageKey,
  RouteTestRequest,
  StatusResponse,
  TelemetryResponse,
} from "./types/opensplit";
import { lintOpenSplitConfig } from "./utils/configLint";

function serializeConfig(cfg: OpenSplitConfig | null): string {
  return cfg ? JSON.stringify(cfg) : "";
}

function OpenSplitWorkspace({
  bridge,
  initialPage,
  shadowHost,
  portalContainer,
}: {
  bridge?: LuciBridge;
  initialPage: PageKey;
  shadowHost?: HTMLElement | null;
  portalContainer?: HTMLElement | null;
}) {
  const { t, locale } = useI18n();
  const client = useMemo(() => createClient(bridge), [bridge]);
  const { mode: themeMode, setMode: setThemeMode, resolvedTheme } = useTheme(
    bridge?.isDark,
  );
  const toastQueue = useMemo(
    () => new ToastQueue<ToastContentValue>({ maxVisibleToasts: 4 }),
    [],
  );

  const [page, setPage] = useState<PageKey>(initialPage);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [status, setStatus] = useState<StatusResponse>({});
  const [nss, setNss] = useState<NssCheckResponse>({});
  const [telemetry, setTelemetry] = useState<TelemetryResponse>({
    ok: true,
    rtt_history: {},
    events: [],
  });
  const [config, setConfig] = useState<OpenSplitConfig | null>(null);
  const [toolsModal, setToolsModal] = useState<{
    open: boolean;
    tab: "wizard" | "backup" | "lint";
  }>({ open: false, tab: "wizard" });
  const [savedSnapshot, setSavedSnapshot] = useState<string>("");
  const [interfaces, setInterfaces] = useState<NetworkInterfaceInfo[]>([]);
  const [neighbors, setNeighbors] = useState<NeighborDevice[]>([]);

  const [isSaving, setIsSaving] = useState(false);
  const [isReloading, setIsReloading] = useState(false);
  const [isUpdatingGeo, setIsUpdatingGeo] = useState(false);
  const [geoUpdateState, setGeoUpdateState] = useState<GeoUpdateState | null>(
    null,
  );
  const [isRefreshingNss, setIsRefreshingNss] = useState(false);
  const [isRefreshingNeighbors, setIsRefreshingNeighbors] = useState(false);

  const localPortalRef = useRef<HTMLDivElement | null>(null);

  // Apply light/dark theme classes to Shadow host / portal (LuCI) or documentElement (standalone)
  useEffect(() => {
    const targets = shadowHost
      ? [shadowHost, ...(portalContainer ? [portalContainer] : [])]
      : [document.documentElement];
    for (const target of targets) {
      target.setAttribute("data-theme", resolvedTheme);
      target.classList.toggle("dark", resolvedTheme === "dark");
      target.classList.toggle("light", resolvedTheme === "light");
    }
    if (!shadowHost) {
      document.documentElement.lang = locale === "zh" ? "zh-CN" : "en";
    }
  }, [resolvedTheme, shadowHost, portalContainer, locale]);

  // Update document title in standalone mode
  useEffect(() => {
    if (bridge) return;
    const titles: Record<PageKey, string> = {
      overview: t("Overview"),
      general: t("General"),
      gateways: t("Gateways"),
      rules: t("Split Rules"),
      devices: t("Direct Devices"),
    };
    document.title = `${titles[page]} | OpenSplit`;
  }, [bridge, page, t]);

  const showToast = useCallback(
    (
      title: string,
      variant: ToastContentValue["variant"] = "default",
      description?: string,
    ) => {
      toastQueue.add(
        { title, description, variant },
        { timeout: variant === "danger" ? 6000 : 4000 },
      );
    },
    [toastQueue],
  );

  const loadAll = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [st, nssRes, telRes, cfg, ifaces, neigh, logsInit] =
        await Promise.all([
          client.getStatus(),
          client.getNssCheck(),
          client.getTelemetry(),
          client.loadConfig(),
          client.listNetworkInterfaces(),
          client.listNeighbors(),
          client.getLogs(15, "geo").catch(() => ({})),
        ]);
      setStatus(st);
      setNss(nssRes);
      setTelemetry(telRes);
      setConfig(cfg);
      setSavedSnapshot(serializeConfig(cfg));
      setInterfaces(ifaces);
      setNeighbors(neigh);
      if (logsInit && "geo_update" in logsInit && logsInit.geo_update) {
        setGeoUpdateState(logsInit.geo_update);
      }
    } catch (err) {
      setLoadError(
        t(
          "Failed to load OpenSplit data: %s",
          err instanceof Error ? err.message : String(err),
        ),
      );
    } finally {
      setLoading(false);
    }
  }, [client, t]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  // Poll live status every 5s and telemetry every 15s
  useEffect(() => {
    let active = true;
    let tick = 0;
    const timer = window.setInterval(() => {
      tick++;
      void client
        .getStatus()
        .then((st) => {
          if (active && st && Object.keys(st).length > 0) {
            setStatus(st);
          }
        })
        .catch(() => {});
      if (tick % 3 === 0) {
        void client
          .getTelemetry()
          .then((tel) => {
            if (active && tel && tel.ok !== false) {
              setTelemetry(tel);
            }
          })
          .catch(() => {});
      }
    }, 5000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [client]);

  // Fast-poll async Geo update progress every 2s while running
  useEffect(() => {
    if (!geoUpdateState?.running) return;
    let active = true;
    const timer = window.setInterval(() => {
      void client
        .getLogs(20, "geo")
        .then(async (res) => {
          if (!active || !res.geo_update) return;
          setGeoUpdateState(res.geo_update);
          if (!res.geo_update.running) {
            const st = await client.getStatus();
            if (!active) return;
            setStatus(st);
            showToast(
              res.geo_update.ok
                ? t("Geo update completed")
                : t("Geo update failed"),
              res.geo_update.ok ? "success" : "danger",
              res.geo_update.message || undefined,
            );
          }
        })
        .catch(() => {});
    }, 2000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [client, geoUpdateState?.running, showToast, t]);

  const isDirty = useMemo(
    () => Boolean(config) && serializeConfig(config) !== savedSnapshot,
    [config, savedSnapshot],
  );

  const handleSelectPage = useCallback(
    (next: PageKey) => {
      setPage(next);
      bridge?.navigate?.(next);
    },
    [bridge],
  );

  const handleRefreshNss = useCallback(async () => {
    setIsRefreshingNss(true);
    try {
      const next = await client.getNssCheck();
      setNss(next);
    } finally {
      setIsRefreshingNss(false);
    }
  }, [client]);

  const handleUpdateGeo = useCallback(async () => {
    setIsUpdatingGeo(true);
    try {
      const res = await client.updateGeo(true, true);
      const ok = res.ok !== false;
      if (res.running) {
        setGeoUpdateState({
          running: true,
          ok: true,
          started_at: Math.floor(Date.now() / 1000),
          finished_at: 0,
          message:
            res.message || t("Updating GeoIP/GeoSite lists in background..."),
          log_tail: [],
        });
      }
      showToast(
        res.message || t("Geo update triggered."),
        ok ? "accent" : "warning",
      );
      const st = await client.getStatus();
      setStatus(st);
    } catch (err) {
      showToast(
        t(
          "Failed to update Geo lists: %s",
          err instanceof Error ? err.message : String(err),
        ),
        "danger",
      );
    } finally {
      setIsUpdatingGeo(false);
    }
  }, [client, showToast, t]);

  const handleFetchLogs = useCallback(
    (lines: number, source: LogSource) => client.getLogs(lines, source),
    [client],
  );

  const handleFetchFlows = useCallback(
    (req: FlowsRequest) => client.getFlows(req),
    [client],
  );

  const lintIssues = useMemo(
    () => (config ? lintOpenSplitConfig(config, status, t) : []),
    [config, status, t],
  );

  const handleReloadService = useCallback(async () => {
    setIsReloading(true);
    try {
      const res = await client.reload();
      const ok = res.ok !== false;
      showToast(
        res.message || t("OpenSplit reloaded."),
        ok ? "success" : "warning",
      );
      const [st, nssRes] = await Promise.all([
        client.getStatus(),
        client.getNssCheck(),
      ]);
      setStatus(st);
      setNss(nssRes);
    } catch (err) {
      showToast(
        t(
          "Failed to reload OpenSplit: %s",
          err instanceof Error ? err.message : String(err),
        ),
        "danger",
      );
    } finally {
      setIsReloading(false);
    }
  }, [client, showToast, t]);

  const handleRefreshNeighbors = useCallback(async () => {
    setIsRefreshingNeighbors(true);
    try {
      const list = await client.listNeighbors();
      setNeighbors(list);
    } catch (err) {
      showToast(
        t(
          "Failed to refresh LAN neighbors: %s",
          err instanceof Error ? err.message : String(err),
        ),
        "danger",
      );
    } finally {
      setIsRefreshingNeighbors(false);
    }
  }, [client, showToast, t]);

  const handleTestRoute = useCallback(
    (req: RouteTestRequest) => client.testRoute(req),
    [client],
  );

  const handleSave = useCallback(
    async (apply: boolean) => {
      if (!config) return;
      const blockingErr = lintIssues.find((issue) => issue.level === "error");
      if (blockingErr) {
        setPage(blockingErr.page);
        setToolsModal({ open: true, tab: "lint" });
        showToast(blockingErr.message, "danger");
        return;
      }

      setIsSaving(true);
      try {
        const res = await client.saveConfig(config, apply);
        if (res.ok === false) {
          showToast(
            t("Failed to save configuration: %s", res.error || res.message || ""),
            "danger",
          );
          return;
        }
        const [freshCfg, freshStatus, freshNss] = await Promise.all([
          client.loadConfig(),
          client.getStatus(),
          client.getNssCheck(),
        ]);
        setConfig(freshCfg);
        setSavedSnapshot(serializeConfig(freshCfg));
        setStatus(freshStatus);
        setNss(freshNss);
        showToast(
          apply
            ? t("Configuration saved and applied.")
            : t("Configuration saved."),
          "success",
        );
      } catch (err) {
        showToast(
          t(
            "Failed to save configuration: %s",
            err instanceof Error ? err.message : String(err),
          ),
          "danger",
        );
      } finally {
        setIsSaving(false);
      }
    },
    [client, config, lintIssues, showToast, t],
  );

  const handleDiscard = useCallback(() => {
    if (!savedSnapshot) return;
    setConfig(JSON.parse(savedSnapshot) as OpenSplitConfig);
    showToast(t("Changes discarded."), "default");
  }, [savedSnapshot, showToast, t]);

  const getPortalContainer = useCallback(
    () => portalContainer ?? localPortalRef.current ?? document.body,
    [portalContainer],
  );

  const counts = {
    gateways: config?.gateways.length ?? Object.keys(status.gateways || {}).length,
    rules: config?.rules.length ?? (status.stats?.rules_count || 0),
    devices: config?.devices.length ?? (status.stats?.bypass_devices_count || 0),
  };

  return (
    <UNSAFE_PortalProvider getContainer={getPortalContainer}>
      <div
        data-theme={resolvedTheme}
        className={`${resolvedTheme} opensplit-theme-root w-full`}
      >
        <AppShell
          page={page}
          onSelectPage={handleSelectPage}
          status={status}
          isMock={client.isMock}
          counts={counts}
          themeMode={themeMode}
          onChangeTheme={setThemeMode}
          isDirty={isDirty}
          isSaving={isSaving}
          isReloading={isReloading}
          lintIssues={lintIssues}
          onOpenConfigTools={(tab = "wizard") =>
            setToolsModal({ open: true, tab })
          }
          onReloadService={() => void handleReloadService()}
          onDiscardChanges={handleDiscard}
          onSaveOnly={() => void handleSave(false)}
          onSaveAndApply={() => void handleSave(true)}
          toastQueue={toastQueue}
        >
          {loading ? (
            <div className="flex flex-col items-center justify-center gap-3 py-20 text-sm text-muted">
              <Spinner size="lg" />
              <span>{t("Loading OpenSplit...")}</span>
            </div>
          ) : loadError || !config ? (
            <Alert status="danger">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Description>
                  {loadError || t("Failed to load OpenSplit data: %s", "unknown")}
                </Alert.Description>
                <div className="mt-3">
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    onPress={() => void loadAll()}
                  >
                    {t("Refresh")}
                  </Button>
                </div>
              </Alert.Content>
            </Alert>
          ) : (
            <>
              {page === "overview" ? (
                <OverviewPage
                  status={status}
                  nss={nss}
                  telemetry={telemetry}
                  gateways={config.gateways}
                  geoUpdateState={geoUpdateState}
                  isUpdatingGeo={isUpdatingGeo}
                  isRefreshingNss={isRefreshingNss}
                  onUpdateGeo={() => void handleUpdateGeo()}
                  onRefreshNss={() => void handleRefreshNss()}
                  onTestRoute={handleTestRoute}
                  onFetchLogs={handleFetchLogs}
                  onFetchFlows={handleFetchFlows}
                  onToast={showToast}
                />
              ) : null}

              {page === "general" ? (
                <GeneralPage
                  globalCfg={config.global}
                  gateways={config.gateways}
                  interfaces={interfaces}
                  onChange={(nextGlobal) =>
                    setConfig((prev) =>
                      prev ? { ...prev, global: nextGlobal } : prev,
                    )
                  }
                />
              ) : null}

              {page === "gateways" ? (
                <GatewaysPage
                  gateways={config.gateways}
                  globalCfg={config.global}
                  interfaces={interfaces}
                  neighbors={neighbors}
                  onChange={(nextGateways) =>
                    setConfig((prev) =>
                      prev ? { ...prev, gateways: nextGateways } : prev,
                    )
                  }
                  onResolveV6={(ipv4, iface, mac) =>
                    client.resolveGatewayV6(ipv4, iface, mac)
                  }
                  onToast={showToast}
                />
              ) : null}

              {page === "rules" ? (
                <RulesPage
                  rules={config.rules}
                  gateways={config.gateways}
                  globalCfg={config.global}
                  stats={status.stats}
                  onChange={(nextRules) =>
                    setConfig((prev) =>
                      prev ? { ...prev, rules: nextRules } : prev,
                    )
                  }
                />
              ) : null}

              {page === "devices" ? (
                <DevicesPage
                  devices={config.devices}
                  gateways={config.gateways}
                  neighbors={neighbors}
                  stats={status.stats}
                  isRefreshingNeighbors={isRefreshingNeighbors}
                  onChange={(nextDevices) =>
                    setConfig((prev) =>
                      prev ? { ...prev, devices: nextDevices } : prev,
                    )
                  }
                  onRefreshNeighbors={() => void handleRefreshNeighbors()}
                  onToast={showToast}
                />
              ) : null}
            </>
          )}
        </AppShell>

        {config ? (
          <ConfigToolsModal
            key={`${toolsModal.open}-${toolsModal.tab}`}
            isOpen={toolsModal.open}
            initialTab={toolsModal.tab}
            onClose={() => setToolsModal((prev) => ({ ...prev, open: false }))}
            config={config}
            lintIssues={lintIssues}
            onApplyConfig={(next) => setConfig(next)}
            onNavigatePage={handleSelectPage}
            onToast={showToast}
          />
        ) : null}

        {!portalContainer ? (
          <div
            ref={localPortalRef}
            data-theme={resolvedTheme}
            className={resolvedTheme}
          />
        ) : null}
      </div>
    </UNSAFE_PortalProvider>
  );
}

export function App({
  bridge,
  initialPage,
  shadowHost,
  portalContainer,
}: {
  bridge?: LuciBridge;
  initialPage?: PageKey;
  shadowHost?: HTMLElement | null;
  portalContainer?: HTMLElement | null;
}) {
  return (
    <I18nProvider initialLang={bridge?.lang}>
      <OpenSplitWorkspace
        bridge={bridge}
        initialPage={initialPage || bridge?.page || "overview"}
        shadowHost={shadowHost}
        portalContainer={portalContainer}
      />
    </I18nProvider>
  );
}
