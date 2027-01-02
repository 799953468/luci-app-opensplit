import {
  Button,
  Chip,
  Spinner,
  Tabs,
  Toast,
  type ToastContentValue,
  type ToastQueue,
} from "@heroui/react";
import {
  Activity,
  GitFork,
  Globe,
  Laptop,
  Monitor,
  Moon,
  RefreshCw,
  AlertTriangle,
  RotateCcw,
  Router,
  Save,
  Settings,
  Sun,
  Wrench,
} from "lucide-react";
import React from "react";
import { useI18n } from "../i18n";
import type { PageKey, StatusResponse, ThemeMode } from "../types/opensplit";
import type { LintIssue } from "../utils/configLint";
import { OffloadStackChip, ServiceStatusChip } from "./StatusPill";

function OpenSplitEmblem() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 28 28"
      className="size-7 shrink-0"
      fill="none"
    >
      <rect
        x="1"
        y="1"
        width="26"
        height="26"
        rx="6"
        className="fill-surface-secondary stroke-border"
        strokeWidth="1.25"
      />
      {/* Ingress trunk */}
      <path
        d="M6 14H12"
        className="stroke-foreground"
        strokeWidth="2.2"
        strokeLinecap="round"
      />
      {/* Direct WAN branch (green) */}
      <path
        d="M12 14C14.5 14 15.5 9.5 18.5 9.5H22"
        className="stroke-success"
        strokeWidth="2.2"
        strokeLinecap="round"
      />
      <circle cx="22" cy="9.5" r="2" className="fill-success" />
      {/* Bypass Gateway branch (accent) */}
      <path
        d="M12 14C14.5 14 15.5 18.5 18.5 18.5H22"
        className="stroke-accent"
        strokeWidth="2.2"
        strokeLinecap="round"
      />
      <circle cx="22" cy="18.5" r="2" className="fill-accent" />
    </svg>
  );
}

interface AppShellProps {
  page: PageKey;
  onSelectPage: (page: PageKey) => void;
  status: StatusResponse;
  isMock: boolean;
  counts: {
    gateways: number;
    rules: number;
    devices: number;
  };
  themeMode: ThemeMode;
  onChangeTheme: (mode: ThemeMode) => void;
  isDirty: boolean;
  isSaving: boolean;
  isReloading: boolean;
  lintIssues: LintIssue[];
  onOpenConfigTools: (tab?: "wizard" | "backup" | "lint") => void;
  onReloadService: () => void;
  onDiscardChanges: () => void;
  onSaveOnly: () => void;
  onSaveAndApply: () => void;
  toastQueue: ToastQueue<ToastContentValue>;
  children: React.ReactNode;
}

const NEXT_THEME: Record<ThemeMode, ThemeMode> = {
  auto: "light",
  light: "dark",
  dark: "auto",
};

export function AppShell({
  page,
  onSelectPage,
  status,
  isMock,
  counts,
  themeMode,
  onChangeTheme,
  isDirty,
  isSaving,
  isReloading,
  lintIssues,
  onOpenConfigTools,
  onReloadService,
  onDiscardChanges,
  onSaveOnly,
  onSaveAndApply,
  toastQueue,
  children,
}: AppShellProps) {
  const lintErrors = lintIssues.filter((i) => i.level === "error").length;
  const lintWarnings = lintIssues.filter((i) => i.level === "warning").length;
  const { locale, setLocale, t } = useI18n();

  const ThemeIcon =
    themeMode === "light" ? Sun : themeMode === "dark" ? Moon : Monitor;
  const themeLabel =
    themeMode === "light"
      ? t("Light")
      : themeMode === "dark"
        ? t("Dark")
        : t("Auto");

  const navItems: Array<{
    id: PageKey;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: number;
  }> = [
    { id: "overview", label: t("Overview"), icon: Activity },
    { id: "general", label: t("General"), icon: Settings },
    { id: "gateways", label: t("Gateways"), icon: Router, badge: counts.gateways },
    { id: "rules", label: t("Split Rules"), icon: GitFork, badge: counts.rules },
    {
      id: "devices",
      label: t("Device Policies"),
      icon: Laptop,
      badge: counts.devices,
    },
  ];

  return (
    <div className="opensplit-shell min-h-full w-full">
      <div className="mx-auto max-w-[1320px] px-3 py-4 sm:px-5 sm:py-5">
        {/* Top Command Header */}
        <div className="mb-4 rounded-xl border border-border bg-surface shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-5">
            <div className="flex flex-wrap items-center gap-2.5">
              <OpenSplitEmblem />
              <h1 className="m-0 text-lg font-semibold tracking-tight text-foreground">
                {t("OpenSplit")}
              </h1>
              <div className="flex flex-wrap items-center gap-1.5">
                <ServiceStatusChip
                  running={status.running}
                  enabled={status.enabled}
                />
                <OffloadStackChip stack={status.nss?.detected_stack} />
                {isMock ? (
                  <Chip size="sm" color="warning" variant="soft">
                    <Chip.Label>{t("Preview Mode (Mock Data)")}</Chip.Label>
                  </Chip>
                ) : null}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onPress={() => onOpenConfigTools("wizard")}
                className="gap-1.5 text-xs font-medium"
              >
                <Wrench aria-hidden="true" className="size-3.5" />
                <span className="hidden md:inline">{t("Config Tools")}</span>
              </Button>

              <Button
                type="button"
                size="sm"
                variant="ghost"
                aria-label={`${t("Language")}: ${locale === "zh" ? "中文" : "EN"}`}
                onPress={() => setLocale(locale === "zh" ? "en" : "zh")}
                className="gap-1.5 text-xs font-medium"
              >
                <Globe aria-hidden="true" className="size-3.5" />
                {locale === "zh" ? "中文 / EN" : "EN / 中文"}
              </Button>

              <Button
                type="button"
                size="sm"
                variant="ghost"
                aria-label={`${t("Theme")}: ${themeLabel}`}
                onPress={() => onChangeTheme(NEXT_THEME[themeMode])}
                className="gap-1.5 text-xs font-medium"
              >
                <ThemeIcon aria-hidden="true" className="size-3.5" />
                <span className="hidden sm:inline">{themeLabel}</span>
              </Button>

              <Button
                type="button"
                size="sm"
                variant="secondary"
                isDisabled={isReloading}
                onPress={onReloadService}
                className="gap-1.5"
              >
                {isReloading ? (
                  <Spinner size="sm" />
                ) : (
                  <RefreshCw aria-hidden="true" className="size-3.5" />
                )}
                <span>{t("Reload Service")}</span>
              </Button>
            </div>
          </div>

          {/* Primary Section Tabs */}
          <nav
            aria-label="OpenSplit"
            className="border-t border-separator px-3 py-2 sm:px-5"
          >
            <Tabs
              selectedKey={page}
              onSelectionChange={(key) => onSelectPage(String(key) as PageKey)}
              className="w-full"
            >
              <Tabs.ListContainer className="w-fit max-w-full overflow-hidden rounded-full bg-surface-secondary/70">
                <Tabs.List
                  aria-label="OpenSplit sections"
                  className="inline-flex min-w-max gap-1 p-1"
                >
                  {navItems.map((item) => {
                    const Icon = item.icon;
                    return (
                      <Tabs.Tab
                        key={item.id}
                        id={item.id}
                        className="flex w-auto shrink-0 items-center gap-1.5 px-3 py-1.5 text-sm font-medium whitespace-nowrap"
                      >
                        <Icon aria-hidden="true" className="size-4 shrink-0" />
                        <span>{item.label}</span>
                        {item.badge !== undefined ? (
                          <span className="os-num ms-0.5 rounded-full bg-surface-tertiary px-1.5 py-0.25 text-[11px] font-semibold text-muted">
                            {item.badge}
                          </span>
                        ) : null}
                        <Tabs.Indicator />
                      </Tabs.Tab>
                    );
                  })}
                </Tabs.List>
              </Tabs.ListContainer>
            </Tabs>
          </nav>
        </div>

        {/* Active Page Content */}
        <main className={isDirty ? "pb-24" : "pb-6"}>{children}</main>
      </div>

      {/* Sticky Unsaved Changes Bar */}
      {isDirty ? (
        <div
          role="region"
          aria-label={t("Unsaved changes")}
          className="fixed inset-x-0 bottom-0 z-40 border-t border-border bg-surface/95 px-4 py-3 shadow-lg backdrop-blur-sm"
        >
          <div className="mx-auto flex max-w-[1320px] flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-foreground">
              <span
                aria-hidden="true"
                className="inline-block size-2 rounded-full bg-warning"
              />
              <span>{t("Unsaved changes")}</span>
              {lintErrors > 0 || lintWarnings > 0 ? (
                <Button
                  type="button"
                  size="sm"
                  variant={lintErrors > 0 ? "danger-soft" : "secondary"}
                  onPress={() => onOpenConfigTools("lint")}
                  className="gap-1 text-xs"
                >
                  <AlertTriangle aria-hidden="true" className="size-3.5" />
                  {lintErrors > 0
                    ? t("%d errors, %d warnings", lintErrors, lintWarnings)
                    : t("%d warnings", lintWarnings)}
                </Button>
              ) : null}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                variant="ghost"
                isDisabled={isSaving}
                onPress={onDiscardChanges}
                className="gap-1.5"
              >
                <RotateCcw aria-hidden="true" className="size-3.5" />
                {t("Discard")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="secondary"
                isDisabled={isSaving}
                onPress={onSaveOnly}
              >
                {t("Save")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="primary"
                isDisabled={isSaving}
                onPress={onSaveAndApply}
                className="gap-1.5"
              >
                {isSaving ? (
                  <Spinner size="sm" />
                ) : (
                  <Save aria-hidden="true" className="size-3.5" />
                )}
                {t("Save & Apply")}
              </Button>
            </div>
          </div>
        </div>
      ) : null}

      {/* Toast Notifications */}
      <Toast.Provider placement="bottom end" queue={toastQueue}>
        {({ toast: toastItem }) => {
          const content = toastItem.content as ToastContentValue;
          return (
            <Toast
              toast={toastItem}
              variant={content.variant}
              className="border border-border bg-overlay text-overlay-foreground shadow-lg"
            >
              <Toast.Content>
                <Toast.Indicator variant={content.variant} />
                <div className="flex flex-col gap-0.5">
                  {content.title ? (
                    <Toast.Title className="text-sm font-semibold">
                      {content.title}
                    </Toast.Title>
                  ) : null}
                  {content.description ? (
                    <Toast.Description className="text-xs text-muted">
                      {content.description}
                    </Toast.Description>
                  ) : null}
                </div>
              </Toast.Content>
              <Toast.CloseButton />
            </Toast>
          );
        }}
      </Toast.Provider>
    </div>
  );
}
