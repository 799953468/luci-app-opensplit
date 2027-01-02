import {
  Alert,
  Button,
  Card,
  Chip,
  Modal,
  Tabs,
} from "@heroui/react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileJson,
  ShieldAlert,
  Sparkles,
  Upload,
  Wrench,
} from "lucide-react";
import { useRef, useState } from "react";
import { useI18n } from "../i18n";
import type { OpenSplitConfig, PageKey } from "../types/opensplit";
import {
  applyScenarioPreset,
  parseImportedConfig,
  serializeExportConfig,
  type LintIssue,
  type ScenarioPresetId,
} from "../utils/configLint";

interface ConfigToolsModalProps {
  isOpen: boolean;
  initialTab?: "wizard" | "backup" | "lint";
  onClose: () => void;
  config: OpenSplitConfig;
  lintIssues: LintIssue[];
  onApplyConfig: (next: OpenSplitConfig) => void;
  onNavigatePage: (page: PageKey) => void;
  onToast: (
    title: string,
    variant?: "default" | "accent" | "success" | "warning" | "danger",
  ) => void;
}

export function ConfigToolsModal({
  isOpen,
  initialTab = "wizard",
  onClose,
  config,
  lintIssues,
  onApplyConfig,
  onNavigatePage,
  onToast,
}: ConfigToolsModalProps) {
  const { t } = useI18n();
  const [tab, setTab] = useState<string>(initialTab);
  const [importText, setImportText] = useState("");
  const [importError, setImportError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const scenarios: Array<{
    id: ScenarioPresetId;
    title: string;
    description: string;
  }> = [
    {
      id: "cn_direct",
      title: t("China Direct + Overseas Bypass"),
      description: t(
        "Default traffic routes through primary bypass gateway; Mainland China GeoIP & GeoSite route directly through main WAN for full PPE/NSS offload.",
      ),
    },
    {
      id: "selective_proxy",
      title: t("Direct Default + Selective Proxy"),
      description: t(
        "All traffic defaults to Direct WAN; only overseas, AI, GitHub, Google, and Telegram traffic routes via bypass gateway.",
      ),
    },
    {
      id: "dual_ha",
      title: t("Dual-Gateway Active/Backup HA"),
      description: t(
        "Primary gateway fails over to secondary backup gateway before falling back to Direct WAN, with independent IPv4/IPv6 health probing.",
      ),
    },
  ];

  const handleExport = () => {
    const json = serializeExportConfig(config);
    const blob = new Blob([json], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const dateStr = new Date().toISOString().slice(0, 10);
    const a = document.createElement("a");
    a.href = url;
    a.download = `opensplit-config-${dateStr}.json`;
    a.click();
    URL.revokeObjectURL(url);
    onToast(t("Configuration exported."), "success");
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      setImportText(String(reader.result || ""));
      setImportError(null);
    };
    reader.readAsText(file);
    e.target.value = "";
  };

  const handleImport = () => {
    const res = parseImportedConfig(importText);
    if (!res.ok) {
      setImportError(res.error);
      return;
    }
    setImportError(null);
    onApplyConfig(res.config);
    onToast(
      t(
        "Imported %d gateways, %d rules, %d devices into draft.",
        res.config.gateways.length,
        res.config.rules.length,
        res.config.devices.length,
      ),
      "success",
    );
    onClose();
  };

  const handleApplyScenario = (preset: ScenarioPresetId, title: string) => {
    const next = applyScenarioPreset(config, preset);
    onApplyConfig(next);
    onToast(
      t(
        'Template "%s" loaded into draft. Review and click "Save & Apply".',
        title,
      ),
      "success",
    );
    onClose();
  };

  return (
    <Modal>
      <Modal.Backdrop
        isOpen={isOpen}
        onOpenChange={(open) => {
          if (!open) onClose();
        }}
      >
        <Modal.Container placement="center" size="lg">
          <Modal.Dialog className="max-h-[88vh] sm:max-w-2xl">
            <Modal.CloseTrigger />
            <Modal.Header>
              <div className="flex items-center gap-2">
                <Wrench aria-hidden="true" className="size-4 text-accent" />
                <Modal.Heading>
                  {t("Configuration Tools & Wizards")}
                </Modal.Heading>
              </div>
            </Modal.Header>

            <Modal.Body className="flex flex-col gap-4 overflow-y-auto px-5 py-4">
              <Tabs selectedKey={tab} onSelectionChange={(k) => setTab(String(k))}>
                <Tabs.ListContainer className="w-fit max-w-full overflow-hidden rounded-full bg-surface-secondary">
                  <Tabs.List
                    aria-label={t("Configuration Tools & Wizards")}
                    className="inline-flex min-w-max gap-1 p-1"
                  >
                    <Tabs.Tab
                      id="wizard"
                      className="w-auto shrink-0 px-3.5 py-1.5 text-xs whitespace-nowrap"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <Sparkles aria-hidden="true" className="size-3.5" />
                        {t("Scenario Wizard")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab
                      id="backup"
                      className="w-auto shrink-0 px-3.5 py-1.5 text-xs whitespace-nowrap"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <FileJson aria-hidden="true" className="size-3.5" />
                        {t("Backup & Restore")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab
                      id="lint"
                      className="w-auto shrink-0 px-3.5 py-1.5 text-xs whitespace-nowrap"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <ShieldAlert aria-hidden="true" className="size-3.5" />
                        {t("Consistency Check")}
                        {lintIssues.length > 0 ? (
                          <Chip
                            size="sm"
                            color={
                              lintIssues.some((i) => i.level === "error")
                                ? "danger"
                                : "warning"
                            }
                            variant="soft"
                            className="os-num"
                          >
                            <Chip.Label>{lintIssues.length}</Chip.Label>
                          </Chip>
                        ) : null}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                  </Tabs.List>
                </Tabs.ListContainer>

                {/* Tab 1: Quick-Start Scenario Wizard */}
                <Tabs.Panel id="wizard" className="flex flex-col gap-3 pt-4">
                  {scenarios.map((sc) => (
                    <Card
                      key={sc.id}
                      className="border border-border bg-surface-secondary/40 p-4"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <div className="text-sm font-semibold text-foreground">
                            {sc.title}
                          </div>
                          <p className="mt-1 text-xs leading-relaxed text-muted">
                            {sc.description}
                          </p>
                        </div>
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          onPress={() => handleApplyScenario(sc.id, sc.title)}
                        >
                          {t("Apply Template")}
                        </Button>
                      </div>
                    </Card>
                  ))}
                </Tabs.Panel>

                {/* Tab 2: JSON Backup & Restore */}
                <Tabs.Panel id="backup" className="flex flex-col gap-4 pt-4">
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-surface-secondary/40 p-4">
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-semibold text-foreground">
                        {t("Export Configuration (JSON)")}
                      </div>
                      <p className="mt-1 text-xs text-muted">
                        {t(
                          "Download a portable JSON backup of all global settings, gateways, split rules, and device policies.",
                        )}
                      </p>
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      variant="primary"
                      onPress={handleExport}
                      className="gap-1.5"
                    >
                      <Download aria-hidden="true" className="size-3.5" />
                      {t("Download Backup")}
                    </Button>
                  </div>

                  <div className="flex flex-col gap-2.5 rounded-lg border border-border bg-surface-secondary/40 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="text-sm font-semibold text-foreground">
                          {t("Import Configuration (JSON)")}
                        </div>
                        <p className="mt-0.5 text-xs text-muted">
                          {t(
                            "Upload a previously exported OpenSplit JSON file or paste JSON below. Imported settings are loaded into draft first so you can review before applying.",
                          )}
                        </p>
                      </div>
                      <input
                        ref={fileInputRef}
                        type="file"
                        accept=".json,application/json"
                        className="sr-only"
                        onChange={handleFileChange}
                      />
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        onPress={() => fileInputRef.current?.click()}
                        className="gap-1.5"
                      >
                        <Upload aria-hidden="true" className="size-3.5" />
                        {t("Choose JSON File")}
                      </Button>
                    </div>

                    <textarea
                      aria-label={t("Import Configuration (JSON)")}
                      rows={6}
                      value={importText}
                      onChange={(e) => {
                        setImportText(e.target.value);
                        if (importError) setImportError(null);
                      }}
                      placeholder={t("Paste OpenSplit JSON here...")}
                      className="os-mono w-full rounded-lg border border-border bg-field-background p-2.5 text-xs text-foreground focus-visible:outline-2 focus-visible:outline-accent"
                    />

                    {importError ? (
                      <Alert status="danger">
                        <Alert.Indicator />
                        <Alert.Content>
                          <Alert.Description className="text-xs">
                            {importError}
                          </Alert.Description>
                        </Alert.Content>
                      </Alert>
                    ) : null}

                    <div className="flex justify-end">
                      <Button
                        type="button"
                        size="sm"
                        variant="primary"
                        isDisabled={!importText.trim()}
                        onPress={handleImport}
                      >
                        {t("Load into Draft")}
                      </Button>
                    </div>
                  </div>
                </Tabs.Panel>

                {/* Tab 3: Pre-Save Consistency Lint */}
                <Tabs.Panel id="lint" className="flex flex-col gap-2.5 pt-4">
                  {lintIssues.length === 0 ? (
                    <Alert status="success">
                      <Alert.Indicator>
                        <CheckCircle2 aria-hidden="true" className="size-4" />
                      </Alert.Indicator>
                      <Alert.Content>
                        <Alert.Description className="text-xs">
                          {t("No configuration issues detected.")}
                        </Alert.Description>
                      </Alert.Content>
                    </Alert>
                  ) : (
                    lintIssues.map((issue, idx) => (
                      <Alert
                        key={`${issue.page}-${idx}`}
                        status={issue.level === "error" ? "danger" : "warning"}
                      >
                        <Alert.Indicator>
                          <AlertTriangle aria-hidden="true" className="size-4" />
                        </Alert.Indicator>
                        <Alert.Content className="flex flex-row items-center justify-between gap-3">
                          <Alert.Description className="text-xs">
                            {issue.message}
                          </Alert.Description>
                          <Button
                            type="button"
                            size="sm"
                            variant="secondary"
                            onPress={() => {
                              onNavigatePage(issue.page);
                              onClose();
                            }}
                            className="shrink-0 text-xs"
                          >
                            {t("Inspect")}
                          </Button>
                        </Alert.Content>
                      </Alert>
                    ))
                  )}
                </Tabs.Panel>
              </Tabs>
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
