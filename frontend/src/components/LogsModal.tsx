import {
  Alert,
  Button,
  Chip,
  Input,
  Modal,
  Spinner,
  Switch,
  Tabs,
} from "@heroui/react";
import { Check, Copy, RefreshCw, Search, Terminal } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useI18n } from "../i18n";
import type { LogSource, LogsResponse } from "../types/opensplit";

interface LogsModalProps {
  isOpen: boolean;
  onClose: () => void;
  onFetchLogs: (lines: number, source: LogSource) => Promise<LogsResponse>;
  onToast: (
    title: string,
    variant?: "default" | "accent" | "success" | "warning" | "danger",
  ) => void;
}

function classifyLogLine(line: string): string {
  const lower = line.toLowerCase();
  if (lower.includes("error") || lower.includes("err ") || lower.includes("failed")) {
    return "text-danger";
  }
  if (lower.includes("warn") || lower.includes("failover") || lower.includes("failing")) {
    return "text-warning";
  }
  if (lower.includes("[geo-update]") || lower.includes("[geo]")) {
    return "text-accent";
  }
  return "text-foreground/90";
}

export function LogsModal({
  isOpen,
  onClose,
  onFetchLogs,
  onToast,
}: LogsModalProps) {
  const { t } = useI18n();
  const [source, setSource] = useState<LogSource>("all");
  const [filter, setFilter] = useState("");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lines, setLines] = useState<string[]>([]);
  const [copied, setCopied] = useState(false);

  const loadLogs = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setError(null);
      try {
        const res = await onFetchLogs(200, source);
        if (res.ok === false && res.error) {
          setError(res.error);
        } else {
          setLines(Array.isArray(res.lines) ? res.lines : []);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [onFetchLogs, source],
  );

  useEffect(() => {
    if (!isOpen) return;
    void loadLogs(false);
  }, [isOpen, loadLogs]);

  useEffect(() => {
    if (!isOpen || !autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadLogs(true);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [isOpen, autoRefresh, loadLogs]);

  const filteredLines = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return lines;
    return lines.filter((line) => line.toLowerCase().includes(q));
  }, [lines, filter]);

  const handleCopy = async () => {
    const text = filteredLines.join("\n");
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      onToast(t("Copied to clipboard."), "success");
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard failures on insecure HTTP contexts
    }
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
          <Modal.Dialog className="max-h-[88vh] sm:max-w-4xl">
            <Modal.CloseTrigger />
            <Modal.Header>
              <div className="flex flex-wrap items-center gap-2">
                <Terminal aria-hidden="true" className="size-4 text-accent" />
                <Modal.Heading>{t("OpenSplit Logs")}</Modal.Heading>
                <Chip size="sm" variant="secondary" className="os-num">
                  <Chip.Label>{t("%d lines", filteredLines.length)}</Chip.Label>
                </Chip>
              </div>
            </Modal.Header>

            <Modal.Body className="flex flex-col gap-3 px-5 py-3">
              {/* Controls bar */}
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <Tabs
                  selectedKey={source}
                  onSelectionChange={(k) => setSource(String(k) as LogSource)}
                >
                  <Tabs.ListContainer className="w-fit max-w-full overflow-hidden rounded-full bg-surface-secondary">
                    <Tabs.List
                      aria-label={t("OpenSplit Logs")}
                      className="inline-flex min-w-max gap-1 p-1"
                    >
                      <Tabs.Tab
                        id="all"
                        className="w-auto shrink-0 px-3 py-1 text-xs whitespace-nowrap"
                      >
                        {t("All Logs")}
                        <Tabs.Indicator />
                      </Tabs.Tab>
                      <Tabs.Tab
                        id="syslog"
                        className="w-auto shrink-0 px-3 py-1 text-xs whitespace-nowrap"
                      >
                        {t("Syslog")}
                        <Tabs.Indicator />
                      </Tabs.Tab>
                      <Tabs.Tab
                        id="geo"
                        className="w-auto shrink-0 px-3 py-1 text-xs whitespace-nowrap"
                      >
                        {t("Geo Update Log")}
                        <Tabs.Indicator />
                      </Tabs.Tab>
                    </Tabs.List>
                  </Tabs.ListContainer>
                </Tabs>

                <div className="flex flex-wrap items-center gap-2">
                  <search className="w-48 sm:w-56">
                    <div className="relative flex items-center">
                      <Search
                        aria-hidden="true"
                        className="pointer-events-none absolute start-2.5 size-3.5 text-muted"
                      />
                      <Input
                        type="search"
                        aria-label={t("Filter logs...")}
                        value={filter}
                        onChange={(e) => setFilter(e.target.value)}
                        placeholder={t("Filter logs...")}
                        className="w-full ps-8 text-xs"
                      />
                    </div>
                  </search>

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
                    onPress={() => void loadLogs(false)}
                    className="gap-1"
                  >
                    {loading ? (
                      <Spinner size="sm" />
                    ) : (
                      <RefreshCw aria-hidden="true" className="size-3.5" />
                    )}
                    {t("Refresh")}
                  </Button>

                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    isDisabled={filteredLines.length === 0}
                    onPress={() => void handleCopy()}
                    className="gap-1"
                  >
                    {copied ? (
                      <Check aria-hidden="true" className="size-3.5 text-success" />
                    ) : (
                      <Copy aria-hidden="true" className="size-3.5" />
                    )}
                    {t("Copy")}
                  </Button>
                </div>
              </div>

              {error ? (
                <Alert status="danger">
                  <Alert.Indicator />
                  <Alert.Content>
                    <Alert.Description className="text-xs">
                      {error}
                    </Alert.Description>
                  </Alert.Content>
                </Alert>
              ) : null}

              {/* Log console */}
              <div className="os-mono max-h-[52vh] min-h-[260px] overflow-auto rounded-lg border border-border bg-surface-secondary/70 p-3 text-xs leading-relaxed">
                {loading && lines.length === 0 ? (
                  <div className="flex items-center justify-center py-12">
                    <Spinner size="md" />
                  </div>
                ) : filteredLines.length === 0 ? (
                  <div className="py-12 text-center font-sans text-sm text-muted">
                    {t("No log entries found.")}
                  </div>
                ) : (
                  <div className="flex flex-col gap-0.5">
                    {filteredLines.map((line, idx) => (
                      <div
                        key={`${idx}-${line.slice(0, 24)}`}
                        className={`break-all whitespace-pre-wrap ${classifyLogLine(line)}`}
                      >
                        {line}
                      </div>
                    ))}
                  </div>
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
