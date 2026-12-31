import { Chip } from "@heroui/react";
import { useI18n } from "../i18n";

export type SemanticTone = "success" | "accent" | "warning" | "danger" | "default";

export function StatusDot({ tone }: { tone: SemanticTone }) {
  const bg =
    tone === "success"
      ? "bg-success"
      : tone === "accent"
        ? "bg-accent"
        : tone === "warning"
          ? "bg-warning"
          : tone === "danger"
            ? "bg-danger"
            : "bg-muted";
  return (
    <span
      aria-hidden="true"
      className={`inline-block size-1.5 shrink-0 rounded-full ${bg}`}
    />
  );
}

export function StatusChip({
  label,
  tone = "default",
  dot = false,
  size = "sm",
  className = "",
}: {
  label: string;
  tone?: SemanticTone;
  dot?: boolean;
  size?: "sm" | "md" | "lg";
  className?: string;
}) {
  return (
    <Chip
      color={tone}
      size={size}
      variant="soft"
      className={`font-medium whitespace-nowrap ${className}`}
    >
      {dot ? <StatusDot tone={tone} /> : null}
      <Chip.Label>{label}</Chip.Label>
    </Chip>
  );
}

export function ServiceStatusChip({
  running,
  enabled,
}: {
  running?: boolean;
  enabled?: boolean;
}) {
  const { t } = useI18n();
  if (running) {
    return <StatusChip label={t("Running")} tone="success" dot />;
  }
  if (!enabled) {
    return <StatusChip label={t("Disabled")} tone="default" />;
  }
  return <StatusChip label={t("Stopped")} tone="danger" dot />;
}

export function OffloadStackChip({ stack }: { stack?: string }) {
  const { t } = useI18n();
  if (stack === "ppe-nss") {
    return <StatusChip label={t("PPE + NSS")} tone="success" dot />;
  }
  if (stack === "nss-ecm") {
    return <StatusChip label={t("NSS-ECM")} tone="accent" dot />;
  }
  if (stack === "off") {
    return <StatusChip label={t("Disabled")} tone="default" />;
  }
  return <StatusChip label={t("Generic")} tone="default" />;
}

export function GatewayStatusChip({ status }: { status?: string }) {
  const { t } = useI18n();
  if (status === "up") {
    return <StatusChip label={t("UP")} tone="success" dot />;
  }
  if (status === "degraded") {
    return <StatusChip label={t("DEGRADED")} tone="warning" dot />;
  }
  if (status === "down") {
    return <StatusChip label={t("DOWN")} tone="danger" dot />;
  }
  return <StatusChip label={t("DISABLED")} tone="default" />;
}

export function LevelChip({ level, label }: { level?: string; label?: string }) {
  const { t } = useI18n();
  const norm = (level || "info").toLowerCase();
  const tone: SemanticTone =
    norm === "ok" || norm === "success"
      ? "success"
      : norm === "warn" || norm === "warning"
        ? "warning"
        : norm === "error" || norm === "danger"
          ? "danger"
          : norm === "info"
            ? "accent"
            : "default";
  const text = label ?? (norm === "ok" ? t("OK") : norm.toUpperCase());
  return <StatusChip label={text} tone={tone} dot={norm === "ok" || norm === "error"} />;
}

export function NeighborStateChip({ state }: { state?: string }) {
  const st = (state || "UNKNOWN").toUpperCase();
  let tone: SemanticTone = "default";
  let dot = false;
  if (st === "REACHABLE" || st === "PERMANENT") {
    tone = "success";
    dot = true;
  } else if (st === "DELAY" || st === "PROBE" || st === "DHCP") {
    tone = "accent";
  } else if (st === "STALE") {
    tone = "warning";
  }
  return <StatusChip label={st} tone={tone} dot={dot} />;
}
