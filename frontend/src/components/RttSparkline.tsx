import { useI18n } from "../i18n";
import type { RttSample } from "../types/opensplit";
import { formatLatency } from "../utils/validators";

export function RttSparkline({
  samples,
  label,
}: {
  samples?: RttSample[];
  label: string;
}) {
  const { t } = useI18n();
  if (!samples || samples.length < 2) {
    return null;
  }

  const recent = samples.slice(-40);
  const validValues = recent
    .filter((s) => s.ok && s.ms !== null && s.ms >= 0)
    .map((s) => s.ms as number);
  const dropCount = recent.filter((s) => !s.ok).length;

  const width = 180;
  const height = 28;
  const padY = 3;

  const minMs = validValues.length > 0 ? Math.min(...validValues) : 0;
  const maxMs = validValues.length > 0 ? Math.max(...validValues) : 1;
  const avgMs =
    validValues.length > 0
      ? validValues.reduce((a, b) => a + b, 0) / validValues.length
      : null;
  const span = Math.max(0.5, maxMs - minMs);

  const segments: string[] = [];
  let currentPath: string[] = [];
  const dropXs: number[] = [];

  recent.forEach((pt, idx) => {
    const x = (idx / Math.max(1, recent.length - 1)) * width;
    if (!pt.ok || pt.ms === null) {
      if (currentPath.length > 0) {
        segments.push(currentPath.join(" "));
        currentPath = [];
      }
      dropXs.push(x);
      return;
    }
    const norm = (pt.ms - minMs) / span;
    const y = height - padY - norm * (height - padY * 2);
    currentPath.push(
      `${currentPath.length === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`,
    );
  });
  if (currentPath.length > 0) {
    segments.push(currentPath.join(" "));
  }

  return (
    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-border/70 pt-2">
      <svg
        role="img"
        aria-label={label}
        viewBox={`0 0 ${width} ${height}`}
        className="h-7 w-40 max-w-full overflow-visible"
      >
        <line
          x1="0"
          y1={height - 1}
          x2={width}
          y2={height - 1}
          className="stroke-border"
          strokeWidth="1"
        />
        {segments.map((d, i) => (
          <path
            key={i}
            d={d}
            fill="none"
            className="stroke-accent"
            strokeWidth="1.6"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        ))}
        {dropXs.map((x, i) => (
          <line
            key={i}
            x1={x.toFixed(1)}
            y1="2"
            x2={x.toFixed(1)}
            y2={height - 2}
            className="stroke-danger"
            strokeWidth="1.5"
            strokeDasharray="2 2"
          />
        ))}
      </svg>

      <div className="os-num flex flex-wrap items-center gap-2 text-[11px] text-muted">
        {avgMs !== null ? (
          <>
            <span>{t("Avg %s", formatLatency(avgMs))}</span>
            <span>{t("Min %s", formatLatency(minMs))}</span>
          </>
        ) : null}
        {dropCount > 0 ? (
          <span className="font-medium text-danger">
            {t("Drop %d", dropCount)}
          </span>
        ) : null}
      </div>
    </div>
  );
}
