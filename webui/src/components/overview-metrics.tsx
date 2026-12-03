import { ArrowDown, ArrowUp, Timer } from "lucide-react";
import { useMemo, useState } from "react";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import { label } from "../contract/invariants";
import { EMPTY_TELEMETRY, measureOverview, type TelemetryPoint } from "../overview-telemetry";

const METRICS = [
  ["download", ArrowDown],
  ["upload", ArrowUp],
  ["latency", Timer],
] as const;
type Metric = (typeof METRICS)[number][0];

function displayValue(value: number | null, metric: Metric, number: Intl.NumberFormat) {
  if (value === null) return { value: "—", unit: "" };
  if (metric === "latency") return { value: number.format(value), unit: "ms" };
  if (value >= 1e9) return { value: number.format(value / 1e9), unit: "Gbps" };
  if (value >= 1e6) return { value: number.format(value / 1e6), unit: "Mbps" };
  if (value >= 1e3) return { value: number.format(value / 1e3), unit: "Kbps" };
  return { value: number.format(value), unit: "bps" };
}

function MetricTrend({ points, metric }: { points: TelemetryPoint[]; metric: Metric }) {
  // Draw only the last uninterrupted measurement window. Unknown values are
  // not interpolated, including after a runtime reset.
  let start = points.length;
  while (start > 0 && points[start - 1][metric] !== null) start -= 1;
  const segment = points.slice(start);
  if (segment.length < 3) return null;
  const first = segment[0].at;
  const last = segment[segment.length - 1];
  const max = Math.max(1, ...segment.map((point) => point[metric] ?? 0));
  const coordinates = segment.map((point) => {
    const x = 2 + (point.at - first) / (last.at - first) * 96;
    const y = 25 - ((point[metric] ?? 0) / max) * 21;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  return (
    <svg className="overview-metric-trend" viewBox="0 0 100 28" aria-hidden="true">
      <polygon points={`2,28 ${coordinates.join(" ")} 98,28`} />
      <polyline points={coordinates.join(" ")} vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

export function OverviewMetrics({ snapshot, sampledAt, locale }: {
  snapshot: NodeSnapshot;
  sampledAt: number | null;
  locale: Locale;
}) {
  const [reading, setReading] = useState(() => ({
    at: sampledAt,
    telemetry: measureOverview(EMPTY_TELEMETRY, snapshot, sampledAt),
  }));
  if (reading.at !== sampledAt) {
    setReading({ at: sampledAt, telemetry: measureOverview(reading.telemetry, snapshot, sampledAt) });
  }
  const number = useMemo(() => new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }), [locale]);
  const points = sampledAt === null ? [] : reading.telemetry.points;
  const latest = points.at(-1);
  return (
    <dl className="overview-metrics" data-testid="overview-metrics" aria-label={label(locale, "overview.metric.title")}>
      {METRICS.map(([metric, Icon]) => {
        const raw = latest?.[metric] ?? null;
        const display = displayValue(raw, metric, number);
        return (
          <div className={`overview-metric overview-metric-${metric}`} key={metric}>
            <dt title={label(locale, `overview.metric.${metric}.scope`)}>
              <span className="overview-metric-icon"><Icon size={16} aria-hidden="true" /></span>
              {label(locale, `overview.metric.${metric}`)}
            </dt>
            <dd aria-label={raw === null ? label(locale, "overview.metric.unmeasured") : undefined}>
              {display.value}{display.unit ? <small>{display.unit}</small> : null}
            </dd>
            <MetricTrend points={points} metric={metric} />
          </div>
        );
      })}
    </dl>
  );
}
