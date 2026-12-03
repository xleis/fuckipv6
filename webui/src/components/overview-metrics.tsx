import { ArrowDown, ArrowUp, ChevronDown, ChevronRight, Globe2, Radio, Signal } from "lucide-react";
import { useId, useMemo, useState } from "react";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import { i18n, label, trafficProtectionStatus } from "../contract/invariants";
import {
  connectionTotals, EMPTY_TELEMETRY, isMeasuringNetwork, measureOverview,
  OVERVIEW_GRAPH_MS, type TelemetryPoint,
} from "../overview-telemetry";

const DIRECTIONS = [["download", ArrowDown], ["upload", ArrowUp]] as const;
const GRAPH_TICKS = [1, 0.75, 0.5, 0.25, 0];
const SPEED_UNITS = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
const VOLUME_UNITS = ["B", "KB", "MB", "GB", "TB"];

function unitFor(value: number, units: string[]) {
  return Math.min(units.length - 1, Math.max(0, Math.floor(Math.log10(value || 1) / 3)));
}

function reading(value: number | null, unit: string, number: Intl.NumberFormat) {
  return value === null ? "—" : `${number.format(value)} ${unit}`;
}

function rate(value: number | null, number: Intl.NumberFormat) {
  const scale = unitFor(value ?? 0, SPEED_UNITS);
  return value === null ? { value: "—", unit: "" } : { value: number.format(value / 1000 ** scale), unit: SPEED_UNITS[scale] };
}

function volume(value: number | undefined, number: Intl.NumberFormat) {
  const scale = unitFor(value ?? 0, VOLUME_UNITS);
  return reading(value === undefined ? null : value / 1000 ** scale, VOLUME_UNITS[scale], number);
}

function TrafficGraph({ points, number, locale }: {
  points: TelemetryPoint[]; number: Intl.NumberFormat; locale: Locale;
}) {
  const id = useId();
  const lastAt = points.at(-1)?.at ?? 0;
  const peak = Math.max(0, ...points.map((point) => Math.max(point.download ?? 0, point.upload ?? 0)));
  const magnitude = 10 ** Math.floor(Math.log10(peak || 1));
  const top = ([1, 2, 4, 8, 10].find((step) => step * magnitude >= peak) ?? 10) * magnitude;
  const scale = unitFor(top, SPEED_UNITS);
  const hasValues = points.some((point) => point.download !== null || point.upload !== null);
  return (
    <div className="overview-graph" data-testid="overview-traffic-graph">
      <div className="overview-graph-plot">
        <div className="overview-graph-grid" aria-hidden="true"><i /><i /><i /><i /><i /></div>
        {hasValues ? (
          <svg className="overview-graph-series" viewBox="0 0 600 140" preserveAspectRatio="none" aria-hidden="true">
            <defs>
              {DIRECTIONS.map(([direction]) => (
                <linearGradient key={direction} id={`${id}-${direction}`} x1="0" x2="0" y1="0" y2="1" gradientUnits="objectBoundingBox" className={`overview-series-${direction}`}>
                  <stop offset="0%" stopColor="currentColor" stopOpacity=".23" />
                  <stop offset="100%" stopColor="currentColor" stopOpacity=".02" />
                </linearGradient>
              ))}
            </defs>
            {DIRECTIONS.map(([direction]) => {
              const segments: { x: number; y: number }[][] = [];
              let segment: { x: number; y: number }[] | null = null;
              for (const point of points) {
                const value = point[direction];
                if (value === null) { segment = null; continue; }
                if (!segment) { segment = []; segments.push(segment); }
                segment.push({ x: Math.max(4, 596 - (lastAt - point.at) * 592 / OVERVIEW_GRAPH_MS), y: 136 - value * 132 / top });
              }
              return (
                <g className={`overview-series-${direction}`} key={direction}>
                  {segments.map((line, i) => {
                    const coords = line.map(({ x, y }) => `${x},${y}`).join(" ");
                    if (line.length === 1) return <circle key={i} cx={line[0].x} cy={line[0].y} r="3" fill="currentColor" />;
                    return (
                      <g key={i}>
                        <polygon points={`${line[0].x},140 ${coords} ${line[line.length - 1].x},140`} fill={`url(#${id}-${direction})`} />
                        <polyline points={coords} vectorEffect="non-scaling-stroke" />
                      </g>
                    );
                  })}
                </g>
              );
            })}
          </svg>
        ) : <span className="overview-graph-empty">{label(locale, "overview.metric.unmeasured")}</span>}
      </div>
      <div className="overview-graph-scale" aria-hidden="true">
        {GRAPH_TICKS.map((tick) => <span key={tick}>{hasValues ? number.format(tick * top / 1000 ** scale) : "—"}</span>)}
      </div>
      <div className="overview-graph-time"><span>−60 s</span><span>{label(locale, "overview.graph.now")}</span></div>
      <span className="overview-graph-unit" aria-hidden="true">{hasValues ? SPEED_UNITS[scale] : ""}</span>
    </div>
  );
}

export function OverviewMetrics({ snapshot, sampledAt, locale, onExitDetails, formatDuration, formatTimestamp }: {
  snapshot: NodeSnapshot;
  sampledAt: number | null;
  locale: Locale;
  onExitDetails: () => void;
  formatDuration: (seconds: number) => string;
  formatTimestamp: (ms: number) => string;
}) {
  const [readingState, setReading] = useState(() => ({
    at: sampledAt,
    telemetry: measureOverview(EMPTY_TELEMETRY, snapshot, sampledAt),
  }));
  if (readingState.at !== sampledAt) {
    setReading({ at: sampledAt, telemetry: measureOverview(readingState.telemetry, snapshot, sampledAt) });
  }
  const points = readingState.telemetry.points;
  const latest = points.at(-1);
  const number = useMemo(() => new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }), [locale]);
  const duration = snapshot.networks.filter((network) => isMeasuringNetwork(network.status));
  const uptime = Math.max(-1, ...duration.map((network) => network.uptime_secs ?? -1));
  const disconnected = Math.max(0, ...snapshot.networks.map((network) => network.last_disconnected_at_unix_ms ?? 0));
  const totals = sampledAt === null ? null : connectionTotals(snapshot.networks);
  const exitStatus = trafficProtectionStatus(snapshot, locale);
  const exitName = exitStatus.id === "protected" ? snapshot.traffic_exit_name?.trim() : null;
  const exitLabel = exitStatus.id === "idle" ? label(locale, "overview.exit.not_connected") : exitStatus.label;

  return (
    <div className="overview-dashboard" data-testid="overview-metrics">
      <section className="overview-panel overview-bandwidth" aria-labelledby="overview-bandwidth-heading">
        <div className="overview-panel-heading">
          <h3 id="overview-bandwidth-heading">{label(locale, "overview.graph.title")}</h3>
          <span className="overview-window">{label(locale, "overview.graph.window")}</span>
        </div>
        <dl className="overview-series-legend">
          {DIRECTIONS.map(([direction, Icon]) => {
            const display = rate(latest?.[direction] ?? null, number);
            return (
              <div className={`overview-series-${direction}`} key={direction}>
                <dt><span><Icon size={14} aria-hidden="true" /></span>{label(locale, `overview.metric.${direction}`)}</dt>
                <dd>{display.value}{display.unit ? <small>{display.unit}</small> : null}</dd>
              </div>
            );
          })}
        </dl>
        <TrafficGraph points={points} number={number} locale={locale} />
        <div className="overview-volume">
          <span>{label(locale, "overview.metric.session_total")}</span>
          <div>
            {DIRECTIONS.map(([direction, Icon]) => (
              <span key={direction} className={`overview-series-${direction}`} aria-label={i18n().tr(locale, "overview.metric.total_direction", { direction: label(locale, `overview.metric.${direction}`), value: volume(totals?.[direction], number) })}>
                <Icon size={13} aria-hidden="true" /><strong>{volume(totals?.[direction], number)}</strong>
              </span>
            ))}
          </div>
        </div>
      </section>
      <div className="overview-side">
        <section className="overview-panel overview-quality" aria-labelledby="overview-quality-heading">
          <div className="overview-panel-heading">
            <h3 id="overview-quality-heading">{label(locale, "overview.quality.title")}</h3>
            <Signal size={17} aria-hidden="true" />
          </div>
          <dl className="overview-quality-readings">
            <div>
              <dt title={label(locale, "overview.metric.latency.scope")}>{label(locale, "overview.metric.latency")}</dt>
              <dd>{reading(latest?.latency ?? null, "ms", number)}</dd>
            </div>
            <div>
              <dt title={label(locale, "overview.metric.loss.scope")}>{label(locale, "overview.metric.loss")}</dt>
              <dd>{latest?.loss == null ? "—" : `${number.format(latest.loss)}%`}</dd>
            </div>
          </dl>
          <details className="overview-quality-details">
            <summary>{label(locale, "overview.quality.details")}<ChevronDown size={15} aria-hidden="true" /></summary>
            <dl data-testid="overview-quality-details">
              <div><dt title={label(locale, "overview.metric.variation.scope")}>{label(locale, "overview.metric.variation")}</dt><dd>{reading(latest?.variation ?? null, "ms", number)}</dd></div>
              <div><dt>{label(locale, duration.length <= 1 ? "overview.metric.uptime" : "overview.metric.longest_uptime")}</dt><dd>{uptime >= 0 && sampledAt !== null ? formatDuration(uptime) : "—"}</dd></div>
              <div><dt>{label(locale, "overview.metric.last_disconnected")}</dt><dd>{disconnected ? formatTimestamp(disconnected) : "—"}</dd></div>
            </dl>
          </details>
        </section>
        <section className="overview-panel overview-exit" data-testid="overview-traffic-session" aria-labelledby="overview-exit-heading">
          <button type="button" className="overview-exit-link" onClick={onExitDetails} aria-label={label(locale, "overview.connection_details")}>
            <span className={`overview-exit-icon ${exitStatus.tone}`}><Globe2 size={20} aria-hidden="true" /></span>
            <span className="overview-exit-copy">
              <span id="overview-exit-heading">{label(locale, "overview.exit.current")}</span>
              <strong>{exitName || exitLabel}</strong>
              {exitName ? <small><Radio size={12} aria-hidden="true" />{exitLabel}</small> : null}
              {exitStatus.detail ? <small>{exitStatus.detail}</small> : null}
            </span>
            <ChevronRight size={17} aria-hidden="true" className="overview-exit-arrow" />
          </button>
        </section>
      </div>
    </div>
  );
}
