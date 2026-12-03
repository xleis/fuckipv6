import { ArrowDown, ArrowUp, ChevronDown, ChevronRight, Globe2, Signal } from "lucide-react";
import { useMemo, useState } from "react";
import type { NodeSnapshot, TrafficProtectionState } from "../../../contracts/typescript/node-contract-v1";
import { i18n, label, trafficProtectionStatus } from "../contract/invariants";
import {
  connectionTotals, EMPTY_TELEMETRY, isMeasuringNetwork, measureOverview,
  OVERVIEW_GRAPH_MS, type TelemetryPoint,
} from "../overview-telemetry";

const DIRECTIONS = [["download", ArrowDown], ["upload", ArrowUp]] as const;
const GRAPH_TICKS = [1, 0.75, 0.5, 0.25, 0];
const TIME_TICKS = [60, 45, 30, 15, 0];
const SPEED_UNITS = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
const VOLUME_UNITS = ["B", "KB", "MB", "GB", "TB"];
const EXIT_LABEL_KEYS: Partial<Record<TrafficProtectionState, string>> = {
  idle: "overview.exit.not_connected",
  protected: "overview.exit.connected",
  fail_closed: "overview.exit.blocked",
  explicit_direct_fallback: "overview.exit.direct_fallback",
};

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

function TrafficGraph({ points, peak, number, locale }: {
  points: TelemetryPoint[]; peak: number; number: Intl.NumberFormat; locale: Locale;
}) {
  const [selectedAt, setSelectedAt] = useState<number | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [focused, setFocused] = useState(false);
  const lastAt = points.at(-1)!.at;
  const quarter = Math.max(peak, 1) / 4;
  const magnitude = 10 ** Math.floor(Math.log10(quarter));
  const top = ([1, 2, 2.5, 5, 10].find((step) => step * magnitude >= quarter) ?? 10) * magnitude * 4;
  const scale = unitFor(top, SPEED_UNITS);
  const axisNumber = useMemo(() => new Intl.NumberFormat(locale, { maximumFractionDigits: 3 }), [locale]);
  const clock = useMemo(() => new Intl.DateTimeFormat(locale, { hour: "numeric", minute: "2-digit", second: "2-digit" }), [locale]);
  const xAt = (at: number) => 100 - (lastAt - at) * 100 / OVERVIEW_GRAPH_MS;
  const foundIndex = points.findIndex((point) => point.at === selectedAt);
  const index = foundIndex < 0 ? points.length - 1 : foundIndex;
  const selected = points[index];
  const cursor = xAt(selected.at);
  const currentReadings = DIRECTIONS.map(([direction, Icon]) => {
    const { value, unit } = rate(selected[direction], number);
    return { direction, Icon, name: label(locale, `overview.metric.${direction}`), reading: unit ? `${value} ${unit}` : value };
  });
  const time = clock.format(selected.at);
  const inspectAt = (clientX: number, plot: HTMLElement) => {
    const rect = plot.getBoundingClientRect();
    if (!rect.width) return;
    const at = lastAt - (1 - (clientX - rect.left) / rect.width) * OVERVIEW_GRAPH_MS;
    const nearest = points.reduce((best, point) => Math.abs(point.at - at) < Math.abs(best.at - at) ? point : best);
    setSelectedAt(nearest.at);
    setInspecting(true);
  };
  return (
    <div className="overview-graph">
      <div className="overview-graph-scale" aria-hidden="true">
        {GRAPH_TICKS.map((tick) => <span key={tick}>{axisNumber.format(tick * top / 1000 ** scale)}</span>)}
      </div>
      <div
        className="overview-graph-plot"
        role="slider"
        aria-label={label(locale, "overview.graph.inspect")}
        aria-valuemin={1}
        aria-valuemax={points.length}
        aria-valuenow={index + 1}
        aria-valuetext={[time, ...currentReadings.map((item) => `${item.name}: ${item.reading}`)].join("; ")}
        tabIndex={0}
        onFocus={() => { setFocused(true); setInspecting(true); }}
        onBlur={() => { setFocused(false); setInspecting(false); setSelectedAt(null); }}
        onPointerMove={(event) => {
          if (event.pointerType !== "touch") inspectAt(event.clientX, event.currentTarget);
        }}
        onClick={(event) => { if (event.detail > 0) inspectAt(event.clientX, event.currentTarget); }}
        onPointerLeave={(event) => { if (!focused && event.pointerType !== "touch") { setInspecting(false); setSelectedAt(null); } }}
        onKeyDown={(event) => {
          if (event.key === "Escape") { setInspecting(false); setSelectedAt(null); return; }
          const next = {
            ArrowLeft: index - 1, ArrowDown: index - 1, ArrowRight: index + 1, ArrowUp: index + 1,
            Home: 0, End: points.length - 1,
          }[event.key];
          if (next === undefined) return;
          event.preventDefault();
          setSelectedAt(points[Math.max(0, Math.min(next, points.length - 1))].at);
          setInspecting(true);
        }}
      >
        <svg className="overview-graph-series" viewBox="0 0 600 160" preserveAspectRatio="none" aria-hidden="true">
          {GRAPH_TICKS.map((tick) => <line key={tick} className="overview-graph-guide" x1="0" x2="600" y1={(1 - tick) * 160} y2={(1 - tick) * 160} vectorEffect="non-scaling-stroke" />)}
          {TIME_TICKS.slice(1, -1).map((tick) => <line key={tick} className="overview-graph-guide" x1={(60 - tick) * 10} x2={(60 - tick) * 10} y1="0" y2="160" vectorEffect="non-scaling-stroke" />)}
          {DIRECTIONS.map(([direction]) => {
            const segments: { x: number; y: number }[][] = [];
            let segment: { x: number; y: number }[] | null = null;
            for (const point of points) {
              const value = point[direction];
              if (value === null) { segment = null; continue; }
              if (!segment) { segment = []; segments.push(segment); }
              segment.push({ x: xAt(point.at) * 6, y: (1 - value / top) * 160 });
            }
            return (
              <g className={`overview-series-${direction}`} key={direction}>
                {segments.map((line, i) => {
                  const coordinates = line.map(({ x, y }) => `${x},${y}`).join(" ");
                  if (line.length === 1) return <circle key={i} cx={line[0].x} cy={line[0].y} r="3" fill="currentColor" />;
                  return <polyline key={i} points={coordinates} vectorEffect="non-scaling-stroke" />;
                })}
              </g>
            );
          })}
          {inspecting ? <line className="overview-graph-cursor" x1={cursor * 6} x2={cursor * 6} y1="0" y2="160" vectorEffect="non-scaling-stroke" /> : null}
        </svg>
        {inspecting ? (
          <div className="overview-graph-tooltip" style={{ insetInlineStart: `clamp(0px, calc(${cursor}% - 70px), calc(100% - 140px))` }} data-testid="overview-graph-tooltip" aria-hidden="true">
            <time dateTime={new Date(selected.at).toISOString()}>{time}</time>
            {currentReadings.map(({ direction, Icon, reading }) => <span key={direction} className={`overview-series-${direction}`}><Icon size={12} />{reading}</span>)}
          </div>
        ) : null}
      </div>
      <span className="overview-graph-unit" aria-hidden="true">{SPEED_UNITS[scale]}</span>
      <div className="overview-graph-time" aria-hidden="true">
        {TIME_TICKS.map((offset) => <span key={offset}>{offset ? `−${offset} s` : label(locale, "overview.graph.now")}</span>)}
      </div>
    </div>
  );
}

export function OverviewMetrics({ snapshot, sampledAt, unavailable = false, locale, onExitDetails, formatDuration, formatTimestamp }: {
  snapshot: NodeSnapshot; sampledAt: number | null; unavailable?: boolean; locale: Locale;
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
  const peak = Math.max(0, ...points.map((point) => Math.max(point.download ?? 0, point.upload ?? 0)));
  const number = useMemo(() => new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }), [locale]);
  const duration = snapshot.networks.filter((network) => isMeasuringNetwork(network.status));
  const uptime = Math.max(-1, ...duration.map((network) => network.uptime_secs ?? -1));
  const disconnected = Math.max(0, ...snapshot.networks.map((network) => network.last_disconnected_at_unix_ms ?? 0));
  const totals = sampledAt === null ? null : connectionTotals(snapshot.networks);
  const exitStatus = trafficProtectionStatus(snapshot, locale);
  const exitName = !unavailable && exitStatus.id === "protected" ? snapshot.traffic_exit_name?.trim() : null;
  const exitLabelKey = EXIT_LABEL_KEYS[exitStatus.id];
  const exitLabel = exitLabelKey ? label(locale, exitLabelKey) : exitStatus.label;
  const exitDetail = snapshot.traffic_session?.failure === "exit_unavailable"
    ? label(locale, "overview.exit.unavailable") : exitStatus.detail;
  const unknown = label(locale, "overview.metric.unmeasured");
  const graphState = peak > 0 ? "history" : latest?.download === 0 && latest?.upload === 0 ? "idle" : "unmeasured";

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
                <dt><Icon size={15} aria-hidden="true" />{label(locale, `overview.metric.${direction}`)}</dt>
                <dd title={display.unit ? undefined : unknown}>{display.value}{display.unit ? <small>{display.unit}</small> : null}</dd>
              </div>
            );
          })}
        </dl>
        <div data-testid="overview-traffic-graph" data-state={graphState}>
          {peak > 0 ? <TrafficGraph points={points} peak={peak} number={number} locale={locale} /> : null}
        </div>
        <div className="overview-volume">
          <span>{label(locale, "overview.metric.session_total")}</span>
          <div>
            {DIRECTIONS.map(([direction, Icon]) => {
              const value = volume(totals?.[direction], number);
              return (
                <span key={direction}>
                  <Icon className={`overview-series-${direction}`} size={13} aria-hidden="true" />
                  <strong aria-hidden="true">{value}</strong>
                  <span className="sr-only">{i18n().tr(locale, "overview.metric.total_direction", { direction: label(locale, `overview.metric.${direction}`), value })}</span>
                </span>
              );
            })}
          </div>
        </div>
      </section>
      <div className="overview-side">
        <section className="overview-panel overview-exit" data-testid="overview-traffic-session" aria-labelledby="overview-exit-heading">
          <button type="button" className="overview-exit-link" onClick={onExitDetails}>
            <span className={`overview-exit-icon ${unavailable ? "neutral" : exitStatus.tone}`}><Globe2 size={20} aria-hidden="true" /></span>
            <span className="overview-exit-copy">
              <span id="overview-exit-heading">{label(locale, "overview.exit.current")}</span>
              <strong title={exitName || undefined}>{unavailable ? "—" : exitName || exitLabel}</strong>
              {!unavailable && exitDetail ? <small>{exitDetail}</small> : null}
            </span>
            <ChevronRight size={17} aria-hidden="true" className="overview-exit-arrow" />
          </button>
        </section>
        <section className="overview-panel overview-quality" aria-labelledby="overview-quality-heading">
          <div className="overview-panel-heading">
            <h3 id="overview-quality-heading">{label(locale, "overview.quality.title")}</h3><Signal size={16} aria-hidden="true" />
          </div>
          <dl className="overview-quality-readings">
            <div>
              <dt title={label(locale, "overview.metric.latency.scope")}>{label(locale, "overview.metric.latency")}</dt>
              <dd title={latest?.latency == null ? unknown : undefined}>{reading(latest?.latency ?? null, "ms", number)}</dd>
            </div>
            <div>
              <dt title={label(locale, "overview.metric.loss.scope")}>{label(locale, "overview.metric.loss")}</dt>
              <dd title={latest?.loss == null ? unknown : undefined}>{latest?.loss == null ? "—" : `${number.format(latest.loss)}%`}</dd>
            </div>
          </dl>
          <details className="overview-quality-details">
            <summary>{label(locale, "overview.quality.details")}<ChevronDown size={15} aria-hidden="true" /></summary>
            <dl data-testid="overview-quality-details">
              <div><dt title={label(locale, "overview.metric.variation.scope")}>{label(locale, "overview.metric.variation")}</dt><dd>{reading(latest?.variation ?? null, "ms", number)}</dd></div>
              <div><dt>{label(locale, duration.length <= 1 ? "overview.metric.uptime" : "overview.metric.longest_uptime")}</dt><dd>{uptime >= 0 && sampledAt !== null ? formatDuration(uptime) : "—"}</dd></div>
              <div><dt>{label(locale, "overview.metric.last_disconnected")}</dt><dd>{disconnected && !unavailable ? formatTimestamp(disconnected) : "—"}</dd></div>
            </dl>
          </details>
        </section>
      </div>
    </div>
  );
}
