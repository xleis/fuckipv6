import { ArrowDown, ArrowUp, ChevronDown, ChevronRight, Globe2 } from "lucide-react";
import { type HTMLAttributes, useId, useMemo, useState } from "react";
import type { NodeSnapshot, TrafficProtectionState } from "../../../contracts/typescript/node-contract-v1";
import { i18n, label, trafficProtectionStatus } from "../contract/invariants";
import {
  connectionTotals, OVERVIEW_GRAPH_MS,
  OVERVIEW_QUALITY_MIN_SAMPLES, OVERVIEW_QUALITY_MIN_UPTIME_SECS,
  type NetworkQuality, type TelemetryPoint, useOverviewTelemetry,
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

export interface OverviewNatFamily {
  family: string;
  kind: string;
  tone: string;
}

export type OverviewTone = "good" | "warn" | "bad" | "neutral";

// Thresholds for the overview's health colours. They only drive presentation:
// latency is the median RTT to online peers, loss is the share of lost probes.
// Cross-border mesh thresholds: <= 200ms good (green), 200-999ms warn (yellow), >= 1000ms bad (red).
const LATENCY_GOOD_MS = 200;
const LATENCY_BAD_MS = 1000;
const LOSS_FAIR_PERCENT = 5;
const TONE_RANK: Record<OverviewTone, number> = { neutral: 0, good: 1, warn: 2, bad: 3 };
const QUALITY_RING_RADIUS = 8.5;
const QUALITY_RING_CIRCUMFERENCE = 2 * Math.PI * QUALITY_RING_RADIUS;
const QUALITY_RING_FILL: Record<OverviewTone, number> = { good: 1, warn: 0.66, bad: 0.33, neutral: 0 };
type QualityVerdict = OverviewTone | "measuring";
const QUALITY_VERDICT_KEYS: Record<QualityVerdict, string> = {
  good: "overview.quality.verdict.good",
  warn: "overview.quality.verdict.warn",
  bad: "overview.quality.verdict.bad",
  neutral: "overview.quality.verdict.neutral",
  measuring: "overview.quality.verdict.measuring",
};

export function latencyTone(latency: number | null): OverviewTone {
  if (latency === null) return "neutral";
  if (latency <= LATENCY_GOOD_MS) return "good";
  if (latency < LATENCY_BAD_MS) return "warn";
  return "bad";
}

export function lossTone(loss: number | null): OverviewTone {
  if (loss === null) return "neutral";
  if (loss <= 0) return "good";
  if (loss < LOSS_FAIR_PERCENT) return "warn";
  return "bad";
}

function worseTone(left: OverviewTone, right: OverviewTone): OverviewTone {
  return TONE_RANK[left] >= TONE_RANK[right] ? left : right;
}

export function qualityMeasuring(quality: NetworkQuality): boolean {
  return quality.uptime < OVERVIEW_QUALITY_MIN_UPTIME_SECS
    || quality.samples < OVERVIEW_QUALITY_MIN_SAMPLES
    || quality.latency === null
    || quality.loss === null;
}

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

export function TrafficGraph({ points, peak, measured, number, locale }: {
  points: TelemetryPoint[]; peak: number; measured: boolean; number: Intl.NumberFormat; locale: Locale;
}) {
  const [selectedAt, setSelectedAt] = useState<number | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [focused, setFocused] = useState(false);
  const gradientId = useId();
  const lastAt = points.at(-1)?.at ?? 0;
  const quarter = peak / 4;
  const magnitude = peak > 0 ? 10 ** Math.floor(Math.log10(quarter)) : 0;
  const top = ([1, 2, 2.5, 5, 10].find((step) => step * magnitude >= quarter) ?? 10) * magnitude * 4;
  const scale = unitFor(top, SPEED_UNITS);
  const axisNumber = useMemo(() => new Intl.NumberFormat(locale, { maximumFractionDigits: 3 }), [locale]);
  const clock = useMemo(() => new Intl.DateTimeFormat(locale, { hour: "numeric", minute: "2-digit", second: "2-digit" }), [locale]);
  const xAt = (at: number) => 100 - (lastAt - at) * 100 / OVERVIEW_GRAPH_MS;
  const foundIndex = points.findIndex((point) => point.at === selectedAt);
  const index = foundIndex < 0 ? points.length - 1 : foundIndex;
  const selected = points[index];
  const cursor = selected ? xAt(selected.at) : 0;
  const currentReadings = DIRECTIONS.map(([direction, Icon]) => {
    const { value, unit } = rate(selected?.[direction] ?? null, number);
    return { direction, Icon, name: label(locale, `overview.metric.${direction}`), reading: unit ? `${value} ${unit}` : value };
  });
  const time = selected ? clock.format(selected.at) : "";
  const inspectAt = (clientX: number, plot: HTMLElement) => {
    const rect = plot.getBoundingClientRect();
    if (!rect.width) return;
    const at = lastAt - (1 - (clientX - rect.left) / rect.width) * OVERVIEW_GRAPH_MS;
    const nearest = points.reduce((best, point) => Math.abs(point.at - at) < Math.abs(best.at - at) ? point : best);
    setSelectedAt(nearest.at);
    setInspecting(true);
  };
  const interaction: HTMLAttributes<HTMLDivElement> = measured ? {
    role: "slider",
    "aria-label": label(locale, "overview.graph.inspect"),
    "aria-valuemin": 1,
    "aria-valuemax": points.length,
    "aria-valuenow": index + 1,
    "aria-valuetext": [time, ...currentReadings.map((item) => `${item.name}: ${item.reading}`)].join("; "),
    tabIndex: 0,
    onFocus: () => { setFocused(true); setInspecting(true); },
    onBlur: () => { setFocused(false); setInspecting(false); setSelectedAt(null); },
    onPointerMove: (event) => {
      if (event.pointerType !== "touch") inspectAt(event.clientX, event.currentTarget);
    },
    onClick: (event) => { if (event.detail > 0) inspectAt(event.clientX, event.currentTarget); },
    onPointerLeave: (event) => {
      if (!focused && event.pointerType !== "touch") { setInspecting(false); setSelectedAt(null); }
    },
    onKeyDown: (event) => {
      if (event.key === "Escape") { setInspecting(false); setSelectedAt(null); return; }
      const next = {
        ArrowLeft: index - 1, ArrowDown: index - 1, ArrowRight: index + 1, ArrowUp: index + 1,
        Home: 0, End: points.length - 1,
      }[event.key];
      if (next === undefined) return;
      event.preventDefault();
      setSelectedAt(points[Math.max(0, Math.min(next, points.length - 1))].at);
      setInspecting(true);
    },
  } : {};
  const showInspection = measured && inspecting && selected;
  return (
    <div className="overview-graph">
      <div className="overview-graph-scale" aria-hidden="true">
        {peak > 0
          ? GRAPH_TICKS.map((tick) => <span key={tick}>{axisNumber.format(tick * top / 1000 ** scale)}</span>)
          : measured ? <span className="overview-graph-zero">{reading(0, "bps", axisNumber)}</span> : null}
      </div>
      <div className="overview-graph-plot" {...interaction}>
        {!measured && <span className="overview-graph-empty">{label(locale, "overview.metric.unmeasured")}</span>}
        <svg className="overview-graph-series" viewBox="0 0 600 160" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            {DIRECTIONS.map(([direction]) => (
              <linearGradient className={`overview-series-${direction}`} id={`${gradientId}-${direction}`} key={direction} x2="0" y2="1">
                <stop stopColor="currentColor" stopOpacity=".17" />
                <stop offset="1" stopColor="currentColor" stopOpacity=".02" />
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
              segment.push({ x: xAt(point.at) * 6, y: top > 0 ? (1 - value / top) * 160 : 160 });
            }
            return (
              <g className={`overview-series-${direction}`} key={direction}>
                {segments.map((line, i) => {
                  const coordinates = line.map(({ x, y }) => `${x},${y}`).join(" ");
                  if (line.length === 1) return <circle key={i} cx={line[0].x} cy={line[0].y} r="3" fill="currentColor" />;
                  return (
                    <g key={i}>
                      {line.some(({ y }) => y < 160) ? <polygon points={`${line[0].x},160 ${coordinates} ${line[line.length - 1].x},160`} fill={`url(#${gradientId}-${direction})`} /> : null}
                      <polyline points={coordinates} vectorEffect="non-scaling-stroke" />
                    </g>
                  );
                })}
              </g>
            );
          })}
          {showInspection ? <line className="overview-graph-cursor" x1={cursor * 6} x2={cursor * 6} y1="0" y2="160" vectorEffect="non-scaling-stroke" /> : null}
        </svg>
        <div className="overview-graph-inspection" aria-hidden="true">
          {showInspection ? (
            <span>
              <time dateTime={new Date(selected.at).toISOString()}>{time}</time>
              {currentReadings.map(({ direction, Icon, reading }) => <span key={direction} className={`overview-series-${direction}`}><Icon size={12} />{reading}</span>)}
            </span>
          ) : null}
        </div>
      </div>
      <span className="overview-graph-unit" aria-hidden="true">{peak > 0 ? SPEED_UNITS[scale] : null}</span>
      <div className="overview-graph-time" aria-hidden="true">
        {TIME_TICKS.map((offset) => <span key={offset}>{offset ? `−${offset} s` : label(locale, "overview.graph.now")}</span>)}
      </div>
    </div>
  );
}

export function OverviewMetrics({ snapshot, sampledAt, unavailable = false, locale, onExitDetails, formatDuration, formatTimestamp, natValue, natFamilies = [], natDetail }: {
  snapshot: NodeSnapshot; sampledAt: number | null; unavailable?: boolean; locale: Locale;
  onExitDetails: () => void;
  formatDuration: (seconds: number) => string;
  formatTimestamp: (ms: number) => string;
  natValue?: string | null;
  natFamilies?: OverviewNatFamily[];
  natDetail?: string;
}) {
  const points = useOverviewTelemetry(snapshot, sampledAt).points;
  const latest = points.at(-1);
  const peak = Math.max(0, ...points.map((point) => Math.max(point.download ?? 0, point.upload ?? 0)));
  const number = useMemo(() => new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }), [locale]);
  const totals = sampledAt === null ? null : connectionTotals(snapshot.networks);
  const exitStatus = trafficProtectionStatus(snapshot, locale);
  const exitName = !unavailable && exitStatus.id === "protected" ? snapshot.traffic_exit_name?.trim() : null;
  const exitLabelKey = EXIT_LABEL_KEYS[exitStatus.id];
  const exitLabel = exitLabelKey ? label(locale, exitLabelKey) : exitStatus.label;
  const exitDetail = snapshot.traffic_session?.failure === "exit_unavailable"
    ? label(locale, "overview.exit.unavailable") : exitStatus.detail;
  const unknown = label(locale, "overview.metric.unmeasured");
  const measured = points.some((point) => point.download !== null || point.upload !== null);
  const graphState = peak > 0 ? "history" : measured ? "idle" : "unmeasured";
  const qualityRows = latest?.quality ?? [];

  return (
    <div className="overview-dashboard">
      <section className="overview-bandwidth" aria-labelledby="overview-bandwidth-heading">
        <div className="overview-section-heading">
          <h3 id="overview-bandwidth-heading">{label(locale, "overview.graph.title")}</h3>
          <span className="overview-window">{label(locale, "overview.graph.window")}</span>
        </div>
        <dl className="overview-series-legend">
          {DIRECTIONS.map(([direction, Icon]) => {
            const display = rate(latest?.[direction] ?? null, number);
            return (
              <div className={`overview-series-${direction}`} key={direction}>
                <dt><Icon size={15} aria-hidden="true" />{label(locale, `overview.metric.${direction}`)}</dt>
                <dd title={display.unit ? undefined : unknown}>{display.value}{display.unit ? <small> {display.unit}</small> : null}</dd>
              </div>
            );
          })}
        </dl>
        <div className="overview-plot-area" data-state={graphState}>
          <TrafficGraph points={points} peak={peak} measured={measured} number={number} locale={locale} />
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
      <section className="overview-quality" aria-labelledby="overview-quality-heading">
        <div className="overview-section-heading">
          <h3 id="overview-quality-heading">{label(locale, "overview.quality.title")}</h3>
        </div>
        <div className="overview-quality-networks">
          {qualityRows.length === 0 ? (
            <p className="overview-quality-empty">{label(locale, "overview.metric.unmeasured")}</p>
          ) : qualityRows.map((quality) => {
            const unmeasured = !quality.available
              || (quality.samples === 0 && quality.uptime >= OVERVIEW_QUALITY_MIN_UPTIME_SECS);
            const measuring = !unmeasured && qualityMeasuring(quality);
            const latencyQuality = measuring || unmeasured ? "neutral" : latencyTone(quality.latency);
            const lossQuality = measuring || unmeasured ? "neutral" : lossTone(quality.loss);
            const qualityTone = measuring ? "neutral" : worseTone(latencyQuality, lossQuality);
            const qualityVerdict = label(locale, QUALITY_VERDICT_KEYS[unmeasured ? "neutral" : measuring ? "measuring" : qualityTone]);
            const qualityRing = measuring || unmeasured ? 0 : QUALITY_RING_FILL[qualityTone];
            return (
              <section className="overview-quality-network" key={quality.network}>
                <div className="overview-quality-network-head">
                  <div className="overview-quality-network-name">
                    <strong>{quality.network}</strong>
                    <span>
                      {i18n().tr(locale, "overview.quality.network_scope", {
                        nodes: number.format(quality.onlinePeers),
                      })}
                    </span>
                  </div>
                  <span className={`overview-quality-verdict overview-tone-${qualityTone}`}>
                    <svg className="overview-quality-ring" viewBox="0 0 24 24" aria-hidden="true">
                      <circle className="overview-quality-ring-track" cx="12" cy="12" r={QUALITY_RING_RADIUS} />
                      <circle
                        className="overview-quality-ring-value"
                        cx="12"
                        cy="12"
                        r={QUALITY_RING_RADIUS}
                        strokeDasharray={`${QUALITY_RING_CIRCUMFERENCE * qualityRing} ${QUALITY_RING_CIRCUMFERENCE}`}
                      />
                    </svg>
                    {qualityVerdict}
                  </span>
                </div>
                <dl className="overview-quality-readings">
                  <div>
                    <dt title={label(locale, "overview.metric.latency.scope")}>{label(locale, "overview.metric.latency")}</dt>
                    <dd className={`overview-tone-${latencyQuality}`} title={quality.latency == null ? unknown : undefined}>{quality.latency == null ? "—" : <>{number.format(quality.latency)}<small> ms</small></>}</dd>
                  </div>
                  <div>
                    <dt title={label(locale, "overview.metric.loss.scope")}>{label(locale, "overview.metric.loss")}</dt>
                    <dd className={`overview-tone-${lossQuality}`} title={quality.loss == null ? unknown : undefined}>{quality.loss == null ? "—" : <>{number.format(quality.loss)}<small>%</small></>}</dd>
                  </div>
                </dl>
                <dl className="overview-quality-meta">
                  <div><dt title={label(locale, "overview.metric.variation.scope")}>{label(locale, "overview.metric.variation")}</dt><dd>{reading(quality.variation, "ms", number)}</dd></div>
                  <div><dt>{label(locale, "overview.metric.uptime")}</dt><dd>{formatDuration(quality.uptime)}</dd></div>
                  <div><dt>{label(locale, "overview.metric.last_disconnected")}</dt><dd>{quality.lastDisconnectedAt && !unavailable ? formatTimestamp(quality.lastDisconnectedAt) : "—"}</dd></div>
                  <div><dt>{label(locale, "overview.quality.samples")}</dt><dd>{number.format(quality.samples)}</dd></div>
                  <div><dt>{label(locale, "overview.quality.observed_at")}</dt><dd>{latest ? formatTimestamp(latest.at) : "—"}</dd></div>
                </dl>
                {measuring ? <p className="overview-quality-measuring">{label(locale, "overview.quality.measuring_hint")}</p> : null}
              </section>
            );
          })}
        </div>
        {natFamilies.length > 0 || natValue ? (
          <details className="overview-quality-details" open>
            <summary>{label(locale, "overview.quality.details")}<ChevronDown size={15} aria-hidden="true" /></summary>
            <dl>
              {natFamilies.length > 0 ? (
                <div className="overview-nat">
                  <dt>{label(locale, "overview.nat_type")}</dt>
                  <dd title={natDetail}>
                    {natFamilies.map(({ family, kind, tone }) => (
                      <div className="overview-nat-family" key={family}>
                        <svg className={`overview-nat-icon overview-tone-${tone}`} viewBox="0 0 16 16" aria-hidden="true">
                          {family === "IPv4" ? (
                            <>
                              <path d="M8 2.2v11.6" />
                              <path d="M2.2 4.8h3.6M5.8 4.8 4.4 3.4M5.8 4.8 4.4 6.2" />
                              <path d="M13.8 11.2h-3.6M10.2 11.2l1.4-1.4M10.2 11.2l1.4 1.4" />
                            </>
                          ) : (
                            <>
                              <circle cx="8" cy="8" r="5.6" />
                              <ellipse cx="8" cy="8" rx="2.5" ry="5.6" />
                              <path d="M2.4 8h11.2M3.6 5.4h8.8M3.6 10.6h8.8" />
                            </>
                          )}
                        </svg>
                        <span className="overview-nat-name">{family}</span>
                        <span className={`overview-nat-kind overview-tone-${tone}`}>{kind}</span>
                      </div>
                    ))}
                  </dd>
                </div>
              ) : (
                <div><dt>{label(locale, "overview.nat_type")}</dt><dd title={natDetail}>{natValue}</dd></div>
              )}
            </dl>
          </details>
        ) : null}
        <div className="overview-exit">
          <button type="button" className="overview-exit-link" onClick={onExitDetails}>
            <span className={`overview-exit-icon ${unavailable ? "neutral" : exitStatus.tone}`}><Globe2 size={20} aria-hidden="true" /></span>
            <span className="overview-exit-copy">
              <span id="overview-exit-heading">{label(locale, "overview.exit.current")}</span>
              <strong title={exitName || undefined}>{unavailable ? "—" : exitName || exitLabel}</strong>
              {!unavailable && exitDetail ? <small>{exitDetail}</small> : null}
            </span>
            <ChevronRight size={17} aria-hidden="true" className="overview-exit-arrow" />
          </button>
        </div>
      </section>
    </div>
  );
}
