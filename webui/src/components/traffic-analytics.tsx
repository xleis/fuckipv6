/**
 * 流量分析面板。
 *
 * 数据全部来自 /snapshot 已有字段，不新增后端动作：
 * - networks[].traffic / peers[].traffic —— NodeTrafficSnapshot 累计计数器
 * - traffic_session —— 流量保护状态机（state / changed_at_unix_ms / events）
 * - relay_connections[] —— 中继连接与字节数
 * - traffic_routing_page.observation —— 近期观测流（协议 / 目的地址 / 时间窗）
 * - topology.nodes[].display_name —— 节点排行显示名（不用 node_id）
 *
 * 图表为自绘 SVG（面积/折线趋势、横向堆叠条排行、环形占比、迷你 sparkline），
 * 无第三方依赖，配色只用既有 CSS 变量。
 */
import { useEffect, useMemo, useRef, useState, type JSX } from "react";

import type {
  NodeSnapshot,
  NodeTrafficSnapshot,
  TrafficProtocol,
  TrafficRoutingObservation,
} from "../../../contracts/typescript/node-contract-v1";
import "../traffic-page.css";

const PEER_LIMIT = 8;
const TREND_WINDOW_MS = 5 * 60 * 1000;
const TREND_MAX_POINTS = 180;
const TREND_MIN_INTERVAL_MS = 1000;
const TREND_MAX_AGE_MS = 60_000;
const FLOW_LIMIT = 6;
const CHART_WIDTH = 720;
const CHART_HEIGHT = 190;
const CHART_PAD = { top: 14, right: 62, bottom: 22, left: 58 };
const KIB = 1024;

/** 单个采样点：该时刻的上行/下行速率（字节/秒）。 */
export type TrafficRatePoint = {
  at: number;
  upload: number;
  download: number;
};

export type TrafficAnalyticsPanelProps = {
  snapshot?: NodeSnapshot | null;
  locale?: Locale;
  /**
   * 历史序列接入位：客户端历史接口就绪后按时间升序传入（字节/秒），
   * 面板优先使用它并停止本地增量采样。
   */
  rateHistory?: TrafficRatePoint[];
  /** 趋势图时间窗（毫秒），默认 5 分钟。 */
  windowMs?: number;
};

type TrafficPathKey = "direct" | "relay" | "unknown";

/** snapshot 可能缺失（首帧 / 节点未上报），分析面板一律按空态处理。 */
type MaybeSnapshot = NodeSnapshot | null | undefined;

type PeerRow = {
  id: string;
  name: string;
  networkName: string;
  address: string;
  online: boolean;
  path: TrafficPathKey;
  upload: number;
  download: number;
  packets: number;
};

type NetworkRow = {
  name: string;
  status: string;
  devices: string;
  upload: number;
  download: number;
  packets: number;
  errors: number;
  uptimeSecs: number;
  directBytes: number;
  relayBytes: number;
};

type FlowRow = {
  key: string;
  ip: string;
  port: string;
  protocol: TrafficProtocol;
  hits: number;
};

const TEXT: Record<Locale, Record<string, string>> = {
  "zh-CN": {
    eyebrow: "流量统计",
    title: "流量分析",
    subtitle: "累计用量、速率趋势、节点排行与链路占比，取自快照的流量计数字段。",
    uploadTotal: "累计上行",
    downloadTotal: "累计下行",
    totalTraffic: "总计 {bytes}",
    p2pTotal: "P2P 收发",
    packetsTotal: "报文总数",
    errorsTotal: "错误计数",
    uptimeTotal: "最长在线",
    peersTotal: "在线 {online}/{total} 节点",
    relayFoot: "{count} 条中继连接",
    networksFoot: "{count} 个网络",
    peersFoot: "{count} 个节点",
    eventsFoot: "{count} 条状态事件",
    noEvents: "无状态事件",
    rateUpload: "上行速率",
    rateDownload: "下行速率",
    rateNone: "采样中",
    trendTitle: "近期流量趋势",
    trendEmpty: "至少两次采样后绘制速率曲线",
    trendWindow: "{window} 时间窗 · {count} 个采样点 · 峰值 {peak}",
    trendLocal: "本地增量采样",
    trendExternal: "历史序列",
    sessionEmpty: "快照未包含 traffic_session 字段",
    sessionUpdated: "更新于 {time}",
    peersTitle: "节点流量排行",
    peersHint: "Top {count} · 按累计字节排序",
    peersEmpty: "快照中没有带流量计数的节点",
    pathTitle: "直连 / 中继流量占比",
    pathDirect: "直连",
    pathRelay: "中继",
    pathUnknown: "未分类",
    pathEmpty: "暂无可按链路分类的节点流量",
    pathOfPeers: "{count} 个节点已分类",
    flowsTitle: "近期观测流",
    flowsWindow: "{start} – {end} · 共 {count} 条",
    flowsEmpty: "观测窗口内没有流量样本",
    flowsUnavailable: "观测数据不可用：{reason}",
    flowsSamples: "聚合为 {count} 个目的",
    tableTitle: "分网络累计流量",
    colNetwork: "网络",
    colStatus: "状态",
    colDevices: "设备",
    colUpload: "上行 (TUN 接收)",
    colDownload: "下行 (TUN 发送)",
    colPackets: "报文",
    colErrors: "错误",
    colUptime: "在线时长",
    colPath: "直连 / 中继",
    tableEmpty: "快照中没有网络流量数据",
    protocolTcp: "TCP",
    protocolUdp: "UDP",
    protocolIcmp: "ICMP",
    unitPackets: "报文",
    emptyValue: "—",
    totalLabel: "总计",
  },
  en: {
    eyebrow: "Traffic stats",
    title: "Traffic analytics",
    subtitle: "Cumulative usage, rate trend, peer ranking and path share from snapshot traffic counters.",
    uploadTotal: "Total upload",
    downloadTotal: "Total download",
    totalTraffic: "total {bytes}",
    p2pTotal: "P2P RX + TX",
    packetsTotal: "Total packets",
    errorsTotal: "Errors",
    uptimeTotal: "Longest uptime",
    peersTotal: "{online}/{total} peers online",
    relayFoot: "{count} relay connections",
    networksFoot: "{count} networks",
    peersFoot: "{count} peers",
    eventsFoot: "{count} state events",
    noEvents: "no state events",
    rateUpload: "Upload rate",
    rateDownload: "Download rate",
    rateNone: "Sampling",
    trendTitle: "Recent traffic trend",
    trendEmpty: "The rate curve appears after at least two samples",
    trendWindow: "{window} window · {count} samples · peak {peak}",
    trendLocal: "Local delta sampling",
    trendExternal: "History series",
    sessionEmpty: "Snapshot has no traffic_session field",
    sessionUpdated: "updated {time}",
    peersTitle: "Top peers by traffic",
    peersHint: "Top {count} · sorted by cumulative bytes",
    peersEmpty: "No peers with traffic counters in this snapshot",
    pathTitle: "Direct / relay traffic share",
    pathDirect: "Direct",
    pathRelay: "Relay",
    pathUnknown: "Unclassified",
    pathEmpty: "No peer traffic could be classified by path",
    pathOfPeers: "{count} peers classified",
    flowsTitle: "Observed flows",
    flowsWindow: "{start} – {end} · {count} flows",
    flowsEmpty: "No flow samples in the observation window",
    flowsUnavailable: "Observation unavailable: {reason}",
    flowsSamples: "aggregated into {count} destinations",
    tableTitle: "Cumulative traffic by network",
    colNetwork: "Network",
    colStatus: "Status",
    colDevices: "Devices",
    colUpload: "Upload (TUN RX)",
    colDownload: "Download (TUN TX)",
    colPackets: "Packets",
    colErrors: "Errors",
    colUptime: "Uptime",
    colPath: "Direct / relay",
    tableEmpty: "No network traffic data in this snapshot",
    protocolTcp: "TCP",
    protocolUdp: "UDP",
    protocolIcmp: "ICMP",
    unitPackets: "pkt",
    emptyValue: "—",
    totalLabel: "Total",
  },
};

const SESSION_STATE_LABELS: Record<Locale, Record<string, string>> = {
  "zh-CN": {
    idle: "空闲",
    connecting: "连接中",
    migrating: "切换中继",
    protected: "已受保护",
    fail_closed: "故障断网",
    explicit_direct_fallback: "显式直连",
  },
  en: {
    idle: "Idle",
    connecting: "Connecting",
    migrating: "Migrating",
    protected: "Protected",
    fail_closed: "Fail closed",
    explicit_direct_fallback: "Explicit direct",
  },
};

const NETWORK_STATUS_LABELS: Record<Locale, Record<string, string>> = {
  "zh-CN": {
    online: "在线",
    connecting: "连接中",
    degraded: "降级",
    offline: "离线",
    stopping: "停止中",
    failed: "失败",
  },
  en: {
    online: "online",
    connecting: "connecting",
    degraded: "degraded",
    offline: "offline",
    stopping: "stopping",
    failed: "failed",
  },
};

function num(value: number | undefined | null): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0;
}

function fmtBytes(locale: Locale, bytes: number): string {
  const runtime = typeof window !== "undefined" ? window.FuckIPV6I18n : undefined;
  if (runtime) {
    try {
      const value = runtime.formatBytes(locale, Math.max(0, bytes));
      if (value) return value;
    } catch {
      // 运行时异常时退回本地格式化。
    }
  }
  const value = num(bytes);
  const units = ["B", "KB", "MB", "GB", "TB"];
  let index = 0;
  let size = value;
  while (size >= KIB && index < units.length - 1) {
    size /= KIB;
    index += 1;
  }
  const digits = index === 0 || size >= 10 ? 0 : 1;
  return `${size.toFixed(digits)} ${units[index]}`;
}

function fmtRate(locale: Locale, bytesPerSec: number): string {
  return `${fmtBytes(locale, bytesPerSec)}/s`;
}

function fmtInt(locale: Locale, value: number): string {
  return Math.round(num(value)).toLocaleString(locale);
}

function fmtDuration(seconds: number): string {
  const total = Math.floor(num(seconds));
  if (total <= 0) return "0s";
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m ${secs}s`;
  return `${secs}s`;
}

function fmtClock(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "--:--:--";
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

function relTime(ms: number, locale: Locale): string {
  if (!Number.isFinite(ms) || ms <= 0) return TEXT[locale].emptyValue;
  const delta = Date.now() - ms;
  if (delta < 0) return TEXT[locale].emptyValue;
  if (delta < 45_000) return locale === "zh-CN" ? "刚刚" : "just now";
  const minutes = Math.floor(delta / 60_000);
  if (minutes < 60) return locale === "zh-CN" ? `${minutes} 分钟前` : `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return locale === "zh-CN" ? `${hours} 小时前` : `${hours} h ago`;
  return locale === "zh-CN" ? `${Math.floor(hours / 24)} 天前` : `${Math.floor(hours / 24)} d ago`;
}

function fill(template: string, values: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (match, key: string) => (key in values ? String(values[key]) : match));
}

function protocolLabel(protocol: TrafficProtocol, locale: Locale): string {
  if (protocol === "udp") return TEXT[locale].protocolUdp;
  if (protocol === "icmp") return TEXT[locale].protocolIcmp;
  return TEXT[locale].protocolTcp;
}

function shortPeerId(peerId: string): string {
  return peerId.replace(/^node[_-]/i, "").trim() || peerId;
}

/** 汇总 networks[]/peers[] 的累计计数器（缺失字段按 0 处理）。 */
function readTotals(snapshot: MaybeSnapshot) {
  let upload = 0;
  let download = 0;
  let packets = 0;
  let errors = 0;
  let p2pBytes = 0;
  let uptimeSecs = 0;
  let onlinePeers = 0;
  let netP2pBytes = 0;
  let peerP2pBytes = 0;
  let netPackets = 0;
  let peerPackets = 0;
  for (const network of snapshot?.networks ?? []) {
    const traffic = network.traffic;
    upload += num(traffic?.tun_rx_bytes);
    download += num(traffic?.tun_tx_bytes);
    netPackets += num(traffic?.tun_rx_packets) + num(traffic?.tun_tx_packets);
    errors += num(traffic?.error_count);
    netP2pBytes += num(traffic?.p2p_rx_bytes) + num(traffic?.p2p_tx_bytes);
    uptimeSecs = Math.max(uptimeSecs, num(network.uptime_secs));
  }
  for (const peer of snapshot?.peers ?? []) {
    const traffic: NodeTrafficSnapshot | undefined = peer.traffic;
    if (traffic) {
      peerP2pBytes += num(traffic.p2p_rx_bytes) + num(traffic.p2p_tx_bytes);
      peerPackets += num(traffic.p2p_rx_packets) + num(traffic.p2p_tx_packets);
    }
    if (peer.online) onlinePeers += 1;
  }
  p2pBytes = netP2pBytes > 0 ? netP2pBytes : peerP2pBytes;
  packets = netPackets > 0 ? netPackets : peerPackets;
  return { upload, download, packets, errors, p2pBytes, uptimeSecs, onlinePeers, peerCount: snapshot?.peers?.length ?? 0 };
}

function buildPeerRows(snapshot: MaybeSnapshot): PeerRow[] {
  const names = new Map<string, string>();
  for (const node of snapshot?.topology?.nodes ?? []) {
    const display = node.display_name?.trim();
    if (!display) continue;
    names.set(node.node_id, display);
    names.set(shortPeerId(node.node_id), display);
  }
  const rows: PeerRow[] = [];
  for (const peer of snapshot?.peers ?? []) {
    const traffic = peer.traffic;
    const peerUpload = num(traffic?.p2p_tx_bytes) + num(traffic?.tun_rx_bytes);
    const peerDownload = num(traffic?.p2p_rx_bytes) + num(traffic?.tun_tx_bytes);
    rows.push({
      id: peer.peer_id,
      name: names.get(peer.peer_id) ?? names.get(shortPeerId(peer.peer_id)) ?? shortPeerId(peer.peer_id),
      networkName: peer.network_name,
      address: peer.virtual_ipv4?.trim() || peer.virtual_ipv6?.trim() || "",
      online: peer.online,
      path: peer.last_tx_path ?? (peer.p2p_active ? "direct" : peer.online ? "relay" : "unknown"),
      upload: peerUpload,
      download: peerDownload,
      packets:
        num(traffic?.p2p_rx_packets) + num(traffic?.p2p_tx_packets) > 0
          ? num(traffic?.p2p_rx_packets) + num(traffic?.p2p_tx_packets)
          : num(traffic?.tun_rx_packets) + num(traffic?.tun_tx_packets),
    });
  }
  rows.sort((a, b) => b.upload + b.download - (a.upload + a.download) || b.packets - a.packets);
  return rows;
}

function buildNetworkRows(snapshot: MaybeSnapshot, peers: PeerRow[]): NetworkRow[] {
  const byNetwork = new Map<string, PeerRow[]>();
  for (const peer of peers) {
    const list = byNetwork.get(peer.networkName);
    if (list) list.push(peer);
    else byNetwork.set(peer.networkName, [peer]);
  }
  const rows: NetworkRow[] = [];
  for (const network of snapshot?.networks ?? []) {
    const traffic = network.traffic;
    let directBytes = 0;
    let relayBytes = 0;
    for (const peer of byNetwork.get(network.name) ?? []) {
      const bytes = peer.upload + peer.download;
      if (bytes <= 0) continue;
      if (peer.path === "direct") directBytes += bytes;
      else if (peer.path === "relay") relayBytes += bytes;
    }
    const devices = network.devices;
    rows.push({
      name: network.name,
      status: network.status,
      devices: devices ? `${devices.online}/${devices.total}` : `${network.peer_count}`,
      upload: num(traffic?.tun_rx_bytes),
      download: num(traffic?.tun_tx_bytes),
      packets:
        num(traffic?.tun_rx_packets) + num(traffic?.tun_tx_packets) + num(traffic?.p2p_rx_packets) + num(traffic?.p2p_tx_packets),
      errors: num(traffic?.error_count),
      uptimeSecs: num(network.uptime_secs),
      directBytes,
      relayBytes,
    });
  }
  rows.sort((a, b) => b.upload + b.download - (a.upload + a.download) || a.name.localeCompare(b.name));
  return rows;
}

function buildPathShare(snapshot: MaybeSnapshot, peers: PeerRow[]) {
  let direct = 0;
  let relay = 0;
  let unknown = 0;
  let classified = 0;
  for (const peer of peers) {
    const bytes = peer.upload + peer.download;
    if (bytes <= 0) continue;
    if (peer.path === "direct") {
      direct += bytes;
      classified += 1;
    } else if (peer.path === "relay") {
      relay += bytes;
      classified += 1;
    } else {
      unknown += bytes;
    }
  }
  for (const conn of snapshot?.relay_connections ?? []) {
    relay += num(conn.bytes);
  }
  return {
    direct,
    relay,
    unknown,
    total: direct + relay + unknown,
    classified,
    relayConns: snapshot?.relay_connections?.length ?? 0,
  };
}

type FlowSummary = {
  rows: FlowRow[];
  start: number;
  end: number;
  flows: number;
  unavailable: string | null;
};

function buildFlows(observation: TrafficRoutingObservation | undefined): FlowSummary {
  if (!observation) return { rows: [], start: 0, end: 0, flows: 0, unavailable: null };
  if (observation.status !== "available") {
    return { rows: [], start: 0, end: 0, flows: 0, unavailable: observation.reason_code ?? "unavailable" };
  }
  const grouped = new Map<string, FlowRow>();
  for (const hit of observation.hits ?? []) {
    const flow = hit.flow;
    const port = flow.destination_port === null || flow.destination_port === undefined ? "*" : String(flow.destination_port);
    const key = `${flow.destination_ip}|${port}|${flow.protocol}`;
    const existing = grouped.get(key);
    if (existing) {
      existing.hits += 1;
      continue;
    }
    grouped.set(key, { key, ip: flow.destination_ip, port, protocol: flow.protocol, hits: 1 });
  }
  const rows = [...grouped.values()].sort((a, b) => b.hits - a.hits || a.ip.localeCompare(b.ip)).slice(0, FLOW_LIMIT);
  return {
    rows,
    start: observation.window_start_unix_ms,
    end: observation.window_end_unix_ms,
    flows: num(observation.observed_flow_count),
    unavailable: null,
  };
}

function niceAxisMax(value: number): number {
  if (!(value > 0)) return KIB;
  const exponent = Math.floor(Math.log10(value));
  const base = 10 ** exponent;
  const fraction = value / base;
  const multiplier = fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 5 ? 5 : 10;
  return multiplier * base;
}

function buildTrend(samples: TrafficRatePoint[], now: number, windowMs: number): TrafficRatePoint[] {
  if (samples.length < 2) return samples;
  const start = now - windowMs;
  const inWindow = samples.filter((sample) => sample.at >= start && sample.at <= now + 2000);
  if (inWindow.length < 2) return inWindow;
  const step = Math.max(1, windowMs / (TREND_MAX_POINTS - 1));
  const buckets = new Map<number, { upload: number; download: number; count: number }>();
  for (const sample of inWindow) {
    const key = start + Math.floor((sample.at - start) / step) * step;
    const bucket = buckets.get(key);
    if (bucket) {
      bucket.upload += sample.upload;
      bucket.download += sample.download;
      bucket.count += 1;
    } else {
      buckets.set(key, { upload: sample.upload, download: sample.download, count: 1 });
    }
  }
  return [...buckets.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([at, bucket]) => ({ at, upload: bucket.upload / bucket.count, download: bucket.download / bucket.count }));
}

function Sparkline({ values, variant }: { values: number[]; variant: "upload" | "download" }) {
  const width = 108;
  const height = 26;
  if (values.length < 2) {
    return <svg className="tf-spark" viewBox={`0 0 ${width} ${height}`} aria-hidden="true" focusable="false" />;
  }
  const max = Math.max(...values, 1);
  const step = width / (values.length - 1);
  const points = values.map((value, index) => {
    const x = index * step;
    const y = height - 2 - (Math.min(value, max) / max) * (height - 4);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  return (
    <svg
      className={`tf-spark tf-spark-${variant}`}
      viewBox={`0 0 ${width} ${height}`}
      preserveAspectRatio="none"
      aria-hidden="true"
      focusable="false"
    >
      <polygon className="tf-spark-area" points={`0,${height} ${points.join(" ")} ${width},${height}`} />
      <polyline className="tf-spark-line" points={points.join(" ")} />
    </svg>
  );
}

function RateChart({ trend, now, windowMs, axisMax, locale }: { trend: TrafficRatePoint[]; now: number; windowMs: number; axisMax: number; locale: Locale }) {
  const innerWidth = CHART_WIDTH - CHART_PAD.left - CHART_PAD.right;
  const innerHeight = CHART_HEIGHT - CHART_PAD.top - CHART_PAD.bottom;
  const start = now - windowMs;
  const baseline = CHART_PAD.top + innerHeight;
  const plotted = trend.map((sample) => ({
    x: CHART_PAD.left + Math.max(0, Math.min(1, (sample.at - start) / windowMs)) * innerWidth,
    uploadY: CHART_PAD.top + innerHeight * (1 - Math.min(1, sample.upload / axisMax)),
    downloadY: CHART_PAD.top + innerHeight * (1 - Math.min(1, sample.download / axisMax)),
  }));
  const linePath = (key: "uploadY" | "downloadY") =>
    plotted.map((point, index) => `${index === 0 ? "M" : "L"}${point.x.toFixed(1)} ${point[key].toFixed(1)}`).join(" ");
  const areaPath = (key: "uploadY" | "downloadY") => {
    if (plotted.length < 2) return "";
    const first = plotted[0];
    const last = plotted[plotted.length - 1];
    return `${linePath(key)} L${last.x.toFixed(1)} ${baseline.toFixed(1)} L${first.x.toFixed(1)} ${baseline.toFixed(1)} Z`;
  };
  const last = plotted[plotted.length - 1];
  return (
    <svg className="tf-chart" viewBox={`0 0 ${CHART_WIDTH} ${CHART_HEIGHT}`} role="img" aria-label={TEXT[locale].trendTitle}>
      <title>{`${TEXT[locale].rateUpload} / ${TEXT[locale].rateDownload}`}</title>
      {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
        const y = CHART_PAD.top + innerHeight * (1 - ratio);
        return (
          <g key={`grid-${ratio}`}>
            <line className={`tf-grid${ratio === 0 ? " tf-grid-base" : ""}`} x1={CHART_PAD.left} y1={y} x2={CHART_PAD.left + innerWidth} y2={y} />
            <text className="tf-axis" x={CHART_PAD.left - 8} y={y + 3.5} textAnchor="end">
              {fmtBytes(locale, axisMax * ratio)}
            </text>
          </g>
        );
      })}
      {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
        const x = CHART_PAD.left + innerWidth * ratio;
        return (
          <g key={`time-${ratio}`}>
            <line className="tf-grid tf-grid-vertical" x1={x} y1={CHART_PAD.top} x2={x} y2={baseline} />
            <text className="tf-axis" x={x} y={CHART_HEIGHT - 6} textAnchor={ratio === 0 ? "start" : ratio === 1 ? "end" : "middle"}>
              {fmtClock(start + windowMs * ratio)}
            </text>
          </g>
        );
      })}
      <g className="tf-series tf-series-download">
        <path className="tf-area" d={areaPath("downloadY")} />
        <path className="tf-line" d={linePath("downloadY")} />
      </g>
      <g className="tf-series tf-series-upload">
        <path className="tf-area" d={areaPath("uploadY")} />
        <path className="tf-line" d={linePath("uploadY")} />
      </g>
      {last ? (
        <g>
          <circle className="tf-dot tf-dot-download" cx={last.x} cy={last.downloadY} r={3.2} />
          <circle className="tf-dot tf-dot-upload" cx={last.x} cy={last.uploadY} r={3.2} />
        </g>
      ) : null}
    </svg>
  );
}

function Donut({ segments, locale }: { segments: Array<{ key: string; value: number; label: string }>; locale: Locale }) {
  const size = 132;
  const radius = 52;
  const stroke = 17;
  const circumference = 2 * Math.PI * radius;
  const total = segments.reduce((sum, segment) => sum + segment.value, 0);
  let offset = 0;
  return (
    <div className="tf-donut-wrap">
      <svg className="tf-donut" viewBox={`0 0 ${size} ${size}`} role="img" aria-label={TEXT[locale].pathTitle}>
        <circle className="tf-donut-track" cx={size / 2} cy={size / 2} r={radius} strokeWidth={stroke} />
        {total > 0
          ? segments
              .filter((segment) => segment.value > 0)
              .map((segment) => {
                const fraction = segment.value / total;
                const dash = fraction * circumference;
                const node = (
                  <circle
                    key={segment.key}
                    className={`tf-donut-seg tf-donut-${segment.key}`}
                    cx={size / 2}
                    cy={size / 2}
                    r={radius}
                    strokeWidth={stroke}
                    strokeDasharray={`${dash.toFixed(2)} ${(circumference - dash).toFixed(2)}`}
                    strokeDashoffset={(-offset * circumference).toFixed(2)}
                  >
                    <title>{`${segment.label} · ${fmtBytes(locale, segment.value)} · ${(fraction * 100).toFixed(1)}%`}</title>
                  </circle>
                );
                offset += fraction;
                return node;
              })
          : null}
        <text className="tf-donut-total" x={size / 2} y={size / 2 - 1} textAnchor="middle">
          {fmtBytes(locale, total)}
        </text>
        <text className="tf-donut-caption" x={size / 2} y={size / 2 + 14} textAnchor="middle">
          {TEXT[locale].totalLabel}
        </text>
      </svg>
      <ul className="tf-legend">
        {segments.map((segment) => {
          const share = total > 0 ? (segment.value / total) * 100 : 0;
          return (
            <li key={segment.key} className={`tf-legend-item tf-legend-${segment.key}`}>
              <span className="tf-legend-swatch" />
              <span className="tf-legend-label">{segment.label}</span>
              <span className="tf-legend-value">{share.toFixed(share >= 10 || share === 0 ? 0 : 1)}%</span>
              <span className="tf-legend-bytes">{fmtBytes(locale, segment.value)}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function TrafficAnalyticsPanel({
  snapshot,
  locale = "zh-CN",
  rateHistory,
  windowMs = TREND_WINDOW_MS,
}: TrafficAnalyticsPanelProps): JSX.Element {
  const t = TEXT[locale];
  const external = Array.isArray(rateHistory);
  const cumulativeRef = useRef<{ at: number; upload: number; download: number } | null>(null);
  const [samples, setSamples] = useState<TrafficRatePoint[]>([]);
  const [now, setNow] = useState(() => Date.now());

  const cumulative = useMemo(() => {
    let upload = 0;
    let download = 0;
    for (const network of snapshot?.networks ?? []) {
      upload += num(network.traffic?.tun_rx_bytes);
      download += num(network.traffic?.tun_tx_bytes);
    }
    return { upload, download };
  }, [snapshot]);

  useEffect(() => {
    if (external) return;
    const at = Date.now();
    const previous = cumulativeRef.current;
    cumulativeRef.current = { at, upload: cumulative.upload, download: cumulative.download };
    if (!previous) return;
    const elapsed = at - previous.at;
    if (elapsed < TREND_MIN_INTERVAL_MS || elapsed > TREND_MAX_AGE_MS) return;
    const deltaUpload = cumulative.upload - previous.upload;
    const deltaDownload = cumulative.download - previous.download;
    if (deltaUpload < 0 || deltaDownload < 0) return; // 计数器重置：丢弃该区间
    const seconds = elapsed / 1000;
    setSamples((current) => {
      const next = [...current, { at, upload: deltaUpload / seconds, download: deltaDownload / seconds }];
      const kept = next.filter((sample) => at - sample.at <= TREND_WINDOW_MS * 3);
      return kept.length > TREND_MAX_POINTS ? kept.slice(kept.length - TREND_MAX_POINTS) : kept;
    });
  }, [cumulative, external]);

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 2000);
    return () => window.clearInterval(timer);
  }, []);

  const totals = useMemo(() => readTotals(snapshot), [snapshot]);
  const peers = useMemo(() => buildPeerRows(snapshot), [snapshot]);
  const networks = useMemo(() => buildNetworkRows(snapshot, peers), [snapshot, peers]);
  const share = useMemo(() => buildPathShare(snapshot, peers), [snapshot, peers]);
  const flows = useMemo(() => buildFlows(snapshot?.traffic_routing_page?.observation), [snapshot]);
  const session = snapshot?.traffic_session;

  const series = external ? (rateHistory ?? []) : samples;
  const trend = useMemo(() => buildTrend(series, now, windowMs), [series, now, windowMs]);
  const peak = trend.reduce((max, sample) => Math.max(max, sample.upload, sample.download), 0);
  const axisMax = niceAxisMax(peak);
  const latest = trend[trend.length - 1];
  const windowLabel = windowMs >= 60_000 ? `${Math.round(windowMs / 60_000)}m` : `${Math.round(windowMs / 1000)}s`;
  const ranked = peers.filter((peer) => peer.upload + peer.download > 0 || peer.packets > 0).slice(0, PEER_LIMIT);
  const maxPeerBytes = ranked.reduce((max, peer) => Math.max(max, peer.upload + peer.download, peer.packets), 0);
  const hasCounters = totals.upload + totals.download + totals.p2pBytes > 0;
  const maxFlowHits = flows.rows.reduce((max, row) => Math.max(max, row.hits), 1);

  return (
    <section className="tf-panel" aria-label={t.title}>
      <header className="tf-head">
        <div className="tf-head-text">
          <span className="tf-eyebrow">{t.eyebrow}</span>
          <h3 className="tf-title">{t.title}</h3>
          <p className="tf-subtitle">{t.subtitle}</p>
        </div>
        <div className="tf-session">
          {session ? (
            <>
              <span className={`tf-session-badge tf-session-${session.state ?? "idle"}`}>
                {SESSION_STATE_LABELS[locale][session.state ?? "idle"] ?? session.state ?? "idle"}
              </span>
              {session.changed_at_unix_ms ? (
                <span className="tf-session-meta">{fill(t.sessionUpdated, { time: relTime(session.changed_at_unix_ms, locale) })}</span>
              ) : null}
            </>
          ) : (
            <span className="tf-session-meta">{t.sessionEmpty}</span>
          )}
        </div>
      </header>

      <div className="tf-metrics">
        <div className="tf-metric">
          <span className="tf-metric-label">{t.uploadTotal}</span>
          <strong className="tf-metric-value tf-tone-upload">{hasCounters ? fmtBytes(locale, totals.upload) : t.emptyValue}</strong>
          <span className="tf-metric-foot">{fill(t.networksFoot, { count: networks.length })}</span>
        </div>
        <div className="tf-metric">
          <span className="tf-metric-label">{t.downloadTotal}</span>
          <strong className="tf-metric-value tf-tone-download">{hasCounters ? fmtBytes(locale, totals.download) : t.emptyValue}</strong>
          <span className="tf-metric-foot">{fill(t.totalTraffic, { bytes: fmtBytes(locale, totals.upload + totals.download) })}</span>
        </div>
        <div className="tf-metric">
          <span className="tf-metric-label">{t.p2pTotal}</span>
          <strong className="tf-metric-value">{hasCounters ? fmtBytes(locale, totals.p2pBytes) : t.emptyValue}</strong>
          <span className="tf-metric-foot">{fill(t.relayFoot, { count: share.relayConns })}</span>
        </div>
        <div className="tf-metric">
          <span className="tf-metric-label">{t.packetsTotal}</span>
          <strong className="tf-metric-value">{hasCounters ? fmtInt(locale, totals.packets) : t.emptyValue}</strong>
          <span className="tf-metric-foot">{fill(t.peersFoot, { count: totals.peerCount })}</span>
        </div>
        <div className="tf-metric">
          <span className="tf-metric-label">{t.uptimeTotal}</span>
          <strong className="tf-metric-value">{totals.uptimeSecs > 0 ? fmtDuration(totals.uptimeSecs) : t.emptyValue}</strong>
          <span className="tf-metric-foot">{fill(t.peersTotal, { online: totals.onlinePeers, total: totals.peerCount })}</span>
        </div>
        <div className="tf-metric">
          <span className="tf-metric-label">{t.errorsTotal}</span>
          <strong className={`tf-metric-value${totals.errors > 0 ? " tf-tone-error" : ""}`}>{fmtInt(locale, totals.errors)}</strong>
          <span className="tf-metric-foot">
            {session?.events?.length ? fill(t.eventsFoot, { count: session.events.length }) : t.noEvents}
          </span>
        </div>
      </div>

      <div className="tf-block tf-block-trend">
        <div className="tf-block-head">
          <h4 className="tf-block-title">{t.trendTitle}</h4>
          <p className="tf-block-hint">
            {fill(t.trendWindow, { window: windowLabel, count: trend.length, peak: peak > 0 ? fmtRate(locale, peak) : t.emptyValue })}
            <span className="tf-chip">{external ? t.trendExternal : t.trendLocal}</span>
          </p>
        </div>
        <div className="tf-trend-body">
          <div className="tf-rate-tiles">
            <div className="tf-rate-tile tf-tone-upload">
              <span className="tf-metric-label">{t.rateUpload}</span>
              <strong className="tf-rate-value">{latest ? fmtRate(locale, latest.upload) : t.rateNone}</strong>
              <Sparkline values={trend.map((sample) => sample.upload)} variant="upload" />
            </div>
            <div className="tf-rate-tile tf-tone-download">
              <span className="tf-metric-label">{t.rateDownload}</span>
              <strong className="tf-rate-value">{latest ? fmtRate(locale, latest.download) : t.rateNone}</strong>
              <Sparkline values={trend.map((sample) => sample.download)} variant="download" />
            </div>
          </div>
          <div className="tf-chart-wrap">
            {trend.length >= 2 ? (
              <RateChart trend={trend} now={now} windowMs={windowMs} axisMax={axisMax} locale={locale} />
            ) : (
              <div className="tf-chart-placeholder">
                <span className="tf-chart-placeholder-text">{t.trendEmpty}</span>
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="tf-grid-two">
        <div className="tf-block">
          <div className="tf-block-head">
            <h4 className="tf-block-title">{t.peersTitle}</h4>
            <p className="tf-block-hint">{fill(t.peersHint, { count: ranked.length })}</p>
          </div>
          {ranked.length > 0 ? (
            <ul className="tf-peer-list">
              {ranked.map((peer) => {
                const bytes = peer.upload + peer.download;
                const scale = maxPeerBytes > 0 ? Math.max(2, ((bytes || peer.packets) / maxPeerBytes) * 100) : 0;
                const uploadShare = bytes > 0 ? (peer.upload / bytes) * scale : scale;
                const downloadShare = bytes > 0 ? (peer.download / bytes) * scale : 0;
                return (
                  <li key={peer.id} className="tf-peer-row" title={peer.id}>
                    <span className="tf-peer-name">
                      <span className={`tf-peer-dot${peer.online ? " is-online" : ""}`} />
                      <span className="tf-peer-label">{peer.name}</span>
                      {peer.address ? <span className="tf-peer-addr">{peer.address}</span> : null}
                    </span>
                    <span className="tf-peer-bar">
                      <span className="tf-peer-seg tf-peer-download" style={{ width: `${downloadShare.toFixed(2)}%` }} />
                      <span className="tf-peer-seg tf-peer-upload" style={{ width: `${uploadShare.toFixed(2)}%` }} />
                    </span>
                    <span className="tf-peer-nums">
                      <span className="tf-peer-total">{bytes > 0 ? fmtBytes(locale, bytes) : `${fmtInt(locale, peer.packets)} ${t.unitPackets}`}</span>
                      <span className="tf-peer-split">
                        <span className="tf-tone-upload">↑ {fmtBytes(locale, peer.upload)}</span>
                        <span className="tf-tone-download">↓ {fmtBytes(locale, peer.download)}</span>
                      </span>
                    </span>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="tf-empty">{t.peersEmpty}</p>
          )}
        </div>

        <div className="tf-block">
          <div className="tf-block-head">
            <h4 className="tf-block-title">{t.pathTitle}</h4>
            <p className="tf-block-hint">
              {fill(t.pathOfPeers, { count: share.classified })}
              {share.relayConns > 0 ? ` · ${fill(t.relayFoot, { count: share.relayConns })}` : ""}
            </p>
          </div>
          {share.total > 0 ? (
            <Donut
              locale={locale}
              segments={[
                { key: "direct", value: share.direct, label: t.pathDirect },
                { key: "relay", value: share.relay, label: t.pathRelay },
                { key: "unknown", value: share.unknown, label: t.pathUnknown },
              ]}
            />
          ) : (
            <p className="tf-empty">{t.pathEmpty}</p>
          )}
        </div>
      </div>

      <div className="tf-block">
        <div className="tf-block-head">
          <h4 className="tf-block-title">{t.flowsTitle}</h4>
          <p className="tf-block-hint">
            {flows.unavailable
              ? fill(t.flowsUnavailable, { reason: flows.unavailable })
              : flows.flows > 0 || flows.rows.length > 0
                ? fill(t.flowsWindow, { start: fmtClock(flows.start), end: fmtClock(flows.end), count: fmtInt(locale, flows.flows || flows.rows.length) })
                : t.flowsEmpty}
          </p>
        </div>
        {flows.rows.length > 0 ? (
          <>
            <ul className="tf-flow-list">
              {flows.rows.map((row) => (
                <li key={row.key} className="tf-flow-row">
                  <span className={`tf-flow-proto tf-flow-${row.protocol}`}>{protocolLabel(row.protocol, locale)}</span>
                  <span className="tf-flow-dest">
                    {row.ip}
                    {row.port !== "*" ? `:${row.port}` : ""}
                  </span>
                  <span className="tf-flow-bar">
                    <span className="tf-flow-fill" style={{ width: `${Math.max(3, (row.hits / maxFlowHits) * 100).toFixed(2)}%` }} />
                  </span>
                  <span className="tf-flow-hits">{fmtInt(locale, row.hits)}</span>
                </li>
              ))}
            </ul>
            {flows.flows > flows.rows.length ? (
              <p className="tf-flow-foot">{fill(t.flowsSamples, { count: flows.rows.length })}</p>
            ) : null}
          </>
        ) : (
          <p className="tf-empty">{flows.unavailable ? fill(t.flowsUnavailable, { reason: flows.unavailable }) : t.flowsEmpty}</p>
        )}
      </div>

      <div className="tf-block tf-block-table">
        <div className="tf-block-head">
          <h4 className="tf-block-title">{t.tableTitle}</h4>
          <p className="tf-block-hint">{fill(t.networksFoot, { count: networks.length })}</p>
        </div>
        {networks.length > 0 ? (
          <div className="tf-table-wrap">
            <table className="tf-table">
              <thead>
                <tr>
                  <th>{t.colNetwork}</th>
                  <th>{t.colStatus}</th>
                  <th className="tf-num">{t.colDevices}</th>
                  <th className="tf-num">{t.colUpload}</th>
                  <th className="tf-num">{t.colDownload}</th>
                  <th className="tf-num">{t.colPackets}</th>
                  <th className="tf-num">{t.colErrors}</th>
                  <th className="tf-num">{t.colUptime}</th>
                  <th>{t.colPath}</th>
                </tr>
              </thead>
              <tbody>
                {networks.map((row) => {
                  const pathTotal = row.directBytes + row.relayBytes;
                  return (
                    <tr key={row.name}>
                      <td className="tf-cell-name">{row.name}</td>
                      <td>
                        <span className={`tf-status tf-status-${row.status}`}>
                          {NETWORK_STATUS_LABELS[locale][row.status] ?? row.status}
                        </span>
                      </td>
                      <td className="tf-num tf-muted">{row.devices}</td>
                      <td className="tf-num tf-tone-upload">{row.upload > 0 ? fmtBytes(locale, row.upload) : t.emptyValue}</td>
                      <td className="tf-num tf-tone-download">{row.download > 0 ? fmtBytes(locale, row.download) : t.emptyValue}</td>
                      <td className="tf-num">{fmtInt(locale, row.packets)}</td>
                      <td className={`tf-num${row.errors > 0 ? " tf-tone-error" : ""}`}>{fmtInt(locale, row.errors)}</td>
                      <td className="tf-num tf-muted">{row.uptimeSecs > 0 ? fmtDuration(row.uptimeSecs) : t.emptyValue}</td>
                      <td>
                        {pathTotal > 0 ? (
                          <span className="tf-pathcell">
                            <span className="tf-pathcell-bar">
                              <span className="tf-pathcell-direct" style={{ width: `${((row.directBytes / pathTotal) * 100).toFixed(1)}%` }} />
                            </span>
                            <span className="tf-pathcell-text">
                              {Math.round((row.directBytes / pathTotal) * 100)}% · {Math.round((row.relayBytes / pathTotal) * 100)}%
                            </span>
                          </span>
                        ) : (
                          <span className="tf-muted">{t.emptyValue}</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="tf-empty">{t.tableEmpty}</p>
        )}
      </div>
    </section>
  );
}
