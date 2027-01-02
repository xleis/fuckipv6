import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { createPortal } from "react-dom";
import { useQueryClient } from "@tanstack/react-query";
import { Graph, GraphEvent, type IElementEvent } from "@antv/g6";
import { Ban, Copy, LocateFixed, Minus, Plus, Shield, UserMinus, Wifi } from "lucide-react";
import { newIdempotencyKey, nextRequestId, sendCommand } from "../api/client";
import { label, problemTextWithRecovery } from "../contract/invariants";
import { tr } from "../i18n";
import { writeClipboardText } from "../clipboard";
import {
  NODE_CONTRACT_SCHEMA_VERSION,
  type CapabilityKind,
  type NodeCommand,
  type NodeSnapshot,
  type TopologyBoundary,
  type TopologyConnection,
  type TopologyNode,
  type TopologyNodeHealth,
  type TopologySnapshot,
} from "../../../contracts/typescript/node-contract-v1";
import {
  buildNetworkTopologyGraph,
  CAPABILITY_ORDER,
  type NetworkTopologyPalette,
  type NetworkTopologySummary,
  type TopologyPeerMetric,
} from "../network-topology-model";
import "./network-topology-elements";

const MIN_ZOOM = 0.12;
const MAX_ZOOM = 2;
const MAX_FIT_ZOOM = 1.75;
const GRAPH_PADDING = 28;
const GRAPH_BOTTOM_PADDING = 112;
const GRAPH_MINIMAP_BOTTOM_PADDING = 124;

function topologyGraphPadding(showMinimap: boolean): number[] {
  return [
    GRAPH_PADDING,
    GRAPH_PADDING,
    showMinimap ? GRAPH_MINIMAP_BOTTOM_PADDING : GRAPH_BOTTOM_PADDING,
    GRAPH_PADDING,
  ];
}

const DARK_FALLBACK: NetworkTopologyPalette = {
  surface: "#292724",
  surfaceHover: "#35322e",
  borderSoft: "#302e2b",
  borderStrong: "#625b53",
  text: "#e8e3dc",
  textMuted: "#a59e92",
  textFaint: "#9a9388",
  accent: "#72c492",
  accentSoft: "#283c30",
  success: "#72c492",
  successSoft: "#283c30",
  warning: "#e0b671",
  warningSoft: "#3e3427",
  danger: "#ea9290",
  dangerSoft: "#402b2b",
  backgroundSoft: "#272624",
  shadowColor: "rgba(0, 0, 0, 0.35)",
  networkColors: ["#6f8ce0", "#4fb0a6", "#b184d4", "#dd7ba6"],
  capability: {
    coordinator: { solid: "#9abbd2", soft: "#2a363e" },
    relay: { solid: "#bfaadb", soft: "#382f42" },
    exit: { solid: "#8ecea1", soft: "#283b2f" },
    file: { solid: "#e0b671", soft: "#3e3427" },
  },
  fontFamily:
    '"Inter", "SF Pro Text", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", sans-serif',
};

const LIGHT_FALLBACK: NetworkTopologyPalette = {
  surface: "#faf7f1",
  surfaceHover: "rgba(31, 28, 23, 0.07)",
  borderSoft: "rgba(31, 28, 23, 0.071)",
  borderStrong: "rgba(31, 28, 23, 0.278)",
  text: "#1f1c17",
  textMuted: "#6f6555",
  textFaint: "#72695d",
  accent: "#2c6043",
  accentSoft: "#e2ebe1",
  success: "#2c6043",
  successSoft: "rgba(44, 96, 67, 0.08)",
  warning: "#8a6a1f",
  warningSoft: "rgba(138, 106, 31, 0.08)",
  danger: "#8e2f22",
  dangerSoft: "rgba(142, 47, 34, 0.08)",
  backgroundSoft: "#efebe4",
  shadowColor: "rgba(31, 28, 23, 0.07)",
  networkColors: ["#3f6fa8", "#2f8a86", "#7a5fb0", "#b0577f"],
  capability: {
    coordinator: { solid: "#2a4f6e", soft: "rgba(42, 79, 110, 0.08)" },
    relay: { solid: "#4b3f63", soft: "rgba(75, 63, 99, 0.08)" },
    exit: { solid: "#2f5d3a", soft: "rgba(47, 93, 58, 0.08)" },
    file: { solid: "#8a6a1f", soft: "rgba(138, 106, 31, 0.08)" },
  },
  fontFamily: DARK_FALLBACK.fontFamily,
};

const MINIMAP_OPTIONS = {
  type: "minimap",
  key: "minimap",
  size: [132, 88] as [number, number],
  padding: 10,
  position: "right-bottom" as const,
  shape: "key",
  className: "network-topology-minimap",
  containerStyle: {
    border: "1px solid var(--border-soft)",
    background: "var(--bg-soft)",
    overflow: "hidden",
    left: "auto",
    top: "auto",
    right: "14px",
    bottom: "60px",
  },
  maskStyle: {
    border: "1px solid var(--accent)",
    background: "color-mix(in srgb, var(--accent) 8%, transparent)",
  },
};

function readNetworkTopologyTheme(): {
  palette: NetworkTopologyPalette;
  fontScale: number;
} {
  if (typeof window === "undefined") {
    return { palette: DARK_FALLBACK, fontScale: 1 };
  }
  const root = document.documentElement;
  const styles = getComputedStyle(root);
  const isLight = root.dataset.theme === "light";
  const fallback = isLight ? LIGHT_FALLBACK : DARK_FALLBACK;
  const read = (name: string, fallbackValue: string) => {
    const value = styles.getPropertyValue(name).trim();
    return value || fallbackValue;
  };
  const palette: NetworkTopologyPalette = {
    surface: read("--surface", fallback.surface),
    surfaceHover: read("--surface-hover", fallback.surfaceHover),
    borderSoft: read("--border-soft", fallback.borderSoft),
    borderStrong: read("--border-strong", fallback.borderStrong),
    text: read("--text", fallback.text),
    textMuted: read("--text-muted", fallback.textMuted),
    textFaint: read("--text-faint", fallback.textFaint),
    accent: read("--accent", fallback.accent),
    accentSoft: read("--accent-soft", fallback.accentSoft),
    success: read("--success", fallback.success),
    successSoft: read("--success-soft", fallback.successSoft),
    warning: read("--warning", fallback.warning),
    warningSoft: read("--warning-soft", fallback.warningSoft),
    danger: read("--danger", fallback.danger),
    dangerSoft: read("--danger-soft", fallback.dangerSoft),
    backgroundSoft: read("--bg-soft", fallback.backgroundSoft),
    shadowColor: fallback.shadowColor,
    networkColors: [
      read("--data-1", fallback.networkColors[0]),
      read("--data-2", fallback.networkColors[1]),
      read("--data-3", fallback.networkColors[2]),
      read("--data-4", fallback.networkColors[3]),
    ],
    capability: {
      coordinator: {
        solid: read(
          "--capability-coordinator",
          fallback.capability.coordinator.solid,
        ),
        soft: read(
          "--capability-coordinator-soft",
          fallback.capability.coordinator.soft,
        ),
      },
      relay: {
        solid: read("--capability-relay", fallback.capability.relay.solid),
        soft: read("--capability-relay-soft", fallback.capability.relay.soft),
      },
      exit: {
        solid: read("--capability-exit", fallback.capability.exit.solid),
        soft: read("--capability-exit-soft", fallback.capability.exit.soft),
      },
      file: {
        solid: read("--capability-file", fallback.capability.file.solid),
        soft: read("--capability-file-soft", fallback.capability.file.soft),
      },
    },
    fontFamily: read("--font-sans", fallback.fontFamily),
  };
  const rawScale = Number.parseFloat(styles.getPropertyValue("--ui-font-scale"));
  const fontScale =
    Number.isFinite(rawScale) && rawScale > 0 ? rawScale : 1;
  return { palette, fontScale };
}

async function fitNetworkGraph(graph: Graph): Promise<void> {
  await graph.fitView(undefined, false);
  if (graph.getZoom() > MAX_FIT_ZOOM) {
    await graph.zoomTo(MAX_FIT_ZOOM, false);
    await graph.fitCenter(false);
  }
}

type HoverKind = "node" | "edge" | "combo";

type HoverTarget = {
  kind: HoverKind;
  id: string;
  x: number;
  y: number;
};

function formatObservedAt(locale: Locale, timestamp: number): string {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(locale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function shortNodeLabel(
  nodeId: string,
  displayName: string | null | undefined,
  nodeNames: ReadonlyMap<string, string> | undefined,
  fallback: string,
): string {
  const direct = displayName?.trim();
  if (direct) return direct;
  if (nodeNames) {
    const keys = nodeId.startsWith("node_")
      ? [nodeId, nodeId.slice(5)]
      : [nodeId, `node_${nodeId}`];
    for (const key of keys) {
      const mapped = nodeNames.get(key)?.trim();
      if (mapped) return mapped;
    }
  }
  return fallback;
}

type TopologyPoint = { x: number; y: number };

function instanceLocalId(id: string): string {
  const separator = id.indexOf("::");
  return separator < 0 ? id : id.slice(separator + 2);
}

function TopologyToolbar({
  locale,
  zoom,
  onZoomOut,
  onZoomIn,
  onReset,
}: {
  locale: Locale;
  zoom: number;
  onZoomOut: () => void;
  onZoomIn: () => void;
  onReset: () => void;
}) {
  const percent = Math.round(zoom * 100);
  const zoomInLabel = label(locale, "topology.zoom.in");
  const zoomOutLabel = label(locale, "topology.zoom.out");
  const resetLabel = label(locale, "topology.zoom.reset");
  return (
    <div className="topo-toolbar">
      <button
        type="button"
        className="topo-tool-button"
        aria-label={zoomOutLabel}
        title={zoomOutLabel}
        onClick={onZoomOut}
      >
        <Minus size={15} aria-hidden="true" />
      </button>
      <span className="topo-toolbar-zoom" aria-live="polite">
        {percent}%
      </span>
      <button
        type="button"
        className="topo-tool-button"
        aria-label={zoomInLabel}
        title={zoomInLabel}
        onClick={onZoomIn}
      >
        <Plus size={15} aria-hidden="true" />
      </button>
      <span className="topo-toolbar-divider" aria-hidden="true" />
      <button
        type="button"
        className="topo-tool-button"
        aria-label={resetLabel}
        title={resetLabel}
        onClick={onReset}
      >
        <LocateFixed size={15} aria-hidden="true" />
      </button>
    </div>
  );
}

const HEALTH_ORDER = ["healthy", "degraded", "unreachable", "unknown"] as const;

function TopologyStatus({
  locale,
  summary,
}: {
  locale: Locale;
  summary: NetworkTopologySummary;
}) {
  const healthStates = HEALTH_ORDER.filter((state) => summary.health[state] > 0);
  const connectionText =
    summary.activeConnections > 0
      ? tr(locale, "topology.connection.status.count", {
          count: summary.activeConnections,
        })
      : label(locale, "topology.connection.status.empty");
  return (
    <div className="topo-status">
      <span className="topo-status-item">
        <i
          className={`topo-status-dot${summary.activeConnections > 0 ? " is-active" : ""}`}
          aria-hidden="true"
        />
        {connectionText}
      </span>
      {healthStates.map((state) => (
        <span key={state} className="topo-status-item">
          <i className={`topo-health-dot ${state}`} aria-hidden="true" />
          {label(locale, `topology.health.${state}`)}
          <b>{summary.health[state]}</b>
        </span>
      ))}
    </div>
  );
}

function TopologyLegend({
  locale,
  palette,
}: {
  locale: Locale;
  palette: NetworkTopologyPalette;
}) {
  const zh = locale.startsWith("zh");
  return (
    <div className="topo-legend" aria-hidden="true">
      {CAPABILITY_ORDER.map((kind) => (
        <span key={kind} className="topo-legend-item">
          <i
            className="topo-legend-arc"
            style={{ borderColor: palette.capability[kind].solid }}
          />
          {label(locale, `capability.${kind}`)}
        </span>
      ))}
      <span className="topo-legend-item">
        <i
          style={{
            display: "inline-block",
            width: 14,
            height: 0,
            borderTop: `2px solid ${palette.success}`,
          }}
        />
        {zh ? "实线 · P2P 直连" : "Solid · Direct P2P"}
      </span>
      <span className="topo-legend-item">
        <i
          style={{
            display: "inline-block",
            width: 14,
            height: 0,
            borderTop: `2px dashed ${palette.warning}`,
          }}
        />
        {zh ? "虚线 · 中继转发" : "Dashed · Relayed"}
      </span>
      <span className="topo-legend-item">
        <i
          style={{
            display: "inline-block",
            width: 14,
            height: 0,
            borderTop: `2px dotted ${palette.borderStrong}`,
          }}
        />
        {zh ? "点线 · 网内互通" : "Dotted · Mesh"}
      </span>
      <span className="topo-legend-item">
        <i className="topo-legend-network" />
        {label(locale, "topology.legend.networks")}
      </span>
    </div>
  );
}

function NetworkTopologyCanvas({
  topology,
  locale,
  nodeNames,
  nodeAddresses,
  onOpenNetwork,
  activeNetworkId,
  selfAvatar,
  peerMetrics,
}: {
  topology: TopologySnapshot;
  locale: Locale;
  nodeNames?: ReadonlyMap<string, string>;
  nodeAddresses?: ReadonlyMap<string, string[]>;
  onOpenNetwork?: (networkId: string) => void;
  activeNetworkId?: string | null;
  selfAvatar?: string | null;
  peerMetrics?: ReadonlyMap<string, TopologyPeerMetric>;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const fxCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const graphRef = useRef<Graph | null>(null);
  const onOpenRef = useRef(onOpenNetwork);
  const activeRef = useRef(activeNetworkId);
  const hoverRef = useRef<HoverTarget | null>(null);
  const minimapActiveRef = useRef(false);
  const renderedRef = useRef(false);
  const readyRef = useRef(false);
  const stateStyleRef = useRef("");
  const tooltipRef = useRef<HTMLDivElement | null>(null);
  const positionsRef = useRef<Map<string, TopologyPoint>>(new Map());
  const fitRequestedRef = useRef(true);
  const [layoutEpoch, setLayoutEpoch] = useState(0);
  const [graph, setGraph] = useState<Graph | null>(null);
  const [size, setSize] = useState({ width: 0, height: 0 });
  const [zoom, setZoom] = useState(1);
  const queryClient = useQueryClient();
  const [theme, setTheme] = useState(() => readNetworkTopologyTheme());
  const [hover, setHover] = useState<HoverTarget | null>(null);
  const [nodeCtx, setNodeCtx] = useState<{
    x: number;
    y: number;
    nodeId: string;
    networkId: string;
  } | null>(null);
  const [ctxNotice, setCtxNotice] = useState<string | null>(null);
  const [tooltipSize, setTooltipSize] = useState({ width: 0, height: 0 });

  useEffect(() => {
    if (!nodeCtx) return;
    const close = () => setNodeCtx(null);
    window.addEventListener("pointerdown", close);
    return () => window.removeEventListener("pointerdown", close);
  }, [nodeCtx]);

  useEffect(() => {
    onOpenRef.current = onOpenNetwork;
  }, [onOpenNetwork]);

  useEffect(() => {
    hoverRef.current = hover;
  }, [hover]);

  useEffect(() => {
    activeRef.current = activeNetworkId;
    const instance = graphRef.current;
    if (!instance || instance.destroyed || !readyRef.current) return;
    const hovered = hoverRef.current;
    for (const boundary of topology.boundaries ?? []) {
      const comboId = `net:${boundary.network_id}`;
      const states: string[] = [];
      if (boundary.network_id === activeNetworkId) states.push("active");
      if (hovered?.id === comboId) states.push("hover");
      void instance.setElementState(comboId, states).catch(() => undefined);
    }
  }, [activeNetworkId, topology.boundaries]);

  useEffect(() => {
    const root = document.documentElement;
    const update = () => setTheme(readNetworkTopologyTheme());
    update();
    const observer = new MutationObserver(update);
    observer.observe(root, {
      attributes: true,
      attributeFilter: ["data-theme", "data-font-scale", "style", "class"],
    });
    const media = window.matchMedia?.("(prefers-color-scheme: dark)");
    media?.addEventListener?.("change", update);
    return () => {
      observer.disconnect();
      media?.removeEventListener?.("change", update);
    };
  }, []);

  useEffect(() => {
    const element = containerRef.current;
    if (!element) return;
    const update = () => {
      const rect = element.getBoundingClientRect();
      setSize({
        width: Math.round(rect.width),
        height: Math.round(rect.height),
      });
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const container = canvasRef.current;
    if (!container) return;
    readyRef.current = false;
    stateStyleRef.current = "";
    const instance = new Graph({
      container,
      width: Math.max(container.clientWidth, 1),
      height: Math.max(container.clientHeight, 1),
      animation: false,
      zoomRange: [MIN_ZOOM, MAX_ZOOM],
      padding: topologyGraphPadding(false),
      behaviors: [
        "drag-canvas",
        "zoom-canvas",
        {
          type: "drag-element",
          enable: true,
          dropEffect: "move",
          animation: false,
          hideEdge: "none",
        },
      ],
      node: { type: "network-member" },
      combo: { type: "network-group" },
      edge: { type: "line" },
    });
    graphRef.current = instance;
    const syncZoom = () => {
      if (!readyRef.current || instance.destroyed) return;
      setZoom(instance.getZoom());
    };
    const handleComboClick = (event: IElementEvent) => {
      const id = event.target?.id;
      if (typeof id !== "string" || !id.startsWith("net:")) return;
      onOpenRef.current?.(id.slice(4));
    };
    const handleDragEnd = (event: IElementEvent) => {
      const id = event.target?.id;
      if (typeof id !== "string" || instance.destroyed) return;
      const positions = positionsRef.current;
      if (id.startsWith("net:")) {
        for (const child of instance.getChildrenData(id)) {
          const childId = typeof child.id === "string" ? child.id : "";
          if (!childId) continue;
          const point = instance.getElementPosition(childId);
          positions.set(childId, { x: point[0], y: point[1] });
        }
        return;
      }
      if (!id.includes("::")) return;
      const point = instance.getElementPosition(id);
      positions.set(id, { x: point[0], y: point[1] });
    };
    const comboStates = (id: string, hovered: boolean): string[] => {
      const states: string[] = [];
      if (id.startsWith("net:") && id.slice(4) === activeRef.current) {
        states.push("active");
      }
      if (hovered) states.push("hover");
      return states;
    };
    const enterElement = (kind: HoverKind) => (event: IElementEvent) => {
      const id = event.target?.id;
      if (typeof id !== "string" || instance.destroyed) return;
      const point = event.client;
      const rect = containerRef.current?.getBoundingClientRect();
      setHover({
        kind,
        id,
        x: (point?.x ?? 0) - (rect?.left ?? 0),
        y: (point?.y ?? 0) - (rect?.top ?? 0),
      });
      void instance
        .setElementState(id, comboStates(id, true))
        .catch(() => undefined);
    };
    const moveElement = (event: IElementEvent) => {
      const id = event.target?.id;
      if (typeof id !== "string") return;
      const point = event.client;
      const rect = containerRef.current?.getBoundingClientRect();
      setHover((previous) =>
        previous && previous.id === id
          ? {
              ...previous,
              x: (point?.x ?? 0) - (rect?.left ?? 0),
              y: (point?.y ?? 0) - (rect?.top ?? 0),
            }
          : previous,
      );
    };
    const leaveElement = (event: IElementEvent) => {
      const id = event.target?.id;
      if (typeof id !== "string" || instance.destroyed) return;
      void instance
        .setElementState(id, comboStates(id, false))
        .catch(() => undefined);
      setHover((previous) => (previous && previous.id === id ? null : previous));
    };
    const hoverListeners: Array<[string, (event: IElementEvent) => void]> = [
      ["node:pointerenter", enterElement("node")],
      ["node:pointermove", moveElement],
      ["node:pointerleave", leaveElement],
      ["edge:pointerenter", enterElement("edge")],
      ["edge:pointermove", moveElement],
      ["edge:pointerleave", leaveElement],
      ["combo:pointerenter", enterElement("combo")],
      ["combo:pointermove", moveElement],
      ["combo:pointerleave", leaveElement],
    ];
    for (const [eventName, handler] of hoverListeners) {
      instance.on(eventName, handler);
    }
    const handleNodeContextMenu = (event: IElementEvent) => {
      event.preventDefault?.();
      const id = event.target?.id;
      if (typeof id !== "string" || !id.includes("::")) return;
      const sep = id.indexOf("::");
      const networkId = id.slice(0, sep);
      const nodeId = id.slice(sep + 2);
      const client = event.client ?? { x: 0, y: 0 };
      setHover(null);
      setNodeCtx({ x: client.x, y: client.y, nodeId, networkId });
    };
    instance.on(GraphEvent.AFTER_TRANSFORM, syncZoom);
    instance.on(GraphEvent.AFTER_RENDER, syncZoom);
    instance.on("combo:click", handleComboClick);
    instance.on("node:contextmenu", handleNodeContextMenu);
    instance.on("node:dragend", handleDragEnd);
    instance.on("combo:dragend", handleDragEnd);
    setGraph(instance);
    return () => {
      graphRef.current = null;
      renderedRef.current = false;
      minimapActiveRef.current = false;
      readyRef.current = false;
      setGraph(null);
      setHover(null);
      setNodeCtx(null);
      instance.off(GraphEvent.AFTER_TRANSFORM, syncZoom);
      instance.off(GraphEvent.AFTER_RENDER, syncZoom);
      instance.off("combo:click", handleComboClick);
      instance.off("node:contextmenu", handleNodeContextMenu);
      instance.off("node:dragend", handleDragEnd);
      instance.off("combo:dragend", handleDragEnd);
      for (const [eventName, handler] of hoverListeners) {
        instance.off(eventName, handler);
      }
      instance.destroy();
    };
  }, []);

  const model = useMemo(
    () =>
      buildNetworkTopologyGraph(
        topology,
        locale,
        nodeNames,
        theme.palette,
        theme.fontScale,
        selfAvatar,
        peerMetrics,
      ),
    [topology, locale, nodeNames, theme, selfAvatar, peerMetrics],
  );
  const summary = model.summary;
  const lookups = useMemo(() => {
    const nodes = new Map<string, TopologyNode>();
    for (const node of topology.nodes ?? []) nodes.set(node.node_id, node);
    const connections = new Map<string, TopologyConnection>();
    for (const connection of topology.connections ?? []) {
      connections.set(connection.connection_id, connection);
    }
    const boundaries = new Map<
      string,
      { boundary: TopologyBoundary; index: number }
    >();
    (topology.boundaries ?? []).forEach((boundary, index) => {
      boundaries.set(boundary.network_id, { boundary, index });
    });
    return { nodes, connections, boundaries };
  }, [topology]);

  const renderCapabilityChips = (kinds: CapabilityKind[]) =>
    kinds.length === 0 ? (
      <>—</>
    ) : (
      <span className="topo-tooltip-chips">
        {kinds.map((kind) => (
          <span
            key={kind}
            className="topo-chip"
            style={{
              background: theme.palette.capability[kind].soft,
              color: theme.palette.capability[kind].solid,
            }}
          >
            {label(locale, `capability.${kind}`)}
          </span>
        ))}
      </span>
    );

  const renderTooltip = (): ReactNode => {
    if (!hover) return null;
    if (hover.kind === "combo") {
      const networkId = hover.id.startsWith("net:")
        ? hover.id.slice(4)
        : hover.id;
      const found = lookups.boundaries.get(networkId);
      if (!found) return null;
      const { boundary, index } = found;
      const colors = theme.palette.networkColors;
      const color =
        colors.length > 0
          ? colors[index % colors.length]
          : theme.palette.accent;
      const caps = (boundary.capabilities ?? []).filter(
        (kind): kind is CapabilityKind =>
          kind in theme.palette.capability,
      );
      const visibleMembers = (topology.nodes ?? []).filter((node) =>
        (node.networks ?? []).some(
          (entry) =>
            entry.network_id === networkId &&
            (node.is_self || entry.presence?.state === "online"),
        ),
      ).length;
      return (
        <>
          <div className="topo-tooltip-head">
            <i
              className="topo-tooltip-swatch"
              style={{ background: color }}
              aria-hidden="true"
            />
            <span className="topo-tooltip-title">{boundary.name}</span>
          </div>
          <dl className="topo-tooltip-rows">
            <dt>{label(locale, "topology.metric.nodes")}</dt>
            <dd>
              {visibleMembers} / {boundary.member_count}
            </dd>
            <dt>{label(locale, "topology.detail.role")}</dt>
            <dd>
              {boundary.viewer_role
                ? label(locale, `activity.role.${boundary.viewer_role}`)
                : "—"}
            </dd>
            <dt>{label(locale, "topology.detail.capabilities")}</dt>
            <dd>{renderCapabilityChips(caps)}</dd>
          </dl>
        </>
      );
    }
    if (hover.kind === "edge") {
      const connection = lookups.connections.get(instanceLocalId(hover.id));
      if (!connection) return null;
      const from = lookups.nodes.get(connection.from);
      const to = lookups.nodes.get(connection.to);
      const networkNames = (connection.networks ?? [])
        .map(
          (id) => lookups.boundaries.get(id)?.boundary.name ?? id,
        )
        .filter(Boolean);
      return (
        <>
          <div className="topo-tooltip-head">
            <i
              className={`topo-edge-dot ${connection.state}`}
              aria-hidden="true"
            />
            <span className="topo-tooltip-title">
              {shortNodeLabel(
                connection.from,
                from?.display_name,
                nodeNames,
                label(locale, "topology.node.unnamed"),
              )}{" "}
              →{" "}
              {shortNodeLabel(
                connection.to,
                to?.display_name,
                nodeNames,
                label(locale, "topology.node.unnamed"),
              )}
            </span>
          </div>
          {networkNames.length > 0 ? (
            <div className="topo-tooltip-sub">{networkNames.join(" / ")}</div>
          ) : null}
          <dl className="topo-tooltip-rows">
            <dt>{label(locale, "topology.detail.status")}</dt>
            <dd>
              <i
                className={`topo-edge-dot ${connection.state}`}
                aria-hidden="true"
              />
              {label(locale, `topology.connection.${connection.state}`)}
            </dd>
            {connection.path ? (
              <>
                <dt>{label(locale, "topology.connection.path")}</dt>
                <dd>
                  {connection.path === "relay"
                    ? label(locale, "topology.connection.relay")
                    : label(locale, "topology.connection.direct")}
                </dd>
              </>
            ) : null}
            {connection.relay_node_id ? (
              <>
                <dt>{label(locale, "topology.connection.relay_server")}</dt>
                <dd>
                  {shortNodeLabel(
                    connection.relay_node_id,
                    lookups.nodes.get(connection.relay_node_id)?.display_name,
                    nodeNames,
                    label(locale, "topology.node.unnamed"),
                  )}
                </dd>
              </>
            ) : null}
            <dt>{label(locale, "member_directory.observed_at")}</dt>
            <dd>
              {connection.observed_at_unix_ms
                ? formatObservedAt(locale, connection.observed_at_unix_ms)
                : "—"}
            </dd>
          </dl>
        </>
      );
    }
    const node = lookups.nodes.get(instanceLocalId(hover.id));
    if (!node) return null;
    const health: TopologyNodeHealth = node.health ?? "unknown";
    const entries = (node.networks ?? []).filter((entry) =>
      lookups.boundaries.has(entry.network_id),
    );
    const presence = entries.some(
      (entry) => entry.presence?.state === "online",
    )
      ? "online"
      : entries.some((entry) => entry.presence?.state === "offline")
        ? "offline"
        : "unknown";
    const role = entries.reduce(
      (best, entry) => {
        const rank = (value: string) =>
          value === "owner" ? 3 : value === "administrator" ? 2 : 1;
        return rank(entry.role) > rank(best) ? entry.role : best;
      },
      "member",
    );
    const status = entries.find((entry) => entry.status)?.status;
    const capabilitySet = new Set<CapabilityKind>();
    for (const entry of entries) {
      for (const kind of entry.capabilities ?? []) {
        if (kind in theme.palette.capability) capabilitySet.add(kind);
      }
    }
    for (const kind of node.capabilities ?? []) {
      if (kind in theme.palette.capability) capabilitySet.add(kind);
    }
    const caps = CAPABILITY_ORDER.filter((kind) => capabilitySet.has(kind));
    const networkNames = entries.map(
      (entry) =>
        `${lookups.boundaries.get(entry.network_id)?.boundary.name ?? entry.network_id}（${label(locale, `activity.role.${entry.role}`)}）`,
    );
    const relatedConnections = (topology.connections ?? []).filter(
      (connection) =>
        connection.from === node.node_id || connection.to === node.node_id,
    );
    const activeCount = relatedConnections.filter(
      (connection) => connection.state === "active",
    ).length;
    const addressKeys = node.node_id.startsWith("node_")
      ? [node.node_id, node.node_id.slice(5)]
      : [node.node_id, `node_${node.node_id}`];
    const addresses: string[] = [];
    for (const key of addressKeys) {
      for (const address of nodeAddresses?.get(key) ?? []) {
        if (!addresses.includes(address)) addresses.push(address);
      }
    }
    return (
      <>
        <div className="topo-tooltip-head">
          <i className={`topo-health-dot ${health}`} aria-hidden="true" />
          <span className="topo-tooltip-title">
            {shortNodeLabel(
              node.node_id,
              node.display_name,
              nodeNames,
              label(locale, "topology.node.unnamed"),
            )}
          </span>
          {node.is_self ? (
            <span
              className="topo-chip"
              style={{
                background: theme.palette.accentSoft,
                color: theme.palette.accent,
              }}
            >
              {label(locale, "topology.list.self")}
            </span>
          ) : null}
        </div>
        <dl className="topo-tooltip-rows">
          <dt>{label(locale, "topology.detail.address")}</dt>
          <dd>{addresses.length > 0 ? addresses.join(" / ") : "—"}</dd>
          <dt>{label(locale, "topology.detail.health")}</dt>
          <dd>
            <i className={`topo-health-dot ${health}`} aria-hidden="true" />
            {label(locale, `topology.health.${health}`)}
          </dd>
          <dt>{label(locale, "topology.detail.role")}</dt>
          <dd>{label(locale, `activity.role.${role}`)}</dd>
          <dt>{label(locale, "topology.detail.presence")}</dt>
          <dd>{label(locale, `member_directory.presence.${presence}`)}</dd>
          {status ? (
            <>
              <dt>{label(locale, "topology.detail.status")}</dt>
              <dd>{label(locale, `member_directory.status.${status}`)}</dd>
            </>
          ) : null}
          <dt>{label(locale, "topology.detail.capabilities")}</dt>
          <dd>{renderCapabilityChips(caps)}</dd>
          <dt>{label(locale, "topology.detail.networks")}</dt>
          <dd>{networkNames.length > 0 ? networkNames.join(" / ") : "—"}</dd>
          <dt>{label(locale, "topology.metric.connections")}</dt>
          <dd>
            {relatedConnections.length}
            {activeCount > 0
              ? ` · ${label(locale, "topology.connection.active")} ${activeCount}`
              : ""}
          </dd>
        </dl>
      </>
    );
  };

  const tooltip = hover ? renderTooltip() : null;

  useLayoutEffect(() => {
    const element = tooltipRef.current;
    if (!element) {
      setTooltipSize((previous) =>
        previous.width === 0 && previous.height === 0
          ? previous
          : { width: 0, height: 0 },
      );
      return;
    }
    const width = element.offsetWidth;
    const height = element.offsetHeight;
    setTooltipSize((previous) =>
      previous.width === width && previous.height === height
        ? previous
        : { width, height },
    );
  }, [hover?.kind, hover?.id, locale, topology, theme]);

  const tooltipPosition = useMemo(() => {
    if (!hover) return null;
    const margin = 10;
    const gap = 18;
    let left = hover.x + gap;
    if (left + tooltipSize.width > size.width - margin) {
      left = hover.x - gap - tooltipSize.width;
    }
    left = Math.max(
      margin,
      Math.min(left, Math.max(margin, size.width - tooltipSize.width - margin)),
    );
    let top = hover.y + gap;
    if (top + tooltipSize.height > size.height - margin) {
      top = hover.y - gap - tooltipSize.height;
    }
    top = Math.max(
      margin,
      Math.min(top, Math.max(margin, size.height - tooltipSize.height - margin)),
    );
    return { left, top };
  }, [hover, tooltipSize.width, tooltipSize.height, size.width, size.height]);

  const showMinimap =
    (model.data.nodes?.length ?? 0) > 8 &&
    size.width >= 640 &&
    size.height >= 520;

  useEffect(() => {
    if (!graph || graph.destroyed) return;
    let cancelled = false;
    const run = async () => {
      if (cancelled || graph.destroyed) return;
      const stateStyleKey = [
        theme.palette.accent,
        theme.palette.borderStrong,
        theme.palette.success,
        theme.palette.warning,
        theme.palette.text,
        theme.palette.textMuted,
      ].join("|");
      if (stateStyleRef.current !== stateStyleKey) {
        stateStyleRef.current = stateStyleKey;
        graph.setOptions({
          node: {
            type: "network-member",
            state: {
              hover: {
                dotStroke: theme.palette.accent,
                dotLineWidth: 2.4,
                nameFill: theme.palette.text,
              },
            },
          },
          combo: {
            type: "network-group",
            state: {
              active: {
                boxLineWidth: 2.4,
                boxFillOpacity: 0.1,
              },
              hover: {
                boxLineWidth: 2.8,
                boxFillOpacity: 0.09,
              },
            },
          },
          edge: {
            type: "line",
            state: {
              hover: {
                stroke: theme.palette.accent,
                lineWidth: 2,
                strokeOpacity: 1,
                lineDash: [],
              },
            },
          },
        });
      }
      if (minimapActiveRef.current !== showMinimap) {
        minimapActiveRef.current = showMinimap;
        graph.setPlugins(showMinimap ? [MINIMAP_OPTIONS] : []);
      }
      const positions = positionsRef.current;
      const positionedNodes = (model.data.nodes ?? []).map((node) => {
        const saved = positions.get(String(node.id));
        if (!saved) return node;
        return {
          ...node,
          style: { ...(node.style as object), x: saved.x, y: saved.y },
        };
      });
      graph.setData({
        nodes: positionedNodes,
        combos: model.data.combos,
        edges: model.data.edges,
      });
      if (!renderedRef.current) {
        renderedRef.current = true;
        await graph.render();
      } else {
        await graph.draw();
      }
      if (cancelled || graph.destroyed) return;
      for (const boundary of topology.boundaries ?? []) {
        const comboId = `net:${boundary.network_id}`;
        const states: string[] = [];
        if (boundary.network_id === activeRef.current) states.push("active");
        const hovered = hoverRef.current;
        if (hovered?.id === comboId) states.push("hover");
        await graph.setElementState(comboId, states).catch(() => undefined);
      }
      const hovered = hoverRef.current;
      if (hovered) {
        const stillExists =
          hovered.kind === "combo"
            ? (model.data.combos ?? []).some((combo) => combo.id === hovered.id)
            : hovered.kind === "node"
              ? (model.data.nodes ?? []).some((node) => node.id === hovered.id)
              : (model.data.edges ?? []).some((edge) => edge.id === hovered.id);
        if (stillExists) {
          const states: string[] = ["hover"];
          if (
            hovered.kind === "combo" &&
            hovered.id.slice(4) === activeRef.current
          ) {
            states.unshift("active");
          }
          await graph
            .setElementState(hovered.id, states)
            .catch(() => undefined);
        } else {
          setHover(null);
        }
      }
      readyRef.current = true;
      graph.setOptions({
        padding: topologyGraphPadding(showMinimap),
      });
      const container = containerRef.current;
      if (container) {
        const rect = container.getBoundingClientRect();
        const nextWidth = Math.round(rect.width);
        const nextHeight = Math.round(rect.height);
        const [currentWidth, currentHeight] = graph.getSize();
        if (
          nextWidth > 0 &&
          nextHeight > 0 &&
          (currentWidth !== nextWidth || currentHeight !== nextHeight)
        ) {
          graph.resize(nextWidth, nextHeight);
        }
      }
      if (fitRequestedRef.current) {
        fitRequestedRef.current = false;
        await fitNetworkGraph(graph);
      }
      if (cancelled || graph.destroyed) return;
      setZoom(graph.getZoom());
    };
    void run();
    return () => {
      cancelled = true;
    };
  }, [graph, model, showMinimap, theme, topology.boundaries, layoutEpoch]);

  useEffect(() => {
    if (
      !graph ||
      graph.destroyed ||
      !readyRef.current ||
      size.width <= 0 ||
      size.height <= 0
    )
      return;
    let cancelled = false;
    const [currentWidth, currentHeight] = graph.getSize();
    if (currentWidth !== size.width || currentHeight !== size.height) {
      graph.resize(size.width, size.height);
    }
    graph.setOptions({ padding: topologyGraphPadding(showMinimap) });
    void fitNetworkGraph(graph).then(() => {
      if (!cancelled && !graph.destroyed) setZoom(graph.getZoom());
    });
    return () => {
      cancelled = true;
    };
  }, [graph, size.width, size.height, showMinimap]);

  // 60fps real-time dynamic traffic particle & online pulse overlay synced to G6 viewport
  useEffect(() => {
    const fxCanvas = fxCanvasRef.current;
    if (!fxCanvas || !graph || graph.destroyed) return;
    let rafId = 0;
    const edges = (model.data.edges ?? []) as Array<{
      id?: string;
      source?: string;
      target?: string;
      style?: {
        flowActive?: boolean;
        flowColor?: string;
        flowDuration?: number;
        curveOffset?: number;
      };
      data?: { path?: string };
    }>;
    const nodes = (model.data.nodes ?? []) as Array<{
      id?: string;
      style?: { online?: boolean; pulseColor?: string; ringRadius?: number };
    }>;

    const draw = (now: number) => {
      rafId = window.requestAnimationFrame(draw);
      if (graph.destroyed || !readyRef.current) return;
      const dpr = window.devicePixelRatio || 1;
      const w = size.width;
      const h = size.height;
      if (w <= 0 || h <= 0) return;
      if (fxCanvas.width !== Math.round(w * dpr) || fxCanvas.height !== Math.round(h * dpr)) {
        fxCanvas.width = Math.round(w * dpr);
        fxCanvas.height = Math.round(h * dpr);
      }
      const ctx = fxCanvas.getContext("2d");
      if (!ctx) return;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      const zoomNow = graph.getZoom() || 1;

      // 1. Subtle breathing radar ripple on online nodes
      for (const node of nodes) {
        if (!node.id || !node.style?.online) continue;
        let pos: ArrayLike<number>;
        try {
          pos = graph.getElementPosition(node.id);
        } catch {
          continue;
        }
        const [vx, vy] = graph.getViewportByCanvas([pos[0], pos[1]]);
        if (vx < -60 || vy < -60 || vx > w + 60 || vy > h + 60) continue;
        const phase = ((now % 2600) / 2600);
        const baseR = (node.style.ringRadius ?? 18) * zoomNow;
        const r = baseR + 2 + phase * 16 * zoomNow;
        const alpha = (1 - phase) * 0.42;
        ctx.save();
        ctx.beginPath();
        ctx.arc(vx, vy, r, 0, Math.PI * 2);
        ctx.strokeStyle = node.style.pulseColor || "#72c492";
        ctx.globalAlpha = alpha;
        ctx.lineWidth = Math.max(1, 1.8 * zoomNow);
        ctx.stroke();
        ctx.restore();
      }

      // 2. Glowing traveling comet particles along every active connection curve
      for (let ei = 0; ei < edges.length; ei++) {
        const edge = edges[ei];
        if (!edge.source || !edge.target || !edge.style?.flowActive) continue;
        let p1: ArrayLike<number>;
        let p2: ArrayLike<number>;
        try {
          p1 = graph.getElementPosition(edge.source);
          p2 = graph.getElementPosition(edge.target);
        } catch {
          continue;
        }
        const [x1, y1] = graph.getViewportByCanvas([p1[0], p1[1]]);
        const [x2, y2] = graph.getViewportByCanvas([p2[0], p2[1]]);
        const dx = x2 - x1;
        const dy = y2 - y1;
        const dist = Math.hypot(dx, dy);
        if (dist < 10) continue;

        const offset = (edge.style.curveOffset ?? 18) * zoomNow;
        const mx = (x1 + x2) / 2;
        const my = (y1 + y2) / 2;
        const nx = -dy / dist;
        const ny = dx / dist;
        const cx = mx + nx * offset;
        const cy = my + ny * offset;

        const color = edge.style.flowColor || "#72c492";
        const period = Math.max(900, (edge.style.flowDuration ?? 1100) * 1.6);
        const isMesh = edge.data?.path === "mesh";
        const relayed = edge.data?.path === "relay";
        // Bidirectional particles: half move source -> target, half move target -> source
        const pairs = isMesh ? 1 : relayed ? 1 : 2;
        const headRadius = isMesh ? 2.1 : 3.0;
        const baseAlpha = isMesh ? 0.55 : 0.92;

        const evalQuad = (t: number): [number, number] => {
          const u = 1 - t;
          return [
            u * u * x1 + 2 * u * t * cx + t * t * x2,
            u * u * y1 + 2 * u * t * cy + t * t * y2,
          ];
        };

        for (let k = 0; k < pairs * 2; k++) {
          const forward = k % 2 === 0;
          const phase = ((now / period) + Math.floor(k / 2) / pairs + (forward ? 0 : 0.5) + ei * 0.17) % 1;
          const t = forward ? phase : 1 - phase;
          const dir = forward ? -1 : 1;
          // Draw comet tail trailing behind travel direction
          for (let step = 3; step >= 1; step--) {
            const tt = Math.max(0, Math.min(1, t + dir * step * 0.02));
            const [tx, ty] = evalQuad(tt);
            ctx.save();
            ctx.beginPath();
            ctx.arc(tx, ty, Math.max(1.0, (headRadius - step * 0.45) * zoomNow), 0, Math.PI * 2);
            ctx.fillStyle = color;
            ctx.globalAlpha = (baseAlpha * 0.55) - step * 0.11;
            ctx.fill();
            ctx.restore();
          }
          // Draw glowing head orb
          const [px, py] = evalQuad(t);
          ctx.save();
          ctx.shadowBlur = (isMesh ? 5 : 9) * zoomNow;
          ctx.shadowColor = color;
          ctx.beginPath();
          ctx.arc(px, py, Math.max(1.6, headRadius * zoomNow), 0, Math.PI * 2);
          ctx.fillStyle = color;
          ctx.globalAlpha = baseAlpha;
          ctx.fill();
          ctx.restore();
        }
      }
    };

    rafId = window.requestAnimationFrame(draw);
    return () => window.cancelAnimationFrame(rafId);
  }, [graph, model, size.width, size.height]);

  const zoomOut = () => {
    const instance = graphRef.current;
    if (!instance || !readyRef.current) return;
    void instance
      .zoomBy(0.8, { duration: 120 })
      .then(() => setZoom(instance.getZoom()));
  };
  const zoomIn = () => {
    const instance = graphRef.current;
    if (!instance || !readyRef.current) return;
    void instance
      .zoomBy(1.25, { duration: 120 })
      .then(() => setZoom(instance.getZoom()));
  };
  const resetView = () => {
    const instance = graphRef.current;
    if (!instance || !readyRef.current) return;
    positionsRef.current.clear();
    fitRequestedRef.current = true;
    setLayoutEpoch((value) => value + 1);
  };

  const handleContainerContextMenu = (event: React.MouseEvent<HTMLDivElement>) => {
    const instance = graphRef.current;
    const container = containerRef.current;
    if (!instance || instance.destroyed || !container) return;
    const rect = container.getBoundingClientRect();
    const clickX = event.clientX - rect.left;
    const clickY = event.clientY - rect.top;
    const zoomNow = instance.getZoom() || 1;
    const hitRadius = 32 * zoomNow + 10;

    let hitId: string | null =
      hoverRef.current?.kind === "node" ? hoverRef.current.id : null;
    if (!hitId) {
      let bestDist = Infinity;
      for (const node of model.data.nodes ?? []) {
        const id = typeof node.id === "string" ? node.id : "";
        if (!id || !id.includes("::")) continue;
        try {
          const pos = instance.getElementPosition(id);
          const [vx, vy] = instance.getViewportByCanvas([pos[0], pos[1]]);
          const dist = Math.hypot(vx - clickX, vy - clickY);
          if (dist <= hitRadius && dist < bestDist) {
            bestDist = dist;
            hitId = id;
          }
        } catch {
          // Ignore unmounted node
        }
      }
    }
    if (!hitId || !hitId.includes("::")) return;
    event.preventDefault();
    event.stopPropagation();
    const sep = hitId.indexOf("::");
    setHover(null);
    setNodeCtx({
      x: event.clientX,
      y: event.clientY,
      networkId: hitId.slice(0, sep),
      nodeId: hitId.slice(sep + 2),
    });
  };

  return (
    <div
      ref={containerRef}
      className="network-topology-flow"
      role="group"
      aria-label={label(locale, "page.network_topology")}
      onContextMenu={handleContainerContextMenu}
    >
      <div ref={canvasRef} className="network-topology-canvas" />
      <canvas
        ref={fxCanvasRef}
        aria-hidden="true"
        style={{
          position: "absolute",
          inset: 0,
          width: "100%",
          height: "100%",
          pointerEvents: "none",
          zIndex: 2,
        }}
      />
      <TopologyToolbar
        locale={locale}
        zoom={zoom}
        onZoomOut={zoomOut}
        onZoomIn={zoomIn}
        onReset={resetView}
      />
      <div className="topo-overlay-bottom">
        {zoom > 0 && zoom < 0.55 ? (
          <p className="topo-canvas-hint" role="note">
            {label(locale, "topology.canvas.hint")}
          </p>
        ) : null}
        <TopologyLegend locale={locale} palette={theme.palette} />
        <TopologyStatus locale={locale} summary={summary} />
      </div>
      {tooltip && tooltipPosition ? (
        <div
          ref={tooltipRef}
          className="topo-tooltip"
          role="tooltip"
          style={{ left: tooltipPosition.left, top: tooltipPosition.top }}
        >
          {tooltip}
        </div>
      ) : null}
      {ctxNotice ? (
        <div className="topo-ctx-toast" role="status">
          {ctxNotice}
        </div>
      ) : null}
      {nodeCtx &&
        typeof document !== "undefined" &&
        (() => {
          const targetNode = lookups.nodes.get(nodeCtx.nodeId);
          const boundaryEntry = lookups.boundaries.get(nodeCtx.networkId);
          const boundary = boundaryEntry?.boundary;
          if (!targetNode || !boundary) return null;
          const isZh = locale.startsWith("zh");
          const viewerRole = boundary.viewer_role ?? "member";
          const canAdmin = viewerRole === "owner" || viewerRole === "administrator";
          const targetEntry = (targetNode.networks ?? []).find((e) => e.network_id === nodeCtx.networkId);
          const targetRole = targetEntry?.role ?? "member";
          const targetName = shortNodeLabel(
            targetNode.node_id,
            targetNode.display_name,
            nodeNames,
            label(locale, "topology.node.unnamed"),
          );
          const addrKeys = targetNode.node_id.startsWith("node_")
            ? [targetNode.node_id, targetNode.node_id.slice(5)]
            : [targetNode.node_id, `node_${targetNode.node_id}`];
          const addrs: string[] = [];
          for (const k of addrKeys) {
            for (const a of nodeAddresses?.get(k) ?? []) {
              if (!addrs.includes(a)) addrs.push(a);
            }
          }
          const runAdminCmd = async (
            command: NodeCommand,
            okMsg: string,
          ) => {
            setNodeCtx(null);
            try {
              const response = await sendCommand({
                schema_version: NODE_CONTRACT_SCHEMA_VERSION,
                idempotency_key: newIdempotencyKey(),
                request: {
                  request_id: nextRequestId(),
                  command,
                },
              });
              const outcome = response.result?.outcome;
              if (outcome?.status === "rejected") {
                setCtxNotice(problemTextWithRecovery(outcome.data, locale));
              } else {
                setCtxNotice(okMsg);
                await queryClient.invalidateQueries({ queryKey: ["node-snapshot"] });
              }
            } catch (err) {
              setCtxNotice(err instanceof Error ? err.message : (isZh ? "操作失败" : "Action failed"));
            }
            window.setTimeout(() => setCtxNotice(null), 3500);
          };
          return createPortal(
            <div
              className="topo-ctx-menu"
              style={{
                left: Math.min(nodeCtx.x, window.innerWidth - 220),
                top: Math.min(nodeCtx.y, window.innerHeight - 300),
              }}
              onPointerDown={(e) => e.stopPropagation()}
            >
              <div className="topo-ctx-head">{targetName}</div>
              {addrs.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setNodeCtx(null);
                    void writeClipboardText(addrs[0])
                      .then(() => {
                        setCtxNotice(isZh ? `已复制地址 ${addrs[0]}` : `Copied ${addrs[0]}`);
                        window.setTimeout(() => setCtxNotice(null), 2500);
                      })
                      .catch(() => {
                        setCtxNotice(isZh ? "复制地址失败" : "Failed to copy address");
                        window.setTimeout(() => setCtxNotice(null), 2500);
                      });
                  }}
                >
                  <Copy size={14} />
                  <span>{isZh ? `复制 IP (${addrs[0]})` : `Copy IP (${addrs[0]})`}</span>
                </button>
              )}
              {!targetNode.is_self &&
                (targetNode.capabilities?.includes("exit") ||
                  targetEntry?.capabilities?.includes("exit")) && (
                <button
                  type="button"
                  onClick={() => {
                    const liveSnapshot =
                      queryClient.getQueryData<NodeSnapshot>(["node-snapshot"]);
                    const netCfg = liveSnapshot?.configuration?.networks?.find(
                      (cfg) => cfg.network_name === boundary.name,
                    );
                    const preservedMode =
                      netCfg?.routing_mode === "global_proxy"
                        ? "global_proxy"
                        : "bypass_mainland";
                    const normalizedExit = targetNode.node_id.startsWith("node_")
                      ? targetNode.node_id.slice(5)
                      : targetNode.node_id;
                    void runAdminCmd(
                      {
                        command: "update_routing",
                        payload: {
                          network_name: boundary.name,
                          mode: preservedMode,
                          exit_node: normalizedExit,
                          is_exit_node: netCfg?.exit_node_enabled ?? false,
                          ...(netCfg?.direct_cidrs
                            ? { direct_cidrs: netCfg.direct_cidrs }
                            : {}),
                          ...(netCfg?.proxy_cidrs
                            ? { proxy_cidrs: netCfg.proxy_cidrs }
                            : {}),
                        },
                      },
                      isZh ? `已切换上网出口为 ${targetName}` : `Switched exit node to ${targetName}`,
                    );
                  }}
                >
                  <Wifi size={14} />
                  <span>{isZh ? "设为上网出口节点" : "Use as exit node"}</span>
                </button>
              )}
              {canAdmin && !targetNode.is_self && (
                <>
                  <div className="topo-ctx-sep" />
                  {targetRole !== "owner" && (
                    <button
                      type="button"
                      onClick={() =>
                        void runAdminCmd(
                          {
                            command: "change_member_lifecycle",
                            payload: {
                              network_id: boundary.network_id,
                              target_node_id: targetNode.node_id,
                              action: targetRole === "administrator" ? "demote_admin" : "promote_admin",
                              role: targetRole === "administrator" ? "member" : "administrator",
                              expected_revision: 0,
                            },
                          },
                          targetRole === "administrator"
                            ? (isZh ? `已取消 ${targetName} 的管理员身份` : `Revoked admin role from ${targetName}`)
                            : (isZh ? `已将 ${targetName} 设为管理员` : `Promoted ${targetName} to Admin`),
                        )
                      }
                    >
                      <Shield size={14} />
                      <span>
                        {targetRole === "administrator"
                          ? (isZh ? "取消管理员身份" : "Revoke admin role")
                          : (isZh ? "设为管理员" : "Set as admin")}
                      </span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="is-danger"
                    onClick={() =>
                      void runAdminCmd(
                        {
                          command: "change_member_lifecycle",
                          payload: {
                            network_id: boundary.network_id,
                            target_node_id: targetNode.node_id,
                            action: "remove",
                            role: "member",
                            expected_revision: 0,
                          },
                        },
                        isZh ? `已将 ${targetName} 踢出网络` : `Removed ${targetName}`,
                      )
                    }
                  >
                    <UserMinus size={14} />
                    <span>{isZh ? "踢出当前网络" : "Kick from network"}</span>
                  </button>
                  <button
                    type="button"
                    className="is-danger"
                    onClick={() =>
                      void runAdminCmd(
                        {
                          command: "ban_client",
                          payload: {
                            network_name: boundary.name,
                            client_id: targetNode.node_id.replace(/^node_/, ""),
                          },
                        },
                        isZh ? `已封禁节点 ${targetName}` : `Banned ${targetName}`,
                      )
                    }
                  >
                    <Ban size={14} />
                    <span>{isZh ? "封禁节点" : "Ban node"}</span>
                  </button>
                </>
              )}
            </div>,
            document.body,
          );
        })()}
    </div>
  );
}

export function NetworkTopologyFlow({
  topology,
  locale,
  nodeNames,
  nodeAddresses,
  onOpenNetwork,
  activeNetworkId,
  selfAvatar,
  peerMetrics,
}: {
  topology: TopologySnapshot | null;
  locale: Locale;
  nodeNames?: ReadonlyMap<string, string>;
  nodeAddresses?: ReadonlyMap<string, string[]>;
  onOpenNetwork?: (networkId: string) => void;
  activeNetworkId?: string | null;
  selfAvatar?: string | null;
  peerMetrics?: ReadonlyMap<string, TopologyPeerMetric>;
}) {
  const hasBoundaries = (topology?.boundaries?.length ?? 0) > 0;
  if (!topology || !hasBoundaries) {
    return (
      <div className="network-topology-empty">
        {label(locale, "empty.topology")}
      </div>
    );
  }
  return (
    <NetworkTopologyCanvas
      topology={topology}
      locale={locale}
      nodeNames={nodeNames}
      nodeAddresses={nodeAddresses}
      onOpenNetwork={onOpenNetwork}
      activeNetworkId={activeNetworkId}
      selfAvatar={selfAvatar}
      peerMetrics={peerMetrics}
    />
  );
}
