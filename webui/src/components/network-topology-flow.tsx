import { useEffect, useMemo, useRef, useState } from "react";
import { Graph, GraphEvent, type IElementEvent } from "@antv/g6";
import { LocateFixed, Minus, Plus } from "lucide-react";
import { label } from "../contract/invariants";
import { tr } from "../i18n";
import type { TopologySnapshot } from "../../../contracts/typescript/node-contract-v1";
import {
  buildNetworkTopologyGraph,
  networkTopologyLayoutForWidth,
  type NetworkTopologyPalette,
  type NetworkTopologySummary,
} from "../network-topology-model";
import "./network-topology-elements";

const MIN_ZOOM = 0.12;
const MAX_ZOOM = 2;
const MAX_FIT_ZOOM = 1.25;
const GRAPH_PADDING = 16;

const DARK_FALLBACK: NetworkTopologyPalette = {
  surface: "#292724",
  borderSoft: "#302e2b",
  borderStrong: "#625b53",
  text: "#e8e3dc",
  textMuted: "#a59e92",
  textFaint: "#9a9388",
  accent: "#72c492",
  accentSoft: "#283c30",
  success: "#72c492",
  warning: "#e0b671",
  danger: "#ea9290",
  backgroundSoft: "#272624",
  fontFamily:
    '"Inter", "SF Pro Text", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", sans-serif',
};

const LIGHT_FALLBACK: NetworkTopologyPalette = {
  surface: "#faf7f1",
  borderSoft: "rgba(31, 28, 23, 0.071)",
  borderStrong: "rgba(31, 28, 23, 0.278)",
  text: "#1f1c17",
  textMuted: "#6f6555",
  textFaint: "#72695d",
  accent: "#2c6043",
  accentSoft: "#e2ebe1",
  success: "#2c6043",
  warning: "#8a6a1f",
  danger: "#8e2f22",
  backgroundSoft: "#efebe4",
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
    right: "12px",
    bottom: "10px",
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
    borderSoft: read("--border-soft", fallback.borderSoft),
    borderStrong: read("--border-strong", fallback.borderStrong),
    text: read("--text", fallback.text),
    textMuted: read("--text-muted", fallback.textMuted),
    textFaint: read("--text-faint", fallback.textFaint),
    accent: read("--accent", fallback.accent),
    accentSoft: read("--accent-soft", fallback.accentSoft),
    success: read("--success", fallback.success),
    warning: read("--warning", fallback.warning),
    danger: read("--danger", fallback.danger),
    backgroundSoft: read("--bg-soft", fallback.backgroundSoft),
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

function NetworkTopologyCanvas({
  topology,
  locale,
  nodeNames,
  onOpenNetwork,
}: {
  topology: TopologySnapshot;
  locale: Locale;
  nodeNames?: ReadonlyMap<string, string>;
  onOpenNetwork?: (networkId: string) => void;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const graphRef = useRef<Graph | null>(null);
  const onOpenRef = useRef(onOpenNetwork);
  const minimapActiveRef = useRef(false);
  const renderedRef = useRef(false);
  const readyRef = useRef(false);
  const [graph, setGraph] = useState<Graph | null>(null);
  const [size, setSize] = useState({ width: 0, height: 0 });
  const [zoom, setZoom] = useState(1);
  const [theme, setTheme] = useState(() => readNetworkTopologyTheme());
  const compact =
    size.width > 0 && size.width < 640 && (topology.nodes?.length ?? 0) > 8;

  useEffect(() => {
    onOpenRef.current = onOpenNetwork;
  }, [onOpenNetwork]);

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
    const instance = new Graph({
      container,
      width: Math.max(container.clientWidth, 1),
      height: Math.max(container.clientHeight, 1),
      animation: false,
      zoomRange: [MIN_ZOOM, MAX_ZOOM],
      padding: GRAPH_PADDING,
      behaviors: ["drag-canvas", "zoom-canvas"],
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
    instance.on(GraphEvent.AFTER_TRANSFORM, syncZoom);
    instance.on(GraphEvent.AFTER_RENDER, syncZoom);
    instance.on("combo:click", handleComboClick);
    setGraph(instance);
    return () => {
      graphRef.current = null;
      renderedRef.current = false;
      minimapActiveRef.current = false;
      readyRef.current = false;
      setGraph(null);
      instance.off(GraphEvent.AFTER_TRANSFORM, syncZoom);
      instance.off(GraphEvent.AFTER_RENDER, syncZoom);
      instance.off("combo:click", handleComboClick);
      instance.destroy();
    };
  }, [compact]);

  const layout = networkTopologyLayoutForWidth(size.width, size.height);
  const model = useMemo(
    () =>
      buildNetworkTopologyGraph(
        topology,
        locale,
        nodeNames,
        layout,
        theme.palette,
        theme.fontScale,
      ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [
      topology,
      locale,
      nodeNames,
      layout.maxColumns,
      layout.wrapWidth,
      layout.viewWidth,
      layout.viewHeight,
      theme,
    ],
  );
  const summary = model.summary;
  const showMinimap =
    (model.data.nodes?.length ?? 0) > 8 &&
    size.width >= 640 &&
    size.height >= 520;

  useEffect(() => {
    if (!graph || graph.destroyed) return;
    let cancelled = false;
    const run = async () => {
      if (cancelled || graph.destroyed) return;
      if (minimapActiveRef.current !== showMinimap) {
        minimapActiveRef.current = showMinimap;
        graph.setPlugins(showMinimap ? [MINIMAP_OPTIONS] : []);
      }
      graph.setData(model.data);
      if (!renderedRef.current) {
        renderedRef.current = true;
        await graph.render();
      } else {
        await graph.draw();
      }
      if (cancelled || graph.destroyed) return;
      readyRef.current = true;
      graph.setOptions({
        padding: showMinimap ? [16, 16, 92, 16] : 16,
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
      await fitNetworkGraph(graph);
      if (cancelled || graph.destroyed) return;
      setZoom(graph.getZoom());
    };
    void run();
    return () => {
      cancelled = true;
    };
  }, [graph, model, showMinimap]);

  useEffect(() => {
    if (
      !graph ||
      graph.destroyed ||
      !readyRef.current ||
      size.width <= 0 ||
      size.height <= 0
    )
      return;
    const [currentWidth, currentHeight] = graph.getSize();
    if (currentWidth === size.width && currentHeight === size.height) return;
    graph.resize(size.width, size.height);
    let cancelled = false;
    const run = async () => {
      await fitNetworkGraph(graph);
      if (cancelled || graph.destroyed) return;
      setZoom(graph.getZoom());
    };
    void run();
    return () => {
      cancelled = true;
    };
  }, [graph, size.width, size.height]);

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
    void fitNetworkGraph(instance).then(() => setZoom(instance.getZoom()));
  };


  return (
    <div
      ref={containerRef}
      className="network-topology-flow"
      role="group"
      aria-label={label(locale, "page.network_topology")}
    >
      {compact ? (
        <NetworkTopologyCompactList
          topology={topology}
          locale={locale}
          nodeNames={nodeNames}
          onOpenNetwork={onOpenNetwork}
        />
      ) : (
        <>
          <div ref={canvasRef} className="network-topology-canvas" />
          <TopologyToolbar
            locale={locale}
            zoom={zoom}
            onZoomOut={zoomOut}
            onZoomIn={zoomIn}
            onReset={resetView}
          />
          {zoom > 0 && zoom < 0.55 ? (
            <p className="topo-canvas-hint" role="note">
              {label(locale, "topology.canvas.hint")}
            </p>
          ) : null}
          <TopologyStatus locale={locale} summary={summary} />
        </>
      )}
    </div>
  );
}

function shortNodeLabel(
  nodeId: string,
  displayName: string | null | undefined,
  nodeNames: ReadonlyMap<string, string> | undefined,
): string {
  const direct = displayName?.trim();
  if (direct) return direct;
  const mapped = nodeNames?.get(nodeId)?.trim();
  if (mapped) return mapped;
  const body = nodeId.startsWith("node_") ? nodeId.slice(5) : nodeId;
  return `node_${body.slice(0, 8)}…`;
}

function NetworkTopologyCompactList({
  topology,
  locale,
  nodeNames,
  onOpenNetwork,
}: {
  topology: TopologySnapshot;
  locale: Locale;
  nodeNames?: ReadonlyMap<string, string>;
  onOpenNetwork?: (networkId: string) => void;
}) {
  const nodes = topology.nodes ?? [];
  return (
    <div className="network-topology-list">
      {(topology.boundaries ?? []).map((boundary) => {
        const members = nodes.flatMap((node) => {
          const entry = node.networks?.find(
            (candidate) => candidate.network_id === boundary.network_id,
          );
          return entry ? [{ node, entry }] : [];
        });
        return (
          <section className="topo-list-network" key={boundary.network_id}>
            <button
              type="button"
              className="topo-list-network-head"
              onClick={() => onOpenNetwork?.(boundary.network_id)}
            >
              <span className="topo-list-network-name">{boundary.name}</span>
              <span className="topo-list-network-count">
                {boundary.visible_member_count ?? members.length}{" "}
                {label(locale, "topology.metric.nodes")}
              </span>
            </button>
            <ul className="topo-list-members">
              {members.map(({ node, entry }) => (
                <li key={`${node.node_id}:${boundary.network_id}`}>
                  <i
                    className={`topo-health-dot ${entry.health ?? node.health ?? "unknown"}`}
                    aria-hidden="true"
                  />
                  <span className="topo-list-member-name">
                    {shortNodeLabel(node.node_id, node.display_name, nodeNames)}
                    {node.is_self
                      ? ` · ${label(locale, "topology.list.self")}`
                      : ""}
                  </span>
                  <span className="topo-list-member-meta">
                    {label(locale, `join_request.role.${entry.role}`)} ·{" "}
                    {label(
                      locale,
                      `member_directory.presence.${entry.presence?.state ?? "unknown"}`,
                    )}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

export function NetworkTopologyFlow({
  topology,
  locale,
  nodeNames,
  onOpenNetwork,
}: {
  topology: TopologySnapshot | null;
  locale: Locale;
  nodeNames?: ReadonlyMap<string, string>;
  onOpenNetwork?: (networkId: string) => void;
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
      onOpenNetwork={onOpenNetwork}
    />
  );
}
