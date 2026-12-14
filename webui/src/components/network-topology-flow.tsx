import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Background,
  BackgroundVariant,
  MiniMap,
  Panel,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  useViewport,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { LocateFixed, Minus, Plus } from "lucide-react";
import { label } from "../contract/invariants";
import { tr } from "../i18n";
import type { TopologySnapshot } from "../../../contracts/typescript/node-contract-v1";
import {
  buildNetworkTopologyFlow,
  networkTopologyLayoutForWidth,
  type NetworkGroupNodeData,
  type NetworkTopologySummary,
} from "../network-topology-model";
import { networkTopologyNodeTypes } from "./network-topology-nodes";

const FIT_VIEW_OPTIONS = { padding: 0.16, maxZoom: 1.25 };

function useElementWidth<T extends HTMLElement>() {
  const [element, setElement] = useState<T | null>(null);
  const [width, setWidth] = useState(0);

  useEffect(() => {
    if (!element) return;
    const update = () =>
      setWidth(Math.round(element.getBoundingClientRect().width));
    update();
    const observer = new ResizeObserver(update);
    observer.observe(element);
    return () => observer.disconnect();
  }, [element]);

  return [setElement, width] as const;
}

function TopologyToolbar({ locale }: { locale: Locale }) {
  const { zoomIn, zoomOut, fitView } = useReactFlow();
  const { zoom } = useViewport();
  const percent = Math.round(zoom * 100);
  const zoomInLabel = label(locale, "topology.zoom.in");
  const zoomOutLabel = label(locale, "topology.zoom.out");
  const resetLabel = label(locale, "topology.zoom.reset");
  return (
    <Panel position="top-right" className="topo-toolbar">
      <button
        type="button"
        className="topo-tool-button"
        aria-label={zoomOutLabel}
        title={zoomOutLabel}
        onClick={() => void zoomOut({ duration: 120 })}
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
        onClick={() => void zoomIn({ duration: 120 })}
      >
        <Plus size={15} aria-hidden="true" />
      </button>
      <span className="topo-toolbar-divider" aria-hidden="true" />
      <button
        type="button"
        className="topo-tool-button"
        aria-label={resetLabel}
        title={resetLabel}
        onClick={() => void fitView({ ...FIT_VIEW_OPTIONS, duration: 160 })}
      >
        <LocateFixed size={15} aria-hidden="true" />
      </button>
    </Panel>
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
    <Panel position="bottom-left" className="topo-status">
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
    </Panel>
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
  const [containerRef, width] = useElementWidth<HTMLDivElement>();
  const { fitView } = useReactFlow();
  const layout = networkTopologyLayoutForWidth(width);
  const model = useMemo(
    () =>
      buildNetworkTopologyFlow(
        topology,
        locale,
        nodeNames,
        layout,
        onOpenNetwork,
      ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [topology, locale, nodeNames, layout.maxColumns, layout.wrapWidth, onOpenNetwork],
  );
  const layoutKey = `${layout.maxColumns}:${layout.wrapWidth}:${model.nodes.length}`;
  const fit = useCallback(() => {
    void fitView(FIT_VIEW_OPTIONS);
  }, [fitView]);

  useEffect(() => {
    if (width <= 0) return;
    const frame = requestAnimationFrame(fit);
    const timer = window.setTimeout(fit, 140);
    return () => {
      cancelAnimationFrame(frame);
      window.clearTimeout(timer);
    };
  }, [fit, layoutKey, width]);

  const showMinimap = model.nodes.length > 8;

  return (
    <div ref={containerRef} className="network-topology-flow">
      <ReactFlow
        nodes={model.nodes}
        edges={model.edges}
        nodeTypes={networkTopologyNodeTypes}
        fitView
        fitViewOptions={FIT_VIEW_OPTIONS}
        minZoom={0.2}
        maxZoom={2}
        onlyRenderVisibleElements={model.nodes.length > 24}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        proOptions={{ hideAttribution: true }}
        aria-label={label(locale, "page.network_topology")}
        onInit={() => {
          window.setTimeout(fit, 60);
        }}
        onNodeClick={(_, node) => {
          if (node.type !== "group") return;
          const data = node.data as NetworkGroupNodeData;
          data.onOpen?.();
        }}
      >
        <Background variant={BackgroundVariant.Dots} gap={20} size={1} />
        <TopologyToolbar locale={locale} />
        <TopologyStatus locale={locale} summary={model.summary} />
        {showMinimap ? (
          <MiniMap
            pannable
            zoomable
            position="bottom-right"
            className="network-topology-minimap"
            style={{ width: 132, height: 88 }}
          />
        ) : null}
      </ReactFlow>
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
    <ReactFlowProvider>
      <NetworkTopologyCanvas
        topology={topology}
        locale={locale}
        nodeNames={nodeNames}
        onOpenNetwork={onOpenNetwork}
      />
    </ReactFlowProvider>
  );
}
