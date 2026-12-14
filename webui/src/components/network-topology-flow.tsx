import { useMemo } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { label } from "../contract/invariants";
import type { TopologySnapshot } from "../../../contracts/typescript/node-contract-v1";

type MemberData = {
  name: string;
  health: string;
  role: string;
  presence: string;
  isSelf: boolean;
  healthLabel: string;
  roleLabel: string;
  presenceLabel: string;
  selfLabel: string;
};

type GroupData = {
  name: string;
  count: string;
  countLabel: string;
  width: number;
  height: number;
};

const CARD_W = 190;
const CARD_H = 74;
const COL_GAP = 26;
const GROUP_PAD = 22;
const GROUP_HEADER = 52;
const GROUP_GAP = 46;

function netGroupWidth(members: number): number {
  const cols = Math.min(Math.max(members, 1), 3);
  return GROUP_PAD * 2 + cols * CARD_W + (cols - 1) * COL_GAP;
}

function MemberNode({ data }: NodeProps<Node<MemberData>>) {
  return (
    <div
      className={`topo-member-node health-${data.health}${data.isSelf ? " is-self" : ""}`}
      title={`${data.name} · ${data.healthLabel} · ${data.roleLabel} · ${data.presenceLabel}`}
    >
      <Handle type="target" position={Position.Top} className="topo-handle" />
      <div className="topo-member-head">
        <span className={`topo-health-dot ${data.health}`} aria-hidden="true" />
        <strong>{data.name}</strong>
        {data.isSelf ? <em>{data.selfLabel}</em> : null}
      </div>
      <div className="topo-member-meta">
        <span>{data.roleLabel}</span>
        <span className="topo-member-sep">·</span>
        <span>{data.presenceLabel}</span>
      </div>
      <Handle type="source" position={Position.Bottom} className="topo-handle" />
    </div>
  );
}

function GroupNode({ data }: NodeProps<Node<GroupData>>) {
  return (
    <div
      className="topo-group-node"
      style={{ width: data.width, height: data.height }}
    >
      <header className="topo-group-head">
        <span className="topo-group-name">{data.name}</span>
        <span className="topo-group-count">
          {data.count} {data.countLabel}
        </span>
      </header>
    </div>
  );
}

const nodeTypes = { group: GroupNode, member: MemberNode };

export function NetworkTopologyFlow({
  topology,
  locale,
  onOpenNetwork,
}: {
  topology: TopologySnapshot | null;
  locale: Locale;
  onOpenNetwork?: (networkId: string) => void;
}) {
  const { nodes, edges } = useMemo(() => {
    const flowNodes: Array<Node> = [];
    const flowEdges: Array<Edge> = [];
    if (!topology) return { nodes: flowNodes, edges: flowEdges };

    const boundaries = topology.boundaries ?? [];
    let cursorX = 0;
    boundaries.forEach((boundary) => {
      const members = topology.nodes.filter((node) =>
        node.networks?.some((entry) => entry.network_id === boundary.network_id),
      );
      const cols = Math.min(Math.max(members.length, 1), 3);
      const rows = Math.max(Math.ceil(members.length / cols), 1);
      const width = netGroupWidth(members.length);
      const height = GROUP_HEADER + GROUP_PAD + rows * CARD_H + (rows - 1) * 14 + GROUP_PAD;

      const memberNodes: Node<MemberData>[] = members.map((node, index) => {
        const entry = node.networks.find(
          (candidate) => candidate.network_id === boundary.network_id,
        )!;
        const col = index % cols;
        const row = Math.floor(index / cols);
        return {
          id: `${node.node_id}@${boundary.network_id}`,
          type: "member",
          parentId: `net:${boundary.network_id}`,
          extent: "parent",
          draggable: false,
          position: {
            x: GROUP_PAD + col * (CARD_W + COL_GAP),
            y: GROUP_HEADER + row * (CARD_H + 14),
          },
          data: {
            name: node.display_name?.trim() || node.node_id.slice(0, 12),
            health: String(entry.health),
            role: String(entry.role),
            presence: String(entry.presence),
            isSelf: node.is_self,
            healthLabel: label(locale, `topology.health.${entry.health}`),
            roleLabel: label(locale, `join_request.role.${entry.role}`),
            presenceLabel: label(locale, `member_directory.presence.${entry.presence}`),
            selfLabel: label(locale, "topology.list.self"),
          },
        };
      });

      flowNodes.push({
        id: `net:${boundary.network_id}`,
        type: "group",
        draggable: false,
        selectable: false,
        position: { x: cursorX, y: 0 },
        style: { width, height },
        data: {
          name: boundary.name,
          count: String(boundary.visible_member_count ?? members.length),
          countLabel: label(locale, "topology.metric.nodes"),
          width,
          height,
        },
      });
      flowNodes.push(...memberNodes);
      cursorX += width + GROUP_GAP;
    });

    const nodeIndex = new Map<string, number>();
    boundaries.forEach((boundary, boundaryIndex) => {
      topology.nodes
        .filter((node) =>
          node.networks?.some((entry) => entry.network_id === boundary.network_id),
        )
        .forEach((node) => nodeIndex.set(`${node.node_id}@${boundary.network_id}`, boundaryIndex));
    });

    (topology.connections ?? []).forEach((connection) => {
      const sharedNetworks = boundaries.filter(
        (boundary) =>
          nodeIndex.has(`${connection.from}@${boundary.network_id}`) &&
          nodeIndex.has(`${connection.to}@${boundary.network_id}`) &&
          (!connection.networks?.length ||
            connection.networks.includes(boundary.network_id)),
      );
      sharedNetworks.forEach((boundary) => {
        flowEdges.push({
          id: `${connection.connection_id}@${boundary.network_id}`,
          source: `${connection.from}@${boundary.network_id}`,
          target: `${connection.to}@${boundary.network_id}`,
          type: "smoothstep",
          animated: connection.state === "active",
          className: `topo-edge ${connection.state}`,
          markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14 },
        });
      });
    });

    return { nodes: flowNodes, edges: flowEdges };
  }, [locale, topology]);

  if (!topology || nodes.length === 0) {
    return (
      <div className="network-topology-empty">
        {label(locale, "topology.events.empty")}
      </div>
    );
  }

  return (
    <div className="network-topology-flow">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.2, maxZoom: 1.35 }}
        minZoom={0.25}
        maxZoom={1.8}
        onlyRenderVisibleElements
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable
        proOptions={{ hideAttribution: true }}
        onInit={(instance) => {
          const refit = () => instance.fitView({ padding: 0.2, maxZoom: 1.35 });
          requestAnimationFrame(refit);
          window.setTimeout(refit, 120);
          window.setTimeout(refit, 420);
        }}
        onNodeClick={(_, node) => {
          if (node.type === "group" && onOpenNetwork) {
            onOpenNetwork(node.id.replace(/^net:/, ""));
          }
        }}
      >
        <Background variant={BackgroundVariant.Dots} gap={22} size={1} />
        <Controls showInteractive={false} />
        <MiniMap pannable zoomable nodeStrokeWidth={3} />
      </ReactFlow>
    </div>
  );
}
