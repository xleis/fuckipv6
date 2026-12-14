import type { Edge, Node } from "@xyflow/react";
import { label } from "./contract/invariants";
import type {
  TopologyNode,
  TopologyNodeHealth,
  TopologyNodeNetwork,
  TopologySnapshot,
} from "../../contracts/typescript/node-contract-v1";

export type NetworkMemberNodeData = {
  name: string;
  fullName: string;
  health: TopologyNodeHealth;
  role: string;
  presence: string;
  isSelf: boolean;
  healthLabel: string;
  roleLabel: string;
  presenceLabel: string;
  selfLabel: string;
};

export type NetworkGroupNodeData = {
  name: string;
  networkId: string;
  memberCountLabel: string;
  emptyLabel: string | null;
  width: number;
  height: number;
  openLabel: string;
  onOpen?: () => void;
};

export type NetworkTopologyLayout = {
  maxColumns: number;
  wrapWidth: number;
};

export type NetworkTopologySummary = {
  networks: number;
  nodes: number;
  connections: number;
  activeConnections: number;
  health: Record<TopologyNodeHealth, number>;
};

export type NetworkTopologyFlowModel = {
  nodes: Array<Node>;
  edges: Array<Edge>;
  summary: NetworkTopologySummary;
};

const CARD_W = 196;
const CARD_H = 78;
const COL_GAP = 20;
const ROW_GAP = 12;
const GROUP_PAD = 16;
const GROUP_HEADER = 46;
const GROUP_GAP = 28;

export function networkTopologyLayoutForWidth(width: number): NetworkTopologyLayout {
  if (width <= 0) return { maxColumns: 2, wrapWidth: 720 };
  if (width < 480) return { maxColumns: 1, wrapWidth: 320 };
  if (width < 780) return { maxColumns: 2, wrapWidth: 720 };
  return { maxColumns: 3, wrapWidth: 1040 };
}

function shortNodeId(nodeId: string): string {
  const body = nodeId.startsWith("node_") ? nodeId.slice(5) : nodeId;
  return `node_${body.slice(0, 8)}…`;
}

function resolveNodeName(
  node: TopologyNode,
  nodeNames: ReadonlyMap<string, string> | undefined,
): { display: string; full: string } {
  const direct = node.display_name?.trim();
  if (direct) return { display: direct, full: direct };
  const mapped = nodeNames?.get(node.node_id)?.trim();
  if (mapped) return { display: mapped, full: mapped };
  return { display: shortNodeId(node.node_id), full: node.node_id };
}

export function buildNetworkTopologyFlow(
  topology: TopologySnapshot | null,
  locale: Locale,
  nodeNames: ReadonlyMap<string, string> | undefined,
  layout: NetworkTopologyLayout,
  onOpenNetwork?: (networkId: string) => void,
): NetworkTopologyFlowModel {
  const flowNodes: Array<Node> = [];
  const flowEdges: Array<Edge> = [];
  const health: Record<TopologyNodeHealth, number> = {
    healthy: 0,
    degraded: 0,
    unreachable: 0,
    unknown: 0,
  };
  if (!topology) {
    return {
      nodes: flowNodes,
      edges: flowEdges,
      summary: { networks: 0, nodes: 0, connections: 0, activeConnections: 0, health },
    };
  }

  const boundaries = topology.boundaries ?? [];
  const nodes = topology.nodes ?? [];
  const connections = topology.connections ?? [];
  const membersByNetwork = new Map<
    string,
    Array<{ node: TopologyNode; entry: TopologyNodeNetwork }>
  >();
  for (const boundary of boundaries) {
    membersByNetwork.set(
      boundary.network_id,
      nodes.flatMap((node) => {
        const entry = node.networks?.find(
          (candidate) => candidate.network_id === boundary.network_id,
        );
        return entry ? [{ node, entry }] : [];
      }),
    );
  }

  const maxColumns = Math.min(Math.max(layout.maxColumns, 1), 3);
  let cursorX = 0;
  let cursorY = 0;
  let rowHeight = 0;

  boundaries.forEach((boundary) => {
    const members = membersByNetwork.get(boundary.network_id) ?? [];
    const cols = Math.min(Math.max(members.length, 1), maxColumns);
    const rows = members.length === 0 ? 0 : Math.ceil(members.length / cols);
    const width = GROUP_PAD * 2 + cols * CARD_W + (cols - 1) * COL_GAP;
    const contentHeight =
      rows === 0 ? 0 : rows * CARD_H + (rows - 1) * ROW_GAP;
    const height = GROUP_HEADER + GROUP_PAD + contentHeight + GROUP_PAD;

    if (cursorX > 0 && cursorX + width > layout.wrapWidth) {
      cursorX = 0;
      cursorY += rowHeight + GROUP_GAP;
      rowHeight = 0;
    }

    const groupId = `net:${boundary.network_id}`;
    const memberNodes: Array<Node> = members.map(({ node, entry }, index) => {
      const col = index % cols;
      const row = Math.floor(index / cols);
      const presence = entry.presence?.state ?? "unknown";
      const nodeHealth = entry.health ?? node.health ?? "unknown";
      const name = resolveNodeName(node, nodeNames);
      const data: NetworkMemberNodeData = {
        name: name.display,
        fullName: name.full,
        health: nodeHealth,
        role: entry.role,
        presence,
        isSelf: node.is_self,
        healthLabel: label(locale, `topology.health.${nodeHealth}`),
        roleLabel: label(locale, `join_request.role.${entry.role}`),
        presenceLabel: label(locale, `member_directory.presence.${presence}`),
        selfLabel: label(locale, "topology.list.self"),
      };
      return {
        id: `${node.node_id}@${boundary.network_id}`,
        type: "member",
        parentId: groupId,
        extent: "parent",
        draggable: false,
        selectable: false,
        position: {
          x: GROUP_PAD + col * (CARD_W + COL_GAP),
          y: GROUP_HEADER + GROUP_PAD + row * (CARD_H + ROW_GAP),
        },
        data,
      };
    });

    const groupData: NetworkGroupNodeData = {
      name: boundary.name,
      networkId: boundary.network_id,
      memberCountLabel: `${boundary.visible_member_count ?? members.length} ${label(locale, "topology.metric.nodes")}`,
      emptyLabel: members.length === 0 ? label(locale, "empty.topology") : null,
      width,
      height,
      openLabel: label(locale, "topology.menu.govern"),
      onOpen: onOpenNetwork ? () => onOpenNetwork(boundary.network_id) : undefined,
    };

    flowNodes.push({
      id: groupId,
      type: "group",
      draggable: false,
      selectable: false,
      position: { x: cursorX, y: cursorY },
      style: { width, height },
      data: groupData,
    });
    flowNodes.push(...memberNodes);

    cursorX += width + GROUP_GAP;
    rowHeight = Math.max(rowHeight, height);
  });

  const nodeIndex = new Set<string>();
  const renderedNodeIds = new Set<string>();
  boundaries.forEach((boundary) => {
    membersByNetwork.get(boundary.network_id)?.forEach(({ node }) => {
      nodeIndex.add(`${node.node_id}@${boundary.network_id}`);
      renderedNodeIds.add(node.node_id);
    });
  });
  for (const node of nodes) {
    if (!renderedNodeIds.has(node.node_id)) continue;
    health[node.health] = (health[node.health] ?? 0) + 1;
  }

  connections.forEach((connection) => {
    boundaries.forEach((boundary) => {
      const source = `${connection.from}@${boundary.network_id}`;
      const target = `${connection.to}@${boundary.network_id}`;
      if (!nodeIndex.has(source) || !nodeIndex.has(target)) return;
      if (
        connection.networks?.length &&
        !connection.networks.includes(boundary.network_id)
      ) {
        return;
      }
      flowEdges.push({
        id: `${connection.connection_id}@${boundary.network_id}`,
        source,
        target,
        type: "smoothstep",
        animated: connection.state === "active",
        className: `topo-edge ${connection.state}`,
        markerEnd: { type: "arrowclosed", width: 14, height: 14 },
      });
    });
  });

  return {
    nodes: flowNodes,
    edges: flowEdges,
    summary: {
      networks: boundaries.length,
      nodes: renderedNodeIds.size,
      connections: flowEdges.length,
      activeConnections: flowEdges.filter((edge) =>
        edge.className?.includes("active"),
      ).length,
      health,
    },
  };
}
