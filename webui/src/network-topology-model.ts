import type { ComboData, EdgeData, GraphData, NodeData } from "@antv/g6";
import { label } from "./contract/invariants";
import { tr } from "./i18n";
import { nodeAvatarEmoji, nodeAvatarImage } from "./node-avatar";
import type {
  CapabilityKind,
  MembershipRole,
  TopologyBoundary,
  TopologyConnection,
  TopologyNode,
  TopologyNodeHealth,
  TopologySnapshot,
} from "../../contracts/typescript/node-contract-v1";

export type NetworkTopologyCapabilityTone = {
  solid: string;
  soft: string;
};

export type NetworkTopologyPalette = {
  surface: string;
  surfaceHover: string;
  borderSoft: string;
  borderStrong: string;
  text: string;
  textMuted: string;
  textFaint: string;
  accent: string;
  accentSoft: string;
  success: string;
  successSoft: string;
  warning: string;
  warningSoft: string;
  danger: string;
  dangerSoft: string;
  backgroundSoft: string;
  shadowColor: string;
  networkColors: string[];
  capability: Record<CapabilityKind, NetworkTopologyCapabilityTone>;
  fontFamily: string;
};

export type NetworkTopologySummary = {
  networks: number;
  nodes: number;
  connections: number;
  activeConnections: number;
  health: Record<TopologyNodeHealth, number>;
};

export type NetworkTopologyGraphModel = {
  data: GraphData;
  summary: NetworkTopologySummary;
};

export const TOPOLOGY_NODE_GEOMETRY = {
  hitRadius: 24,
  dotRadius: 5.5,
  ringRadius: 12,
  labelY: 30,
  labelWidth: 108,
} as const;

export const CAPABILITY_ORDER: CapabilityKind[] = [
  "coordinator",
  "relay",
  "exit",
  "file",
];

const NODE_CELL_WIDTH = 116;
const NODE_CELL_HEIGHT = 96;
const NETWORK_PAD_X = 28;
const NETWORK_PAD_TOP = 48;
const NETWORK_PAD_BOTTOM = 28;
const NETWORK_GAP = 56;
const RING_LINE_WIDTH = 2.6;

type Point = { x: number; y: number };

type NetworkLayout = {
  boundary: TopologyBoundary;
  index: number;
  members: string[];
  cols: number;
  rows: number;
  width: number;
  height: number;
  center: Point;
};

function lookupNodeName(
  nodeNames: ReadonlyMap<string, string> | undefined,
  nodeId: string,
): string | undefined {
  if (!nodeNames) return undefined;
  const keys = nodeId.startsWith("node_")
    ? [nodeId, nodeId.slice(5)]
    : [nodeId, `node_${nodeId}`];
  for (const key of keys) {
    const name = nodeNames.get(key)?.trim();
    if (name) return name;
  }
  return undefined;
}

function resolveNodeName(
  node: TopologyNode,
  nodeNames: ReadonlyMap<string, string> | undefined,
  locale: Locale,
): string {
  const direct = node.display_name?.trim();
  if (direct) return direct;
  const mapped = lookupNodeName(nodeNames, node.node_id);
  if (mapped) return mapped;
  return label(locale, "topology.node.unnamed");
}

function resolveRelayName(
  topology: TopologySnapshot | null,
  nodeNames: ReadonlyMap<string, string> | undefined,
  locale: Locale,
  relayNodeId: string,
): string {
  const node = topology?.nodes.find(
    (candidate) => candidate.node_id === relayNodeId,
  );
  if (node) return resolveNodeName(node, nodeNames, locale);
  return (
    lookupNodeName(nodeNames, relayNodeId) ??
    relayNodeId.replace(/^node_/, "").slice(0, 8)
  );
}

function healthTone(
  palette: NetworkTopologyPalette,
  health: TopologyNodeHealth,
): string {
  switch (health) {
    case "healthy":
      return palette.success;
    case "degraded":
      return palette.warning;
    case "unreachable":
      return palette.danger;
    default:
      return palette.textFaint;
  }
}

function arcPath(radius: number, startDeg: number, endDeg: number): string {
  const start = (startDeg * Math.PI) / 180;
  const end = (endDeg * Math.PI) / 180;
  const span = endDeg - startDeg;
  const large = span > 180 ? 1 : 0;
  const x1 = radius * Math.cos(start);
  const y1 = radius * Math.sin(start);
  const x2 = radius * Math.cos(end);
  const y2 = radius * Math.sin(end);
  return `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${radius} ${radius} 0 ${large} 1 ${x2.toFixed(2)} ${y2.toFixed(2)}`;
}

function nodeInstanceId(networkId: string, nodeId: string): string {
  return `${networkId}::${nodeId}`;
}

const ROLE_RANK: Record<MembershipRole, number> = {
  owner: 3,
  administrator: 2,
  member: 1,
};

export function buildNetworkTopologyGraph(
  topology: TopologySnapshot | null,
  locale: Locale,
  nodeNames: ReadonlyMap<string, string> | undefined,
  palette: NetworkTopologyPalette,
  fontScale: number,
  selfAvatar?: string | null,
): NetworkTopologyGraphModel {
  const nodes: NodeData[] = [];
  const combos: ComboData[] = [];
  const edges: EdgeData[] = [];
  const health: Record<TopologyNodeHealth, number> = {
    healthy: 0,
    degraded: 0,
    unreachable: 0,
    unknown: 0,
  };
  const summary: NetworkTopologySummary = {
    networks: 0,
    nodes: 0,
    connections: 0,
    activeConnections: 0,
    health,
  };
  if (!topology) {
    return { data: { nodes, combos, edges }, summary };
  }

  const scale = Number.isFinite(fontScale) && fontScale > 0 ? fontScale : 1;
  const nameSize = 11.5 * scale;
  const titleSize = 12.5 * scale;
  const fontFamily = palette.fontFamily;
  const networkColors =
    palette.networkColors.length > 0
      ? palette.networkColors
      : [palette.accent];

  const boundaries = topology.boundaries ?? [];
  const topologyNodes = topology.nodes ?? [];
  const connections = topology.connections ?? [];
  if (boundaries.length === 0) {
    return { data: { nodes, combos, edges }, summary };
  }

  const boundaryIds = new Set(boundaries.map((boundary) => boundary.network_id));
  const nodeById = new Map<string, TopologyNode>();
  for (const node of topologyNodes) nodeById.set(node.node_id, node);

  const membership = new Map<string, string[]>();
  for (const node of topologyNodes) {
    const ids = Array.from(
      new Set(
        (node.networks ?? [])
          .map((entry) => entry.network_id)
          .filter((id) => boundaryIds.has(id)),
      ),
    );
    if (ids.length > 0) membership.set(node.node_id, ids);
  }
  const membersByNetwork = new Map<string, string[]>();
  for (const boundary of boundaries) {
    membersByNetwork.set(boundary.network_id, []);
  }
  for (const [nodeId, ids] of membership) {
    for (const id of ids) membersByNetwork.get(id)?.push(nodeId);
  }

  const layouts: NetworkLayout[] = boundaries.map((boundary, index) => {
    const members = membersByNetwork.get(boundary.network_id) ?? [];
    const count = members.length;
    const cols = count <= 1 ? 1 : count <= 4 ? 2 : count <= 9 ? 3 : 4;
    const rows = Math.max(1, Math.ceil(count / cols));
    const width =
      (cols - 1) * NODE_CELL_WIDTH +
      TOPOLOGY_NODE_GEOMETRY.hitRadius * 2 +
      NETWORK_PAD_X * 2;
    const height =
      (rows - 1) * NODE_CELL_HEIGHT +
      TOPOLOGY_NODE_GEOMETRY.hitRadius * 2 +
      NETWORK_PAD_TOP +
      NETWORK_PAD_BOTTOM;
    return {
      boundary,
      index,
      members,
      cols,
      rows,
      width,
      height,
      center: { x: 0, y: 0 },
    };
  });

  const netCols = Math.max(1, Math.ceil(Math.sqrt(layouts.length)));
  const netRows = Math.ceil(layouts.length / netCols);
  const rowHeights: number[] = [];
  const rowWidths: number[] = [];
  for (let row = 0; row < netRows; row++) {
    let height = 0;
    let width = 0;
    let count = 0;
    for (let col = 0; col < netCols; col++) {
      const layout = layouts[row * netCols + col];
      if (!layout) continue;
      height = Math.max(height, layout.height);
      width += layout.width;
      count += 1;
    }
    rowHeights.push(height);
    rowWidths.push(width + Math.max(0, count - 1) * NETWORK_GAP);
  }
  const totalHeight =
    rowHeights.reduce((sum, value) => sum + value, 0) +
    Math.max(0, netRows - 1) * NETWORK_GAP;
  let cursorY = -totalHeight / 2;
  for (let row = 0; row < netRows; row++) {
    const rowHeight = rowHeights[row];
    let cursorX = -rowWidths[row] / 2;
    for (let col = 0; col < netCols; col++) {
      const layout = layouts[row * netCols + col];
      if (!layout) continue;
      layout.center = {
        x: cursorX + layout.width / 2,
        y: cursorY + rowHeight / 2,
      };
      cursorX += layout.width + NETWORK_GAP;
    }
    cursorY += rowHeight + NETWORK_GAP;
  }

  const renderedNodeIds = new Set<string>();
  const instancePositions = new Map<string, Point>();
  for (const layout of layouts) {
    const networkId = layout.boundary.network_id;
    const startX =
      layout.center.x - ((layout.cols - 1) * NODE_CELL_WIDTH) / 2;
    const startY =
      layout.center.y - ((layout.rows - 1) * NODE_CELL_HEIGHT) / 2;
    layout.members.forEach((memberId, index) => {
      const point = {
        x: startX + (index % layout.cols) * NODE_CELL_WIDTH,
        y: startY + Math.floor(index / layout.cols) * NODE_CELL_HEIGHT,
      };
      instancePositions.set(nodeInstanceId(networkId, memberId), point);
      renderedNodeIds.add(memberId);
    });
  }

  for (const layout of layouts) {
    const networkId = layout.boundary.network_id;
    const comboId = `net:${networkId}`;
    for (const memberId of layout.members) {
      const node = nodeById.get(memberId);
      if (!node) continue;
      const point = instancePositions.get(nodeInstanceId(networkId, memberId));
      if (!point) continue;
      const entries = (node.networks ?? []).filter(
        (entry) => entry.network_id === networkId,
      );
      const entry = entries[0];
      if (!entry) continue;
      const healthState = node.health ?? "unknown";
      const presence = entry.presence?.state ?? "unknown";
      const role = entry.role ?? "member";
      const capabilitySet = new Set<CapabilityKind>();
      for (const kind of entry.capabilities ?? []) {
        if (kind in palette.capability) capabilitySet.add(kind);
      }
      for (const kind of node.capabilities ?? []) {
        if (kind in palette.capability) capabilitySet.add(kind);
      }
      const caps = CAPABILITY_ORDER.filter((kind) =>
        capabilitySet.has(kind),
      );
      const ringRadius = TOPOLOGY_NODE_GEOMETRY.ringRadius;
      const segments =
        caps.length === 0
          ? []
          : caps.length === 1
            ? [
                {
                  d: "",
                  stroke: palette.capability[caps[0]].solid,
                  lineWidth: RING_LINE_WIDTH,
                },
              ]
            : caps.map((kind, index) => {
                const span = 360 / caps.length;
                const start = -90 + index * span;
                return {
                  d: arcPath(ringRadius, start, start + span),
                  stroke: palette.capability[kind].solid,
                  lineWidth: RING_LINE_WIDTH,
                };
              });
      const tone = healthTone(palette, healthState);
      const online = presence === "online";
      const ringStroke =
        role === "owner"
          ? palette.accent
          : role === "administrator"
            ? palette.text
            : palette.borderStrong;
      const name = resolveNodeName(node, nodeNames, locale);
      const avatarToken = node.avatar ?? (node.is_self ? selfAvatar : null);
      const avatarImage = nodeAvatarImage(avatarToken);
      const avatarEmoji = nodeAvatarEmoji(avatarToken);
      nodes.push({
        id: nodeInstanceId(networkId, memberId),
        type: "network-member",
        combo: comboId,
        data: { nodeId: node.node_id, networkId },
        style: {
          x: point.x,
          y: point.y,
          size: [
            TOPOLOGY_NODE_GEOMETRY.hitRadius * 2,
            TOPOLOGY_NODE_GEOMETRY.hitRadius * 2,
          ],
          zIndex: 2,
          hitRadius: TOPOLOGY_NODE_GEOMETRY.hitRadius,
          dotFill: online ? tone : palette.surface,
          dotStroke: tone,
          dotLineWidth: online ? 1.5 : 1.8,
          dotRadius: TOPOLOGY_NODE_GEOMETRY.dotRadius,
          ringStroke,
          ringLineWidth: RING_LINE_WIDTH,
          ringRadius,
          segments,
          nameText: name,
          nameFill: node.is_self ? palette.accent : palette.textMuted,
          nameSize,
          nameWeight: 500,
          nameY: TOPOLOGY_NODE_GEOMETRY.labelY,
          nameWidth: TOPOLOGY_NODE_GEOMETRY.labelWidth,
          fontFamily,
          avatarImage: avatarImage ?? "",
          avatarEmoji: avatarEmoji ?? "",
        } as unknown as NodeData["style"],
      });
    }
  }

  layouts.forEach((layout) => {
    const color =
      networkColors[layout.index % networkColors.length] ?? palette.accent;
    const title = `${layout.boundary.name} · ${
      layout.boundary.visible_member_count ?? layout.members.length
    } ${label(locale, "topology.metric.nodes")}`;
    combos.push({
      id: `net:${layout.boundary.network_id}`,
      type: "network-group",
      data: { networkId: layout.boundary.network_id },
      style: {
        zIndex: 0,
        padding: [
          NETWORK_PAD_TOP,
          NETWORK_PAD_X,
          NETWORK_PAD_BOTTOM,
          NETWORK_PAD_X,
        ],
        boxStroke: color,
        boxLineWidth: 1.4,
        boxDash: [6, 6],
        boxFill: color,
        boxFillOpacity: 0.04,
        titleText: title,
        titleFill: color,
        titleSize,
        titleWeight: 600,
        fontFamily,
      } as unknown as ComboData["style"],
    });
  });

  for (const node of topologyNodes) {
    if (!renderedNodeIds.has(node.node_id)) continue;
    const healthState = node.health ?? "unknown";
    health[healthState] = (health[healthState] ?? 0) + 1;
  }

  const pairKey = (a: string, b: string) => (a < b ? `${a}|${b}` : `${b}|${a}`);
  const renderedConnections = new Set<string>();
  const groupMap = new Map<string, { networkId: string; connections: TopologyConnection[] }>();
  for (const connection of connections) {
    const fromIds = membership.get(connection.from) ?? [];
    const toIds = membership.get(connection.to) ?? [];
    if (fromIds.length === 0 || toIds.length === 0) continue;
    const shared = fromIds.filter((id) => toIds.includes(id));
    if (shared.length === 0) continue;
    const declared = (connection.networks ?? []).filter((id) =>
      shared.includes(id),
    );
    const networkIds = declared.length > 0 ? declared : shared;
    for (const networkId of networkIds) {
      const key = `${networkId}|${pairKey(connection.from, connection.to)}`;
      const group = groupMap.get(key);
      if (group) group.connections.push(connection);
      else groupMap.set(key, { networkId, connections: [connection] });
      renderedConnections.add(connection.connection_id);
    }
  }

  for (const { networkId, connections: list } of groupMap.values()) {
    list.sort((a, b) => a.connection_id.localeCompare(b.connection_id));
    list.forEach((connection, index) => {
      const state = connection.state;
      const active = state === "active";
      const stale = state === "stale";
      const relayed = connection.path === "relay";
      const relayName =
        relayed && connection.relay_node_id
          ? resolveRelayName(
              topology,
              nodeNames,
              locale,
              connection.relay_node_id,
            )
          : undefined;
      const edgeLabel = relayed
        ? relayName
          ? tr(locale, "topology.connection.relay_via", { name: relayName })
          : label(locale, "topology.connection.relay")
        : undefined;
      const curveOffset =
        list.length > 1 ? (index - (list.length - 1) / 2) * 28 : undefined;
      edges.push({
        id: `${networkId}::${connection.connection_id}`,
        source: nodeInstanceId(networkId, connection.from),
        target: nodeInstanceId(networkId, connection.to),
        type: list.length > 1 ? "quadratic" : "line",
        data: {
          connectionId: connection.connection_id,
          networkId,
          path: connection.path,
          relayNodeId: connection.relay_node_id,
        },
        style: {
          zIndex: 1,
          stroke: relayed
            ? active
              ? palette.accent
              : stale
                ? palette.warning
                : palette.borderStrong
            : active
              ? palette.success
              : stale
                ? palette.warning
                : palette.borderStrong,
          lineWidth: active ? 1.6 : 1.3,
          lineDash: relayed ? [6, 4] : stale ? [4, 4] : undefined,
          strokeOpacity: active ? 0.85 : 0.6,
          ...(curveOffset !== undefined ? { curveOffset } : {}),
          endArrow: true,
          endArrowSize: 7,
          endArrowType: "triangle",
          increasedLineWidthForHitTesting: 14,
          ...(edgeLabel
            ? {
                labelText: edgeLabel,
                labelFill: palette.textMuted,
                labelFontSize: 10,
                labelBackground: true,
                labelBackgroundFill: palette.surface,
                labelBackgroundOpacity: 0.9,
                labelBackgroundRadius: 4,
                labelPadding: [2, 4],
              }
            : {}),
        } as unknown as EdgeData["style"],
      });
    });
  }

  for (const connection of connections) {
    if (!renderedConnections.has(connection.connection_id)) continue;
    summary.connections += 1;
    if (connection.state === "active") summary.activeConnections += 1;
  }

  summary.networks = layouts.length;
  summary.nodes = renderedNodeIds.size;
  return { data: { nodes, combos, edges }, summary };
}
