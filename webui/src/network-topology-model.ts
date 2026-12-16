import type { ComboData, EdgeData, GraphData, NodeData } from "@antv/g6";
import { label } from "./contract/invariants";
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
  ringRadius: 11,
  trackRadius: 16.5,
  selfRadius: 21,
  labelY: 32,
  labelWidth: 124,
} as const;

export const CAPABILITY_ORDER: CapabilityKind[] = [
  "coordinator",
  "relay",
  "exit",
  "file",
];

const CAPABILITY_ANGLE: Record<CapabilityKind, number> = {
  coordinator: -90,
  relay: 0,
  exit: 90,
  file: 180,
};

const CAPABILITY_ARC_SPAN = 56;
const NODE_SPACING = 58;
const SHARED_SPACING = 50;
const NETWORK_MIN_RADIUS = 80;
const NETWORK_PADDING = 64;
const NETWORK_GAP = 52;
const NETWORK_OVERLAP = 0.84;

type Point = { x: number; y: number };

type NetworkLayout = {
  boundary: TopologyBoundary;
  index: number;
  members: string[];
  center: Point;
  radius: number;
};

function shortNodeId(nodeId: string): string {
  const body = nodeId.startsWith("node_") ? nodeId.slice(5) : nodeId;
  return body.length > 10 ? `node_${body.slice(0, 8)}…` : nodeId;
}

function resolveNodeName(
  node: TopologyNode,
  nodeNames: ReadonlyMap<string, string> | undefined,
): string {
  const direct = node.display_name?.trim();
  if (direct) return direct;
  const mapped = nodeNames?.get(node.node_id)?.trim();
  if (mapped) return mapped;
  return shortNodeId(node.node_id);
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

function arcPath(radius: number, centerDeg: number): string {
  const start = ((centerDeg - CAPABILITY_ARC_SPAN / 2) * Math.PI) / 180;
  const end = ((centerDeg + CAPABILITY_ARC_SPAN / 2) * Math.PI) / 180;
  const x1 = radius * Math.cos(start);
  const y1 = radius * Math.sin(start);
  const x2 = radius * Math.cos(end);
  const y2 = radius * Math.sin(end);
  return `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${radius} ${radius} 0 0 1 ${x2.toFixed(2)} ${y2.toFixed(2)}`;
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
    const ringRadius =
      count <= 1 ? 0 : NODE_SPACING / (2 * Math.sin(Math.PI / count));
    return {
      boundary,
      index,
      members,
      center: { x: 0, y: 0 },
      radius: Math.max(NETWORK_MIN_RADIUS, ringRadius + NETWORK_PADDING),
    };
  });

  if (layouts.length === 1) {
    layouts[0].center = { x: 0, y: 0 };
  } else {
    const shares = (a: NetworkLayout, b: NetworkLayout) => {
      const set = new Set(a.members);
      return b.members.some((id) => set.has(id));
    };
    let ring = 0;
    for (let i = 0; i < layouts.length; i++) {
      for (let j = i + 1; j < layouts.length; j++) {
        const a = layouts[i];
        const b = layouts[j];
        const required = shares(a, b)
          ? (a.radius + b.radius) * NETWORK_OVERLAP
          : a.radius + b.radius + NETWORK_GAP;
        const delta = Math.min(j - i, layouts.length - (j - i));
        const theta = (2 * Math.PI * delta) / layouts.length;
        ring = Math.max(ring, required / (2 * Math.sin(theta / 2)));
      }
    }
    const startAngle = -Math.PI / 2;
    layouts.forEach((layout, index) => {
      const angle = startAngle + (2 * Math.PI * index) / layouts.length;
      layout.center = { x: ring * Math.cos(angle), y: ring * Math.sin(angle) };
    });
  }

  const positions = new Map<string, Point>();
  for (const layout of layouts) {
    const exclusive = layout.members.filter(
      (id) => (membership.get(id)?.length ?? 0) === 1,
    );
    const ringRadius = Math.max(0, layout.radius - NETWORK_PADDING);
    exclusive.forEach((id, index) => {
      const angle =
        -Math.PI / 2 + (2 * Math.PI * index) / Math.max(exclusive.length, 1);
      positions.set(id, {
        x: layout.center.x + ringRadius * Math.cos(angle),
        y: layout.center.y + ringRadius * Math.sin(angle),
      });
    });
  }

  const sharedGroups = new Map<string, string[]>();
  for (const [nodeId, ids] of membership) {
    if (ids.length < 2) continue;
    const key = ids.slice().sort().join("|");
    const group = sharedGroups.get(key);
    if (group) group.push(nodeId);
    else sharedGroups.set(key, [nodeId]);
  }
  const layoutByNetwork = new Map(layouts.map((layout) => [layout.boundary.network_id, layout]));
  for (const [key, ids] of sharedGroups) {
    const networkIds = key.split("|");
    const centers = networkIds
      .map((id) => layoutByNetwork.get(id)?.center)
      .filter((center): center is Point => Boolean(center));
    if (centers.length === 0) continue;
    const cx = centers.reduce((sum, point) => sum + point.x, 0) / centers.length;
    const cy = centers.reduce((sum, point) => sum + point.y, 0) / centers.length;
    const count = ids.length;
    const ringRadius =
      count <= 1 ? 0 : SHARED_SPACING / (2 * Math.sin(Math.PI / count));
    ids.forEach((id, index) => {
      const angle =
        -Math.PI / 2 + (2 * Math.PI * index) / Math.max(count, 1);
      positions.set(id, {
        x: cx + ringRadius * Math.cos(angle),
        y: cy + ringRadius * Math.sin(angle),
      });
    });
  }

  for (const layout of layouts) {
    for (const id of layout.members) {
      const point = positions.get(id);
      if (!point) continue;
      const distance = Math.hypot(
        point.x - layout.center.x,
        point.y - layout.center.y,
      );
      layout.radius = Math.max(layout.radius, distance + NETWORK_PADDING);
    }
  }

  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const layout of layouts) {
    minX = Math.min(minX, layout.center.x - layout.radius);
    maxX = Math.max(maxX, layout.center.x + layout.radius);
    minY = Math.min(minY, layout.center.y - layout.radius - 34);
    maxY = Math.max(maxY, layout.center.y + layout.radius);
  }
  for (const point of positions.values()) {
    minX = Math.min(minX, point.x - 60);
    maxX = Math.max(maxX, point.x + 60);
    minY = Math.min(minY, point.y - 30);
    maxY = Math.max(maxY, point.y + 48);
  }
  const offsetX = (minX + maxX) / 2;
  const offsetY = (minY + maxY) / 2;
  for (const layout of layouts) {
    layout.center.x -= offsetX;
    layout.center.y -= offsetY;
  }
  for (const point of positions.values()) {
    point.x -= offsetX;
    point.y -= offsetY;
  }

  const renderedNodeIds = new Set(positions.keys());
  for (const node of topologyNodes) {
    if (!renderedNodeIds.has(node.node_id)) continue;
    const healthState = node.health ?? "unknown";
    health[healthState] = (health[healthState] ?? 0) + 1;
    const point = positions.get(node.node_id)!;
    const entries = (node.networks ?? []).filter((entry) =>
      boundaryIds.has(entry.network_id),
    );
    const presence = entries.some(
      (entry) => entry.presence?.state === "online",
    )
      ? "online"
      : entries.some((entry) => entry.presence?.state === "offline")
        ? "offline"
        : "unknown";
    const role = entries.reduce<MembershipRole>(
      (best, entry) =>
        ROLE_RANK[entry.role] > ROLE_RANK[best] ? entry.role : best,
      "member",
    );
    const capabilitySet = new Set<CapabilityKind>();
    for (const entry of entries) {
      for (const kind of entry.capabilities ?? []) {
        if (kind in palette.capability) capabilitySet.add(kind);
      }
    }
    for (const kind of node.capabilities ?? []) {
      if (kind in palette.capability) capabilitySet.add(kind);
    }
    const arcs = CAPABILITY_ORDER.filter((kind) => capabilitySet.has(kind)).map(
      (kind) => ({
        d: arcPath(TOPOLOGY_NODE_GEOMETRY.trackRadius, CAPABILITY_ANGLE[kind]),
        stroke: palette.capability[kind].solid,
        lineWidth: 2.6,
      }),
    );
    const tone = healthTone(palette, node.health ?? "unknown");
    const online = presence === "online";
    const ringStroke =
      role === "owner"
        ? palette.accent
        : role === "administrator"
          ? palette.text
          : palette.borderStrong;
    const ringLineWidth =
      role === "owner" ? 2.4 : role === "administrator" ? 1.7 : 1.1;
    const name = resolveNodeName(node, nodeNames);
    nodes.push({
      id: node.node_id,
      type: "network-member",
      data: { nodeId: node.node_id },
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
        ringLineWidth,
        ringRadius: TOPOLOGY_NODE_GEOMETRY.ringRadius,
        trackStroke: palette.borderSoft,
        trackLineWidth: 1,
        trackRadius: TOPOLOGY_NODE_GEOMETRY.trackRadius,
        arcs,
        selfStroke: node.is_self ? palette.accent : "",
        selfLineWidth: 1.4,
        selfRadius: TOPOLOGY_NODE_GEOMETRY.selfRadius,
        nameText: name,
        nameFill: palette.textMuted,
        nameSize,
        nameWeight: 500,
        nameY: TOPOLOGY_NODE_GEOMETRY.labelY,
        nameWidth: TOPOLOGY_NODE_GEOMETRY.labelWidth,
        fontFamily,
      } as unknown as NodeData["style"],
    });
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
        x: layout.center.x,
        y: layout.center.y,
        size: [layout.radius * 2, layout.radius * 2],
        zIndex: 0,
        ringStroke: color,
        ringLineWidth: 1.4,
        ringDash: [6, 6],
        ringFill: color,
        ringFillOpacity: 0.045,
        ringRadius: layout.radius,
        titleText: title,
        titleFill: color,
        titleSize,
        titleWeight: 600,
        titleY: -(layout.radius + 16),
        titleWidth: Math.max(160, Math.min(280, layout.radius * 2 + 40)),
        fontFamily,
      } as unknown as ComboData["style"],
    });
  });

  const pairKey = (a: string, b: string) => (a < b ? `${a}|${b}` : `${b}|${a}`);
  const pairConnections = new Map<string, TopologyConnection[]>();
  for (const connection of connections) {
    if (!renderedNodeIds.has(connection.from) || !renderedNodeIds.has(connection.to)) {
      continue;
    }
    if (
      connection.networks?.length &&
      !connection.networks.some((id) => boundaryIds.has(id))
    ) {
      continue;
    }
    const key = pairKey(connection.from, connection.to);
    const list = pairConnections.get(key);
    if (list) list.push(connection);
    else pairConnections.set(key, [connection]);
  }

  for (const list of pairConnections.values()) {
    list.sort((a, b) => a.connection_id.localeCompare(b.connection_id));
    list.forEach((connection, index) => {
      const state = connection.state;
      const active = state === "active";
      const stale = state === "stale";
      const curveOffset =
        list.length > 1 ? (index - (list.length - 1) / 2) * 28 : undefined;
      edges.push({
        id: connection.connection_id,
        source: connection.from,
        target: connection.to,
        type: list.length > 1 ? "quadratic" : "line",
        data: { connectionId: connection.connection_id },
        style: {
          zIndex: 1,
          stroke: active
            ? palette.success
            : stale
              ? palette.warning
              : palette.borderStrong,
          lineWidth: active ? 1.6 : 1.3,
          lineDash: stale ? [4, 4] : undefined,
          strokeOpacity: active ? 0.85 : 0.6,
          ...(curveOffset !== undefined ? { curveOffset } : {}),
          endArrow: true,
          endArrowSize: 7,
          endArrowType: "triangle",
          increasedLineWidthForHitTesting: 14,
        } as unknown as EdgeData["style"],
      });
      summary.connections += 1;
      if (active) summary.activeConnections += 1;
    });
  }

  summary.networks = layouts.length;
  summary.nodes = renderedNodeIds.size;
  return { data: { nodes, combos, edges }, summary };
}
