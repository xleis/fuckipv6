import type { ComboData, EdgeData, GraphData, NodeData } from "@antv/g6";
import { label } from "./contract/invariants";
import type {
  CapabilityKind,
  TopologyNode,
  TopologyNodeHealth,
  TopologyNodeNetwork,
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

export type NetworkTopologyLayout = {
  maxColumns: number;
  wrapWidth: number;
  viewWidth: number;
  viewHeight: number;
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

export type NetworkCapabilityChip = {
  text: string;
  fill: string;
  color: string;
};

export type NetworkMemberStyle = {
  x: number;
  y: number;
  size: [number, number];
  cardFill: string;
  cardStroke: string;
  cardLineWidth: number;
  cardRadius: number;
  cardShadowColor: string;
  cardShadowBlur: number;
  cardShadowOffsetY: number;
  avatarFill: string;
  avatarStroke: string;
  avatarLineWidth: number;
  avatarGlyph: string;
  avatarGlyphFill: string;
  avatarSize: number;
  presenceFill: string;
  presenceStroke: string;
  nameText: string;
  nameFill: string;
  nameSize: number;
  nameWeight: number;
  metaText: string;
  metaFill: string;
  metaSize: number;
  badgeText?: string;
  badgeFill: string;
  badgeTextFill: string;
  badgeSize: number;
  chips: NetworkCapabilityChip[];
  chipSize: number;
  fontFamily: string;
};

export type NetworkGroupStyle = {
  x: number;
  y: number;
  size: [number, number];
  padding: [number, number, number, number];
  zIndex: number;
  boxFill: string;
  boxStroke: string;
  boxLineWidth: number;
  boxDash?: number[];
  boxRadius: number;
  accentFill: string;
  headerHeight: number;
  headerPad: number;
  dividerFill: string;
  titleText: string;
  titleFill: string;
  titleSize: number;
  titleWeight: number;
  countText: string;
  countFill: string;
  countSize: number;
  emptyText?: string;
  emptyFill: string;
  emptySize: number;
  fontFamily: string;
};

type NetworkEdgeStyle = {
  zIndex: number;
  stroke: string;
  lineWidth: number;
  lineDash?: number[];
  strokeOpacity: number;
  endArrow: boolean;
  endArrowSize: number;
  endArrowType: string;
  halo?: boolean;
  haloStroke?: string;
  haloLineWidth?: number;
  haloStrokeOpacity?: number;
  increasedLineWidthForHitTesting: number;
};

const CARD_W = 224;
const CARD_H = 88;
const COL_GAP = 20;
const ROW_GAP = 24;
const GROUP_PAD = 20;
const GROUP_HEADER = 50;
const GROUP_GAP = 28;
const CARD_RADIUS = 0;

export function networkTopologyLayoutForWidth(
  width: number,
  height: number,
): NetworkTopologyLayout {
  const viewWidth = Math.max(Math.round(width), 0);
  const viewHeight = Math.max(Math.round(height), 0);
  if (viewWidth <= 0) {
    return { maxColumns: 2, wrapWidth: 720, viewWidth: 720, viewHeight: 560 };
  }
  const perRow = Math.max(
    1,
    Math.floor((viewWidth - GROUP_PAD * 2 + COL_GAP) / (CARD_W + COL_GAP)),
  );
  return {
    maxColumns: Math.min(perRow, 6),
    wrapWidth: viewWidth,
    viewWidth,
    viewHeight,
  };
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

function healthTone(
  palette: NetworkTopologyPalette,
  health: TopologyNodeHealth,
): { solid: string; soft: string } {
  switch (health) {
    case "healthy":
      return { solid: palette.success, soft: palette.successSoft };
    case "degraded":
      return { solid: palette.warning, soft: palette.warningSoft };
    case "unreachable":
      return { solid: palette.danger, soft: palette.dangerSoft };
    default:
      return { solid: palette.textFaint, soft: palette.backgroundSoft };
  }
}

export function buildNetworkTopologyGraph(
  topology: TopologySnapshot | null,
  locale: Locale,
  nodeNames: ReadonlyMap<string, string> | undefined,
  layout: NetworkTopologyLayout,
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
  const nameSize = 13 * scale;
  const metaSize = 11 * scale;
  const titleSize = 13 * scale;
  const countSize = 11.5 * scale;
  const badgeSize = 10 * scale;
  const chipSize = 10 * scale;
  const emptySize = 11 * scale;
  const fontFamily = palette.fontFamily;
  const networkColors =
    palette.networkColors.length > 0
      ? palette.networkColors
      : [palette.accent];

  const boundaries = topology.boundaries ?? [];
  const topologyNodes = topology.nodes ?? [];
  const connections = topology.connections ?? [];
  const membersByNetwork = new Map<
    string,
    Array<{ node: TopologyNode; entry: TopologyNodeNetwork }>
  >();
  for (const boundary of boundaries) {
    membersByNetwork.set(
      boundary.network_id,
      topologyNodes.flatMap((node) => {
        const entry = node.networks?.find(
          (candidate) => candidate.network_id === boundary.network_id,
        );
        return entry ? [{ node, entry }] : [];
      }),
    );
  }

  const maxColumns = Math.min(Math.max(layout.maxColumns, 1), 6);
  const viewAspect =
    layout.viewWidth > 0 && layout.viewHeight > 0
      ? layout.viewWidth / layout.viewHeight
      : 1.4;
  let cursorX = 0;
  let cursorY = 0;
  let rowHeight = 0;

  boundaries.forEach((boundary, boundaryIndex) => {
    const members = membersByNetwork.get(boundary.network_id) ?? [];
    const idealCols = Math.round(
      Math.sqrt(
        (Math.max(members.length, 1) * (CARD_H + ROW_GAP) * viewAspect) /
          (CARD_W + COL_GAP),
      ),
    );
    const cols = Math.min(
      Math.max(members.length, 1),
      Math.max(1, Math.min(idealCols, maxColumns)),
    );
    const rows = members.length === 0 ? 0 : Math.ceil(members.length / cols);
    const width = GROUP_PAD * 2 + cols * CARD_W + (cols - 1) * COL_GAP;
    const contentHeight = rows === 0 ? 0 : rows * CARD_H + (rows - 1) * ROW_GAP;
    const height = GROUP_HEADER + GROUP_PAD + contentHeight + GROUP_PAD;

    if (cursorX > 0 && cursorX + width > layout.wrapWidth) {
      cursorX = 0;
      cursorY += rowHeight + GROUP_GAP;
      rowHeight = 0;
    }

    const groupId = `net:${boundary.network_id}`;
    members.forEach(({ node, entry }, index) => {
      const col = index % cols;
      const row = Math.floor(index / cols);
      const presence = entry.presence?.state ?? "unknown";
      const nodeHealth = entry.health ?? node.health ?? "unknown";
      const name = resolveNodeName(node, nodeNames);
      const roleLabel = label(locale, `join_request.role.${entry.role}`);
      const presenceLabel = label(locale, `member_directory.presence.${presence}`);
      const selfLabel = label(locale, "topology.list.self");
      const tone = healthTone(palette, nodeHealth);
      const presenceFill =
        presence !== "online" ? palette.textFaint : tone.solid;
      const capabilityKinds = (entry.capabilities ?? node.capabilities ?? []).filter(
        (kind): kind is CapabilityKind => kind in palette.capability,
      );
      const chips: NetworkCapabilityChip[] = capabilityKinds
        .slice(0, 2)
        .map((kind) => ({
          text: label(locale, `capability.${kind}`),
          fill: palette.capability[kind].soft,
          color: palette.capability[kind].solid,
        }));
      if (capabilityKinds.length > 2) {
        chips.push({
          text: `+${capabilityKinds.length - 2}`,
          fill: palette.backgroundSoft,
          color: palette.textMuted,
        });
      }
      const style: NetworkMemberStyle = {
        x:
          cursorX +
          GROUP_PAD +
          col * (CARD_W + COL_GAP) +
          CARD_W / 2,
        y:
          cursorY +
          GROUP_HEADER +
          GROUP_PAD +
          row * (CARD_H + ROW_GAP) +
          CARD_H / 2,
        size: [CARD_W, CARD_H],
        cardFill: palette.surface,
        cardStroke: node.is_self ? palette.accent : palette.borderSoft,
        cardLineWidth: node.is_self ? 1.5 : 1,
        cardRadius: CARD_RADIUS,
        cardShadowColor: palette.shadowColor,
        cardShadowBlur: 10,
        cardShadowOffsetY: 2,
        avatarFill: node.is_self ? palette.accentSoft : tone.soft,
        avatarStroke: node.is_self ? palette.accent : tone.solid,
        avatarLineWidth: 2,
        avatarGlyph: Array.from(name.display.trim())[0]?.toUpperCase() ?? "?",
        avatarGlyphFill: node.is_self ? palette.accent : tone.solid,
        avatarSize: 14 * scale,
        presenceFill,
        presenceStroke: palette.surface,
        nameText: name.display,
        nameFill: palette.text,
        nameSize,
        nameWeight: 600,
        metaText: `${roleLabel} · ${presenceLabel}`,
        metaFill: palette.textMuted,
        metaSize,
        badgeText: node.is_self ? selfLabel : undefined,
        badgeFill: palette.accentSoft,
        badgeTextFill: palette.accent,
        badgeSize,
        chips,
        chipSize,
        fontFamily,
      };
      nodes.push({
        id: `${node.node_id}@${boundary.network_id}`,
        type: "network-member",
        combo: groupId,
        data: {
          nodeId: node.node_id,
          networkId: boundary.network_id,
        },
        style: style as unknown as NodeData["style"],
      });
    });

    const networkColor =
      networkColors[boundaryIndex % networkColors.length] ?? palette.accent;
    const groupStyle: NetworkGroupStyle = {
      x: cursorX + width / 2,
      y: cursorY + height / 2,
      size: [width, height],
      padding: [GROUP_HEADER + GROUP_PAD, GROUP_PAD, GROUP_PAD, GROUP_PAD],
      zIndex: 0,
      boxFill: palette.surface,
      boxStroke: palette.borderSoft,
      boxLineWidth: 1,
      boxRadius: 0,
      accentFill: networkColor,
      headerHeight: GROUP_HEADER,
      headerPad: 18,
      dividerFill: palette.borderSoft,
      titleText: boundary.name,
      titleFill: palette.text,
      titleSize,
      titleWeight: 600,
      countText: `${boundary.visible_member_count ?? members.length} ${label(locale, "topology.metric.nodes")}`,
      countFill: palette.textMuted,
      countSize,
      emptyText:
        members.length === 0 ? label(locale, "empty.topology") : undefined,
      emptyFill: palette.textMuted,
      emptySize,
      fontFamily,
    };
    combos.push({
      id: groupId,
      type: "network-group",
      data: { networkId: boundary.network_id },
      style: groupStyle as unknown as ComboData["style"],
    });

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
  for (const node of topologyNodes) {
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
      const state = connection.state;
      const active = state === "active";
      const stale = state === "stale";
      const style: NetworkEdgeStyle = {
        zIndex: 0.5,
        stroke: active
          ? palette.success
          : stale
            ? palette.warning
            : palette.borderStrong,
        lineWidth: active ? 1.75 : 1.5,
        lineDash: stale ? [5, 4] : undefined,
        strokeOpacity: stale ? 0.85 : 1,
        endArrow: true,
        endArrowSize: 9,
        endArrowType: "triangle",
        increasedLineWidthForHitTesting: 12,
        ...(active
          ? {
              halo: true,
              haloStroke: palette.success,
              haloLineWidth: 6,
              haloStrokeOpacity: 0.16,
            }
          : {}),
      };
      edges.push({
        id: `${connection.connection_id}@${boundary.network_id}`,
        source,
        target,
        type: "line",
        data: {
          connectionId: connection.connection_id,
          networkId: boundary.network_id,
        },
        style: style as unknown as EdgeData["style"],
      });
      summary.connections += 1;
      if (active) summary.activeConnections += 1;
    });
  });

  summary.networks = boundaries.length;
  summary.nodes = renderedNodeIds.size;
  return { data: { nodes, combos, edges }, summary };
}
