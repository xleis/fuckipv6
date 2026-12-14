import type {
  CapabilityKind,
  MembershipRole,
  NodeId,
  NodeNetworkSnapshot,
  NodePeerSnapshot,
  NodeRelayTrafficConnection,
  TopologyBoundary,
  TopologyConnection,
  TopologyConnectionState,
  TopologyNode,
  TopologyNodeHealth,
  TopologySnapshot,
} from "../../contracts/typescript/node-contract-v1";

/// Stable ring order shared with the domain capability model.
export const CAPABILITY_ORDER = [
  "coordinator",
  "relay",
  "exit",
  "file",
] as const satisfies readonly CapabilityKind[];

export const HEALTH_ORDER = [
  "healthy",
  "unknown",
  "degraded",
  "unreachable",
] as const satisfies readonly TopologyNodeHealth[];

export const CONNECTION_ORDER = [
  "active",
  "idle",
  "stale",
] as const satisfies readonly TopologyConnectionState[];

export type TopologyColorMode = "default" | "colorblind";

/// Encoding hues come from the shared design tokens (see
/// docs/DESIGN_SYSTEM.zh-CN.md, 色相预算): four data hues that deliberately avoid
/// the status colours, so a hue never reads as health. The literals below mirror
/// the light-theme token values and are only used before the stylesheet resolves.
const DATA_TOKENS = ["--data-1", "--data-2", "--data-3", "--data-4"] as const;
const DATA_FALLBACK = ["#3f6fa8", "#2f8a86", "#7a5fb0", "#b0577f"] as const;
const CAPABILITY_TOKENS: Record<CapabilityKind, string> = {
  coordinator: "--cap-coordinator",
  relay: "--cap-relay",
  exit: "--cap-exit",
  file: "--cap-file",
};
const CAPABILITY_FALLBACK: Record<CapabilityKind, string> = {
  coordinator: "#7a5fb0",
  relay: "#2f8a86",
  exit: "#3f6fa8",
  file: "#b0577f",
};
const NEUTRAL_FALLBACK = "#7d766c";

let tokenCache: { theme: string; values: Record<string, string> } | null = null;

/** Resolve the encoding tokens for the active theme (cached per theme flip). */
export function designTokens(): Record<string, string> {
  const root = typeof document === "undefined" ? null : document.documentElement;
  const theme = root?.dataset.theme ?? "";
  if (tokenCache && tokenCache.theme === theme) return tokenCache.values;
  const values: Record<string, string> = {};
  DATA_TOKENS.forEach((token, index) => {
    values[token] = readToken(root, token, DATA_FALLBACK[index]);
  });
  (Object.keys(CAPABILITY_TOKENS) as CapabilityKind[]).forEach((kind) => {
    values[CAPABILITY_TOKENS[kind]] = readToken(root, CAPABILITY_TOKENS[kind], CAPABILITY_FALLBACK[kind]);
  });
  values["--neutral"] = readToken(root, "--text-muted", NEUTRAL_FALLBACK);
  tokenCache = { theme, values };
  return values;
}

function readToken(root: HTMLElement | null, token: string, fallback: string): string {
  if (!root) return fallback;
  const value = getComputedStyle(root).getPropertyValue(token).trim();
  return value || fallback;
}

/// Okabe-Ito subset for the colour-blind mode: an accessibility override that
/// intentionally ships fixed hues so the pairing stays distinguishable in any
/// theme. Network identity is still carried by the dash pattern and the label.
const NETWORK_PALETTE_COLORBLIND = [
  "#0072b2",
  "#56b4e9",
  "#cc79a7",
  "#4a4a9c",
] as const;

const CAPABILITY_COLORS_COLORBLIND: Record<CapabilityKind, string> = {
  coordinator: "#4a4a9c",
  relay: "#009e73",
  exit: "#0072b2",
  file: "#cc79a7",
};


const NETWORK_DASHES = [
  "7 4",
  "2 3",
  "10 3 2 3",
  "4 3 1 3",
  "12 4",
  "3 2",
  "8 2 2 2 2 2",
  "5 5",
] as const;

export type NetworkVisual = {
  networkId: string;
  color: string;
  dash: string;
};

/** Deterministic, index-based network encoding: same snapshot, same visuals. */
export function networkVisuals(
  snapshot: TopologySnapshot,
  mode: TopologyColorMode = "default",
): Map<string, NetworkVisual> {
  const palette =
    mode === "colorblind" ? NETWORK_PALETTE_COLORBLIND : DATA_TOKENS.map((token) => designTokens()[token]);
  const visuals = new Map<string, NetworkVisual>();
  snapshot.boundaries.forEach((boundary, index) => {
    visuals.set(boundary.network_id, {
      networkId: boundary.network_id,
      color: palette[index % palette.length],
      dash: NETWORK_DASHES[index % NETWORK_DASHES.length],
    });
  });
  return visuals;
}

export function capabilityColor(
  capability: CapabilityKind,
  mode: TopologyColorMode = "default",
): string {
  return mode === "colorblind"
    ? CAPABILITY_COLORS_COLORBLIND[capability]
    : designTokens()[CAPABILITY_TOKENS[capability]];
}

export type CapabilitySegment = {
  capability: CapabilityKind;
  enabled: boolean;
  startAngle: number;
  endAngle: number;
  color: string;
};

/// Four fixed quadrants so an empty segment means "not observed", never "no
/// ring". The renderer draws disabled segments faint and dashed.
export function capabilitySegments(
  node: Pick<TopologyNode, "capabilities">,
  mode: TopologyColorMode = "default",
): CapabilitySegment[] {
  const enabled = new Set<CapabilityKind>(node.capabilities ?? []);
  return CAPABILITY_ORDER.map((capability, index) => ({
    capability,
    enabled: enabled.has(capability),
    startAngle: index * 90 - 90 + 4,
    endAngle: (index + 1) * 90 - 90 - 4,
    color: capabilityColor(capability, mode),
  }));
}

export type HealthShape = "circle" | "diamond" | "triangle" | "square";

export type HealthEncoding = {
  shape: HealthShape;
  glyph: string;
  tone: "good" | "warn" | "bad" | "unknown";
};

/// Health is encoded by shape *and* glyph, never by colour alone.
export function healthEncoding(health: TopologyNodeHealth): HealthEncoding {
  switch (health) {
    case "healthy":
      return { shape: "circle", glyph: "✓", tone: "good" };
    case "degraded":
      return { shape: "triangle", glyph: "!", tone: "warn" };
    case "unreachable":
      return { shape: "square", glyph: "×", tone: "bad" };
    case "unknown":
    default:
      return { shape: "diamond", glyph: "?", tone: "unknown" };
  }
}

export type TopologyPlacement = {
  nodeId: NodeId;
  anchorNetworkId: string;
  slot: number;
  x: number;
  y: number;
};

export type TopologyAnchor = {
  networkId: string;
  slot: number;
  x: number;
  y: number;
};

export type TopologyLayout = {
  width: number;
  height: number;
  anchors: TopologyAnchor[];
  placements: TopologyPlacement[];
};

export type TopologyConnectionCounts = Record<TopologyConnectionState, number>;

/// Reusable indexes for paths that used to scan every node × connection or
/// boundary × cluster pair on each render.
export type TopologyIndex = {
  nodesById: Map<NodeId, TopologyNode>;
  boundariesById: Map<string, TopologyBoundary>;
  connectionCountsByNode: Map<NodeId, TopologyConnectionCounts>;
  hiddenMembersByNetwork: Map<string, number>;
  searchFieldsByNode: Map<NodeId, { name: string; nodeId: string }>;
  source: {
    nodes: TopologyNode[];
    boundaries: TopologyBoundary[];
    connections: TopologyConnection[];
    clusters: NonNullable<TopologySnapshot["clusters"]>;
  };
};

function connectionCounts(): TopologyConnectionCounts {
  return { active: 0, idle: 0, stale: 0 };
}

export function createTopologyIndex(
  snapshot: TopologySnapshot,
  previous?: TopologyIndex | null,
): TopologyIndex {
  const cached = previous ?? undefined;
  const previousSource = cached?.source;
  const nodesById = new Map(
    snapshot.nodes.map((node) => [node.node_id, node]),
  );
  const boundariesById =
    cached !== undefined && previousSource?.boundaries === snapshot.boundaries
      ? cached.boundariesById
      : new Map(
          snapshot.boundaries.map((boundary) => [
            boundary.network_id,
            boundary,
          ]),
        );

  let sameNodeIds =
    cached !== undefined &&
    cached.nodesById.size === snapshot.nodes.length;
  if (sameNodeIds && cached !== undefined) {
    for (const node of snapshot.nodes) {
      if (!cached.nodesById.has(node.node_id)) {
        sameNodeIds = false;
        break;
      }
    }
  }
  const connectionCountsByNode =
    cached !== undefined &&
    previousSource?.connections === snapshot.connections &&
    sameNodeIds
      ? cached.connectionCountsByNode
      : (() => {
          const counts = new Map<NodeId, TopologyConnectionCounts>();
          for (const node of snapshot.nodes) {
            counts.set(node.node_id, connectionCounts());
          }
          for (const connection of snapshot.connections) {
            const from = counts.get(connection.from);
            if (from) from[connection.state] += 1;
            if (connection.to !== connection.from) {
              const to = counts.get(connection.to);
              if (to) to[connection.state] += 1;
            }
          }
          return counts;
        })();

  const searchFieldsByNode =
    cached !== undefined && previousSource?.nodes === snapshot.nodes
      ? cached.searchFieldsByNode
      : new Map(
          snapshot.nodes.map((node) => [
            node.node_id,
            {
              name: (node.display_name ?? "").toLocaleLowerCase(),
              nodeId: node.node_id.toLocaleLowerCase(),
            },
          ]),
        );
  const clusters = snapshot.clusters ?? [];
  const hiddenMembersByNetwork =
    cached !== undefined && previousSource?.clusters === clusters
      ? cached.hiddenMembersByNetwork
      : (() => {
          const hidden = new Map<string, number>();
          for (const cluster of clusters) {
            hidden.set(
              cluster.network_id,
              (hidden.get(cluster.network_id) ?? 0) +
                cluster.hidden_member_count,
            );
          }
          return hidden;
        })();

  return {
    nodesById,
    boundariesById,
    connectionCountsByNode,
    hiddenMembersByNetwork,
    searchFieldsByNode,
    source: {
      nodes: snapshot.nodes,
      boundaries: snapshot.boundaries,
      connections: snapshot.connections,
      clusters,
    },
  };
}

/**
 * Snapshot patches preserve unchanged array identities. Keying the last index
 * by the connection array lets a name/health refresh reuse all expensive
 * sub-indexes without reading a React ref during render.
 */
const topologyIndexesByConnections = new WeakMap<
  TopologyConnection[],
  TopologyIndex
>();

export function cachedTopologyIndex(snapshot: TopologySnapshot): TopologyIndex {
  const previous = topologyIndexesByConnections.get(snapshot.connections);
  const index = createTopologyIndex(snapshot, previous);
  topologyIndexesByConnections.set(snapshot.connections, index);
  return index;
}

/** Layout only depends on boundaries and node network membership, never on
 * connection traffic, so refreshes that only update health keep their frame. */
export function topologyLayoutKey(snapshot: TopologySnapshot): string {
  return `${snapshot.boundaries
    .map((boundary) => boundary.network_id)
    .join(",")}|${snapshot.nodes
    .map((node) => `${node.node_id}:${node.networks.map((network) => network.network_id).join("+")}`)
    .join(",")}`;
}

export const MAX_GRAPH_NODES = 80;
export const MAX_GRAPH_CONNECTIONS = 200;

export type TopologyGraphBudget = {
  nodes: TopologyNode[];
  connections: TopologyConnection[];
  hiddenNodes: number;
  hiddenConnections: number;
};

/** Bound SVG work while keeping every object available through the
 * virtualized list. Self and selected nodes stay visible when possible. */
export function topologyGraphBudget(
  snapshot: TopologySnapshot,
  selectedNodeIds: ReadonlySet<string> = new Set(),
  maxNodes = MAX_GRAPH_NODES,
  maxConnections = MAX_GRAPH_CONNECTIONS,
): TopologyGraphBudget {
  if (
    snapshot.nodes.length <= maxNodes &&
    snapshot.connections.length <= maxConnections
  ) {
    return {
      nodes: snapshot.nodes,
      connections: snapshot.connections,
      hiddenNodes: 0,
      hiddenConnections: 0,
    };
  }
  const priorities = new Map<string, number>();
  snapshot.nodes.forEach((node, index) => {
    let priority = index;
    if (node.is_self) priority -= snapshot.nodes.length + 2;
    if (selectedNodeIds.has(node.node_id)) priority -= snapshot.nodes.length + 1;
    priorities.set(node.node_id, priority);
  });
  const nodes = [...snapshot.nodes]
    .sort(
      (left, right) =>
        (priorities.get(left.node_id) ?? 0) -
          (priorities.get(right.node_id) ?? 0) ||
        left.node_id.localeCompare(right.node_id),
    )
    .slice(0, maxNodes);
  const visible = new Set(nodes.map((node) => node.node_id));
  const connections = snapshot.connections
    .filter(
      (connection) =>
        visible.has(connection.from) && visible.has(connection.to),
    )
    .slice(0, maxConnections);
  return {
    nodes,
    connections,
    hiddenNodes: snapshot.nodes.length - nodes.length,
    hiddenConnections: snapshot.connections.length - connections.length,
  };
}

export const TOPOLOGY_NODE_W = 216;
export const TOPOLOGY_NODE_H = 84;

const LAYER_TOP_PAD = 64;
const SIDE_PAD = 56;
const ROW_PITCH = 168;
const RANK_GAP = 40;
const COL_GAP = 40;
const ORDER_PASSES = 6;
const RANK_PRIORITY: Record<CapabilityKind, number> = {
  coordinator: 0,
  relay: 1,
  exit: 2,
  file: 3,
};

function isCoordinatorLike(node: TopologyNode): boolean {
  if ((node.capabilities ?? []).includes("coordinator")) return true;
  return node.networks.some((membership) => membership.role === "owner");
}

/// Shortest-path ranks from the coordinating tier downwards: a mesh is a set of
/// concentric reachability rings around the nodes that organise it, so rank =
/// hop distance reads correctly, unlike an orbit that hides who is reachable
/// through whom.
function assignRanks(
  nodes: TopologyNode[],
  adjacency: Map<NodeId, NodeId[]>,
  viewer: NodeId | undefined,
): Map<NodeId, number> {
  const ranks = new Map<NodeId, number>();
  const roots = nodes.filter(isCoordinatorLike).map((node) => node.node_id);
  if (roots.length === 0) {
    const self = nodes.find((node) => node.is_self)
      ?? (viewer !== undefined ? nodes.find((node) => node.node_id === viewer) : undefined);
    if (self) roots.push(self.node_id);
  }
  if (roots.length === 0) {
    // No coordinator and no self node: root at the best connected node, which
    // keeps the fan-out shallow instead of stacking everything in one row.
    const ranked = [...nodes].sort(
      (left, right) =>
        (adjacency.get(right.node_id)?.length ?? 0) - (adjacency.get(left.node_id)?.length ?? 0) ||
        left.node_id.localeCompare(right.node_id),
    );
    if (ranked.length > 0) roots.push(ranked[0].node_id);
  }
  roots.forEach((root) => ranks.set(root, 0));
  let frontier = roots;
  let depth = 0;
  while (frontier.length > 0) {
    depth += 1;
    const next: NodeId[] = [];
    for (const nodeId of frontier) {
      for (const neighbour of adjacency.get(nodeId) ?? []) {
        if (ranks.has(neighbour)) continue;
        ranks.set(neighbour, depth);
        next.push(neighbour);
      }
    }
    frontier = next;
  }
  const maxRank = Math.max(0, ...[...ranks.values()]);
  // Nodes with no path to the coordinating tier still need a place: park them
  // one ring below the deepest visible tier, ordered by node id for stability.
  const orphans = nodes
    .filter((node) => !ranks.has(node.node_id))
    .map((node) => node.node_id)
    .sort((left, right) => left.localeCompare(right));
  orphans.forEach((nodeId, index) => ranks.set(nodeId, maxRank + 1 + Math.floor(index / 8)));
  return ranks;
}

function capabilityRank(node: TopologyNode): number {
  const caps = node.capabilities ?? [];
  if (caps.length === 0) return CAPABILITY_ORDER.length;
  return Math.min(...caps.map((capability) => RANK_PRIORITY[capability] ?? CAPABILITY_ORDER.length));
}

/// Barycentre ordering (the sweep in Graphviz/dagre) run a few times in both
/// directions: cheap, deterministic, and enough to untangle the layered mesh.
function orderLayers(
  layers: Map<number, NodeId[]>,
  adjacency: Map<NodeId, NodeId[]>,
  nodeById: Map<NodeId, TopologyNode>,
): void {
  const ranks = [...layers.keys()].sort((left, right) => left - right);
  const indexOf = new Map<NodeId, number>();
  const stamp = () => {
    layers.forEach((ids) => ids.forEach((id, index) => indexOf.set(id, index)));
  };
  stamp();
  const primaryNetwork = (nodeId: NodeId): string =>
    nodeById.get(nodeId)?.networks[0]?.network_id ?? "";
  for (let pass = 0; pass < ORDER_PASSES; pass += 1) {
    const order = pass % 2 === 0 ? ranks : [...ranks].reverse();
    for (const rank of order) {
      const ids = layers.get(rank);
      if (!ids || ids.length < 2) continue;
      const barycentre = new Map<NodeId, number>();
      for (const id of ids) {
        const neighbours = (adjacency.get(id) ?? []).filter((neighbour) => neighbour !== id);
        const values = neighbours
          .map((neighbour) => indexOf.get(neighbour))
          .filter((value): value is number => value !== undefined);
        barycentre.set(id, values.length > 0 ? values.reduce((sum, value) => sum + value, 0) / values.length : indexOf.get(id) ?? 0);
      }
      ids.sort(
        (left, right) =>
          (barycentre.get(left) ?? 0) - (barycentre.get(right) ?? 0) ||
          capabilityRank(nodeById.get(left)!) - capabilityRank(nodeById.get(right)!) ||
          primaryNetwork(left).localeCompare(primaryNetwork(right)) ||
          left.localeCompare(right),
      );
      stamp();
    }
  }
}

/**
 * Hierarchical (dagre-style) layout: coordinating tier on top, one ring per
 * reachability hop, wide rings wrapped into several rows so a 80-node mesh
 * stays readable instead of turning into a single kilometre-wide band.
 *
 * `width`/`height` are only minimum bounds: the canvas is a world the user
 * pans and zooms, so its real size follows the node count.
 */
export function layoutTopology(
  snapshot: TopologySnapshot,
  width = 1200,
  height = 400,
): TopologyLayout {
  const nodes = snapshot.nodes;
  const nodeById = new Map(nodes.map((node) => [node.node_id, node]));
  const adjacency = new Map<NodeId, NodeId[]>();
  nodes.forEach((node) => adjacency.set(node.node_id, []));
  for (const connection of snapshot.connections) {
    if (connection.from === connection.to) continue;
    if (!adjacency.has(connection.from) || !adjacency.has(connection.to)) continue;
    adjacency.get(connection.from)!.push(connection.to);
    adjacency.get(connection.to)!.push(connection.from);
  }
  const ranks = assignRanks(nodes, adjacency, snapshot.viewer);
  const layers = new Map<number, NodeId[]>();
  for (const node of nodes) {
    const rank = ranks.get(node.node_id) ?? 0;
    const bucket = layers.get(rank);
    if (bucket) bucket.push(node.node_id);
    else layers.set(rank, [node.node_id]);
  }
  layers.forEach((ids) =>
    ids.sort(
      (left, right) =>
        capabilityRank(nodeById.get(left)!) - capabilityRank(nodeById.get(right)!) ||
        (nodeById.get(left)?.networks[0]?.network_id ?? "").localeCompare(
          nodeById.get(right)?.networks[0]?.network_id ?? "",
        ) ||
        left.localeCompare(right),
    ),
  );
  orderLayers(layers, adjacency, nodeById);

  type Row = { rank: number; ids: NodeId[] };
  const rows: Row[] = [];
  for (const rank of [...layers.keys()].sort((left, right) => left - right)) {
    const ids = layers.get(rank) ?? [];
    // Square-ish wrapping: a 3-wide rank stays on one row, a 60-wide rank
    // becomes a grid rather than one endless line.
    const perRow = Math.max(2, Math.min(8, Math.round(Math.sqrt(Math.max(ids.length, 1) * 2.4))));
    for (let index = 0; index < ids.length; index += perRow) {
      rows.push({ rank, ids: ids.slice(index, index + perRow) });
    }
  }
  const widest = rows.reduce((max, row) => Math.max(max, row.ids.length), 0);
  const worldWidth = Math.max(
    width,
    SIDE_PAD * 2 + widest * TOPOLOGY_NODE_W + Math.max(widest - 1, 0) * COL_GAP,
  );
  const placements: TopologyPlacement[] = [];
  const anchorNetworkOf = (nodeId: NodeId): string => {
    const node = nodeById.get(nodeId);
    return node?.networks[0]?.network_id ?? snapshot.boundaries[0]?.network_id ?? "";
  };
  let cursorY = LAYER_TOP_PAD;
  let previousRank: number | null = null;
  for (const row of rows) {
    if (previousRank !== null && row.rank !== previousRank) cursorY += RANK_GAP;
    previousRank = row.rank;
    const rowWidth = row.ids.length * TOPOLOGY_NODE_W + (row.ids.length - 1) * COL_GAP;
    const startX = (worldWidth - rowWidth) / 2;
    row.ids.forEach((nodeId, index) => {
      placements.push({
        nodeId,
        anchorNetworkId: anchorNetworkOf(nodeId),
        slot: index,
        x: startX + index * (TOPOLOGY_NODE_W + COL_GAP) + TOPOLOGY_NODE_W / 2,
        y: cursorY + TOPOLOGY_NODE_H / 2,
      });
    });
    cursorY += ROW_PITCH;
  }
  const worldHeight = Math.max(height, cursorY - ROW_PITCH + TOPOLOGY_NODE_H + LAYER_TOP_PAD);
  // Boundary anchors become the centroid of that network's members, which is
  // what the renderer needs for network labels and cluster badges.
  const sums = new Map<string, { x: number; y: number; count: number }>();
  for (const placement of placements) {
    const key = placement.anchorNetworkId;
    const entry = sums.get(key) ?? { x: 0, y: 0, count: 0 };
    entry.x += placement.x;
    entry.y += placement.y;
    entry.count += 1;
    sums.set(key, entry);
  }
  const anchors = snapshot.boundaries.map((boundary, slot) => {
    const entry = sums.get(boundary.network_id);
    return {
      networkId: boundary.network_id,
      slot,
      x: entry && entry.count > 0 ? entry.x / entry.count : worldWidth / 2,
      y: entry && entry.count > 0 ? entry.y / entry.count : worldHeight / 2,
    };
  });
  return {
    width: worldWidth,
    height: worldHeight,
    anchors,
    placements,
  };
}

export function activeConnections(
  snapshot: TopologySnapshot,
): TopologyConnection[] {
  return snapshot.connections.filter((connection) => connection.state === "active");
}

export type TopologyListNetwork = {
  networkId: string;
  name: string;
  role: MembershipRole;
  color: string;
  dash: string;
};

export type TopologyListRow = {
  nodeId: NodeId;
  name: string;
  isSelf: boolean;
  health: TopologyNodeHealth;
  healthEncoding: HealthEncoding;
  capabilities: CapabilityKind[];
  networks: TopologyListNetwork[];
  connections: Record<TopologyConnectionState, number>;
};

/// The traditional list is an equivalent view: same objects, same health,
/// same capability and network membership as the graph.
export function topologyListRows(
  snapshot: TopologySnapshot,
  mode: TopologyColorMode = "default",
  index: TopologyIndex = createTopologyIndex(snapshot),
): TopologyListRow[] {
  const visuals = networkVisuals(snapshot, mode);
  return snapshot.nodes.map((node) => {
    const connections = index.connectionCountsByNode.get(node.node_id) ?? connectionCounts();
    return {
      nodeId: node.node_id,
      name: node.display_name?.trim() || node.node_id,
      isSelf: node.is_self,
      health: node.health,
      healthEncoding: healthEncoding(node.health),
      capabilities: CAPABILITY_ORDER.filter((capability) =>
        (node.capabilities ?? []).includes(capability),
      ),
      networks: node.networks.map((network) => ({
        networkId: network.network_id,
        name:
          index.boundariesById.get(network.network_id)?.name ??
          network.network_id,
        role: network.role,
        color: visuals.get(network.network_id)?.color ?? designTokens()["--neutral"],
        dash: visuals.get(network.network_id)?.dash ?? "6 4",
      })),
      connections,
    };
  });
}

export type LegendItem = {
  id: string;
  labelKey: string;
  color?: string;
  dash?: string;
  shape?: HealthShape;
  glyph?: string;
  line?: "solid" | "dashed" | "dotted";
};

export type LegendSection = {
  id: "networks" | "capabilities" | "health" | "connections";
  titleKey: string;
  items: LegendItem[];
};

/// Legend entries are generated from the same functions that draw the canvas,
/// so the legend cannot drift from the encoding.
export function topologyLegend(
  snapshot: TopologySnapshot,
  mode: TopologyColorMode = "default",
): LegendSection[] {
  const visuals = networkVisuals(snapshot, mode);
  return [
    {
      id: "networks",
      titleKey: "topology.legend.networks",
      items: snapshot.boundaries.map((boundary) => ({
        id: boundary.network_id,
        labelKey: "",
        color: visuals.get(boundary.network_id)?.color,
        dash: visuals.get(boundary.network_id)?.dash,
      })),
    },
    {
      id: "capabilities",
      titleKey: "topology.legend.capabilities",
      items: CAPABILITY_ORDER.map((capability) => ({
        id: capability,
        labelKey: `capability.${capability}`,
        color: capabilityColor(capability, mode),
      })),
    },
    {
      id: "health",
      titleKey: "topology.legend.health",
      items: HEALTH_ORDER.map((health) => {
        const encoding = healthEncoding(health);
        return {
          id: health,
          labelKey: `topology.health.${health}`,
          shape: encoding.shape,
          glyph: encoding.glyph,
        };
      }),
    },
    {
      id: "connections",
      titleKey: "topology.legend.connections",
      items: [
        {
          id: "active",
          labelKey: "topology.connection.active",
          line: "solid" as const,
        },
        {
          id: "idle",
          labelKey: "topology.connection.idle",
          line: "dashed" as const,
        },
        {
          id: "stale",
          labelKey: "topology.connection.stale",
          line: "dotted" as const,
        },
      ],
    },
  ];
}

export function hiddenMemberCount(
  snapshot: TopologySnapshot,
  networkId: string,
  index: TopologyIndex = createTopologyIndex(snapshot),
): number {
  return index.hiddenMembersByNetwork.get(networkId) ?? 0;
}

export function connectionDash(state: TopologyConnectionState): string | undefined {
  switch (state) {
    case "active":
      return undefined;
    case "idle":
      return "6 5";
    case "stale":
      return "2 5";
  }
}

/* ---------------------------------------------------------------------------
 * Transport overlay: the topology snapshot only carries "these two nodes are
 * connected", never how. The peer table of the same node snapshot does: it
 * states per peer whether the path is direct P2P or relayed, plus RTT, loss,
 * endpoints and the assigned member addresses. Merging the two is what turns
 * the picture into something that answers "为什么这条链路慢/走中继".
 * ------------------------------------------------------------------------- */

export type TopologyLinkKind = "p2p" | "relay" | "unknown";

export type TopologyNodeHint = {
  ipv4: string | null;
  ipv6: string | null;
  rttMs: number | null;
  rttVariationMs: number | null;
  lossRate: number | null;
  online: boolean | null;
  p2pActive: boolean | null;
  p2pHealthy: boolean | null;
  endpoints: string[];
  networkNames: string[];
  relayBytes: number;
  isSelf: boolean;
};

export type TopologyGraphHints = {
  selfNodeId: NodeId | null;
  nodes: Map<NodeId, TopologyNodeHint>;
  links: Map<string, TopologyLinkKind>;
  linkLatency: Map<string, number | null>;
  linkVia: Map<string, NodeId[]>;
};

export type TopologyGraphLink = {
  id: string;
  from: NodeId;
  to: NodeId;
  kind: TopologyLinkKind;
  state: TopologyConnectionState;
  rttMs: number | null;
  viaNodeIds: NodeId[];
  networkIds: string[];
  derived: boolean;
};

/// Undirected pair key; both ends are sorted so a lookup works whichever
/// direction the服务端 happened to record the edge in.
export function topologyPairKey(left: NodeId, right: NodeId): string {
  return left <= right ? `${left}|${right}` : `${right}|${left}`;
}

const NODE_ID_PREFIX = "node_";

function nodeIdCandidates(externalId: string): string[] {
  return externalId.startsWith(NODE_ID_PREFIX)
    ? [externalId, externalId.slice(NODE_ID_PREFIX.length)]
    : [`${NODE_ID_PREFIX}${externalId}`, externalId];
}

function blankHint(isSelf: boolean): TopologyNodeHint {
  return {
    ipv4: null,
    ipv6: null,
    rttMs: null,
    rttVariationMs: null,
    lossRate: null,
    online: null,
    p2pActive: null,
    p2pHealthy: null,
    endpoints: [],
    networkNames: [],
    relayBytes: 0,
    isSelf,
  };
}

export type TopologyTransportInput = {
  topology: TopologySnapshot;
  peers?: readonly NodePeerSnapshot[] | null;
  relayConnections?: readonly NodeRelayTrafficConnection[] | null;
  networks?: readonly NodeNetworkSnapshot[] | null;
};

/**
 * Join the transport evidence (peers, relay connections, own network
 * assignments) onto the topology node ids. Missing arrays degrade to address
 * and latency being absent: the graph still renders from the topology alone.
 */
export function buildTopologyGraphHints(input: TopologyTransportInput): TopologyGraphHints {
  const { topology } = input;
  const byAnyId = new Map<string, NodeId>();
  const selfNode = topology.nodes.find((node) => node.is_self);
  const selfNodeId = topology.viewer ?? selfNode?.node_id ?? null;
  for (const node of topology.nodes) {
    byAnyId.set(node.node_id, node.node_id);
    if (node.node_id.startsWith(NODE_ID_PREFIX)) {
      byAnyId.set(node.node_id.slice(NODE_ID_PREFIX.length), node.node_id);
    }
  }
  const nodes = new Map<NodeId, TopologyNodeHint>();
  if (selfNodeId) nodes.set(selfNodeId, blankHint(true));
  const links = new Map<string, TopologyLinkKind>();
  const linkLatency = new Map<string, number | null>();
  const addressToNode = new Map<string, NodeId>();
  const networkNameById = new Map(
    topology.boundaries.map((boundary) => [boundary.network_id, boundary.name]),
  );
  const networkIdByName = new Map(
    topology.boundaries.map((boundary) => [boundary.name, boundary.network_id]),
  );

  // Own addresses come from the network table, keyed by network name.
  for (const network of input.networks ?? []) {
    if (!selfNodeId) break;
    const hint = nodes.get(selfNodeId) ?? blankHint(true);
    hint.ipv4 = hint.ipv4 ?? network.assigned_ipv4 ?? null;
    hint.ipv6 = hint.ipv6 ?? network.assigned_ipv6 ?? null;
    if (network.name) hint.networkNames = [...new Set([...hint.networkNames, network.name])];
    nodes.set(selfNodeId, hint);
    if (network.assigned_ipv4) addressToNode.set(network.assigned_ipv4, selfNodeId);
    if (network.assigned_ipv6) addressToNode.set(network.assigned_ipv6, selfNodeId);
  }

  for (const peer of input.peers ?? []) {
    const nodeId =
      byAnyId.get(peer.peer_id) ??
      nodeIdCandidates(peer.peer_id).map((candidate) => byAnyId.get(candidate)).find(Boolean) ??
      null;
    if (!nodeId) continue;
    const hint = nodes.get(nodeId) ?? blankHint(false);
    hint.ipv6 = hint.ipv6 ?? peer.virtual_ipv6 ?? null;
    hint.ipv4 = hint.ipv4 ?? peer.virtual_ipv4 ?? null;
    hint.rttMs = peer.rtt_us != null ? Math.round(peer.rtt_us / 100) / 10 : hint.rttMs;
    hint.rttVariationMs =
      peer.rtt_variation_us != null ? Math.round(peer.rtt_variation_us / 100) / 10 : hint.rttVariationMs;
    hint.lossRate = peer.loss_rate ?? hint.lossRate;
    hint.online = peer.online ?? hint.online;
    hint.p2pActive = peer.p2p_active ?? hint.p2pActive;
    hint.p2pHealthy = peer.p2p_healthy ?? hint.p2pHealthy;
    hint.endpoints = peer.endpoints?.slice(0, 3) ?? hint.endpoints;
    if (peer.network_name) {
      hint.networkNames = [...new Set([...hint.networkNames, peer.network_name])];
    }
    nodes.set(nodeId, hint);
    if (peer.virtual_ipv6) addressToNode.set(peer.virtual_ipv6, nodeId);
    if (peer.virtual_ipv4) addressToNode.set(peer.virtual_ipv4, nodeId);
    if (!selfNodeId || nodeId === selfNodeId) continue;
    const key = topologyPairKey(selfNodeId, nodeId);
    links.set(key, peer.p2p_active ? "p2p" : "relay");
    linkLatency.set(key, hint.rttMs);
  }

  const relayCandidatesByNetwork = new Map<string, NodeId[]>();
  for (const node of topology.nodes) {
    for (const membership of node.networks) {
      if (!(node.capabilities ?? []).includes("relay") && !isCoordinatorLike(node)) continue;
      const list = relayCandidatesByNetwork.get(membership.network_id) ?? [];
      list.push(node.node_id);
      relayCandidatesByNetwork.set(membership.network_id, list);
    }
  }
  const linkVia = new Map<string, NodeId[]>();

  // Live relay forwarding proves the path is relayed even when the peer table
  // is stale, and names the node doing the forwarding when we can resolve it.
  for (const relay of input.relayConnections ?? []) {
    const from = addressToNode.get(relay.source_ip) ?? null;
    const to = addressToNode.get(relay.destination_ip) ?? null;
    if (!from || !to || from === to) continue;
    const key = topologyPairKey(from, to);
    const known = links.get(key);
    if (known !== "p2p") links.set(key, "relay");
    const networkId = networkIdByName.get(relay.network_name) ?? null;
    const via = (networkId ? relayCandidatesByNetwork.get(networkId) ?? [] : [])
      .filter((candidate) => candidate !== from && candidate !== to)
      .slice(0, 1);
    if (via.length > 0) linkVia.set(key, via);
    for (const nodeId of [from, to]) {
      const hint = nodes.get(nodeId) ?? blankHint(nodeId === selfNodeId);
      hint.relayBytes += relay.bytes ?? 0;
      nodes.set(nodeId, hint);
    }
  }

  // A peer reached through a relay almost always traverses the coordinator or a
  // relay host of that network, so fall back to that when the flow table has no
  // matching pair (the common case for a freshly relayed member).
  if (selfNodeId) {
    for (const [nodeId, hint] of nodes) {
      if (nodeId === selfNodeId || hint.p2pActive !== false) continue;
      const key = topologyPairKey(selfNodeId, nodeId);
      if (linkVia.has(key)) continue;
      const networkId = topology.nodes
        .find((node) => node.node_id === nodeId)
        ?.networks.find((membership) => !networkNameById.size || true)?.network_id;
      const via = (networkId ? relayCandidatesByNetwork.get(networkId) ?? [] : [])
        .filter((candidate) => candidate !== selfNodeId && candidate !== nodeId)
        .slice(0, 1);
      if (via.length > 0) linkVia.set(key, via);
    }
  }

  return { selfNodeId, nodes, links, linkLatency, linkVia };
}

function commonNetworkIds(left: TopologyNode | undefined, right: TopologyNode | undefined): string[] {
  if (!left || !right) return [];
  const rightIds = new Set(right.networks.map((membership) => membership.network_id));
  const shared = left.networks
    .map((membership) => membership.network_id)
    .filter((networkId) => rightIds.has(networkId));
  return shared.length > 0 ? [...new Set(shared)] : left.networks.map((m) => m.network_id);
}

/**
 * The edges to draw. Server-declared connections win; when a snapshot has no
 * connection list yet (single-node view, older nodes) the peer transport table
 * still describes a real mesh, so the links are derived from it and flagged.
 */
export function buildTopologyGraphLinks(
  snapshot: TopologySnapshot,
  hints: TopologyGraphHints,
): TopologyGraphLink[] {
  const nodeById = new Map(snapshot.nodes.map((node) => [node.node_id, node]));
  const links: TopologyGraphLink[] = [];
  const seen = new Set<string>();
  for (const connection of snapshot.connections) {
    if (connection.from === connection.to) continue;
    if (!nodeById.has(connection.from) || !nodeById.has(connection.to)) continue;
    const key = topologyPairKey(connection.from, connection.to);
    if (seen.has(key)) continue;
    seen.add(key);
    const kind = hints.links.get(key) ?? inferLinkKind(connection, hints, nodeById);
    links.push({
      id: connection.connection_id,
      from: connection.from,
      to: connection.to,
      kind,
      state: connection.state,
      rttMs: hints.linkLatency.get(key) ?? null,
      viaNodeIds: hints.linkVia.get(key) ?? [],
      networkIds: connection.networks?.length
        ? connection.networks
        : commonNetworkIds(nodeById.get(connection.from), nodeById.get(connection.to)),
      derived: false,
    });
  }
  if (links.length > 0 || !hints.selfNodeId) return links;
  const selfNodeId = hints.selfNodeId;
  for (const [nodeId, hint] of hints.nodes) {
    if (nodeId === selfNodeId || !nodeById.has(nodeId)) continue;
    const key = topologyPairKey(selfNodeId, nodeId);
    if (seen.has(key)) continue;
    seen.add(key);
    links.push({
      id: `derived:${key}`,
      from: selfNodeId,
      to: nodeId,
      kind: hint.p2pActive === false ? "relay" : hint.p2pActive === true ? "p2p" : "unknown",
      state: hint.online === false ? "stale" : hint.online ? "active" : "idle",
      rttMs: hint.rttMs,
      viaNodeIds: hints.linkVia.get(key) ?? [],
      networkIds: nodeById.get(selfNodeId)
        ? commonNetworkIds(nodeById.get(selfNodeId), nodeById.get(nodeId))
        : [],
      derived: true,
    });
  }
  return links.sort(
    (left, right) => left.kind.localeCompare(right.kind) || left.from.localeCompare(right.from) ||
      left.to.localeCompare(right.to),
  );
}

function inferLinkKind(
  connection: TopologyConnection,
  hints: TopologyGraphHints,
  nodeById: Map<NodeId, TopologyNode>,
): TopologyLinkKind {
  const endpoints = [connection.from, connection.to];
  const selfKnown = hints.selfNodeId !== null && endpoints.includes(hints.selfNodeId);
  const other = endpoints.find((nodeId) => nodeId !== hints.selfNodeId);
  const hint = other ? hints.nodes.get(other) : undefined;
  if (selfKnown && hint) {
    if (hint.p2pActive === true) return "p2p";
    if (hint.p2pActive === false) return "relay";
  }
  // Peer-to-peer edges we did not measure ourselves: report them as unknown
  // rather than inventing a transport the API never claimed.
  void nodeById;
  return "unknown";
}
