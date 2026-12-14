import {
  startTransition,
  useCallback,
  useDeferredValue,
  useEffect,
  memo,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type JSX,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent,
  type CSSProperties,
} from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  AlertTriangle,
  Info,
  List,
  LoaderCircle,
  LocateFixed,
  Minus,
  MoreHorizontal,
  Network,
  Pause,
  Play,
  Plus,
  Pin,
  PinOff,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import type {
  CapabilityKind,
  MemberLifecycleAction,
  NetworkMember,
  NodeNetworkSnapshot,
  NodePeerSnapshot,
  NodeRelayTrafficConnection,
  TopologyConnection,
  TopologyConnectionState,
  TopologyNode,
  TopologySnapshot,
} from "../../../contracts/typescript/node-contract-v1";
import { label } from "../contract/invariants";
import { tr } from "../i18n";
import {
  CAPABILITY_ORDER,
  CONNECTION_ORDER,
  HEALTH_ORDER,
  capabilityColor,
  capabilitySegments,
  connectionDash,
  cachedTopologyIndex,
  createTopologyIndex,
  healthEncoding,
  hiddenMemberCount,
  layoutTopology,
  networkVisuals,
  topologyGraphBudget,
  topologyLayoutKey,
  topologyListRows,
  buildTopologyGraphHints,
  buildTopologyGraphLinks,
  TOPOLOGY_NODE_H,
  TOPOLOGY_NODE_W,
  type HealthEncoding,
  type NetworkVisual,
  type TopologyGraphHints,
  type TopologyLinkKind,
  type TopologyNodeHint,
  type TopologyColorMode,
  type TopologyConnectionCounts,
  type TopologyIndex,
  type TopologyLayout,
  type TopologyPlacement,
  designTokens,
} from "../topology";
import {
  applyFixedTopologyPositions,
  clampTopologyNodePosition,
  clearPersistedTopologyPositions,
  loadPersistedTopologyPositions,
  savePersistedTopologyPositions,
  type TopologyFixedPositions,
  type TopologyNodePosition,
} from "../topology-layout-persistence";
import {
  EMPTY_TOPOLOGY_FILTERS,
  filteredTopologySnapshot,
  type BatchMemberAction,
  type TopologyFilters,
} from "../topology-actions";
import {
  topologyConditionCopy,
  topologyPresentation,
  type TopologyPresentation,
  type TopologyPresentationSignals,
} from "../topology-presentation";
import { nodeAvatar } from "../node-avatar";
import "../topology-styles.css";

type Props = {
  topology: TopologySnapshot | null;
  locale: Locale;
  presentationSignals?: TopologyPresentationSignals;
  emptyDetailKey?: string;
  filters?: TopologyFilters;
  onFiltersChange?: (filters: TopologyFilters) => void;
  selectedNodeIds?: ReadonlySet<string>;
  onToggleNode?: (nodeId: string) => void;
  onOpenNode?: (nodeId: string) => void;
  networkId?: string | null;
  membersByNodeId?: ReadonlyMap<string, NetworkMember>;
  lifecycleActions?: (nodeId: string) => MemberLifecycleAction[];
  onPrepareLifecycle?: (nodeId: string, action: BatchMemberAction) => void;
  onClearSelection?: () => void;
  onSelectNetwork?: (networkId: string) => void;
  selectionNotice?: string;
  /// 本机传输证据（peers / relay 会话 / 自身网段地址），供连线标签与节点 IP 使用。
  peers?: readonly NodePeerSnapshot[] | null;
  relayConnections?: readonly NodeRelayTrafficConnection[] | null;
  networks?: readonly NodeNetworkSnapshot[] | null;
};

const EMPTY_GRAPH_HINTS: TopologyGraphHints = {
  selfNodeId: null,
  nodes: new Map<string, TopologyNodeHint>(),
  links: new Map<string, TopologyLinkKind>(),
  linkLatency: new Map<string, number | null>(),
  linkVia: new Map<string, string[]>(),
};

function TopologyPresentationNotices({
  presentation,
  locale,
  emptyDetailKey,
}: {
  presentation: TopologyPresentation;
  locale: Locale;
  emptyDetailKey?: string;
}) {
  const conditions = presentation.canRender ? presentation.conditions : [presentation.kind];
  return (
    <div className="topology-state-notices">
      {conditions
        .filter((condition) => condition !== "ready")
        .map((condition) => {
          const copy = topologyConditionCopy(condition);
          const Icon =
            copy.tone === "danger"
              ? AlertTriangle
              : condition === "refreshing" || condition === "initial_loading"
                ? LoaderCircle
                : copy.tone === "warn"
                  ? ShieldAlert
                  : condition === "partial"
                    ? RefreshCw
                    : Info;
          return (
            <div
              className={`state-notice ${copy.tone}`}
              data-topology-state={condition}
              key={condition}
              role={copy.tone === "danger" ? "alert" : "status"}
            >
              <Icon
                className={
                  condition === "refreshing" || condition === "initial_loading"
                    ? "spin"
                    : undefined
                }
                size={17}
                aria-hidden="true"
              />
              <div>
                <strong>{label(locale, copy.titleKey)}</strong>
                <p>{label(locale, condition === "empty" && emptyDetailKey ? emptyDetailKey : copy.detailKey)}</p>
              </div>
            </div>
          );
        })}
    </div>
  );
}

type HoverState = {
  nodeId: string;
  x: number;
  y: number;
};

type NodeMenuState = {
  nodeId: string;
  x: number;
  y: number;
  layoutPosition?: TopologyNodePosition;
};

const NODE_STATUS_RADIUS = 10;
const MEMBERSHIP_ROLES = ["owner", "administrator", "member"] as const;
const NARROW_VIEWPORT_QUERY = "(max-width: 600px)";
const TOUCH_LONG_PRESS_MS = 450;
const TOUCH_MOVE_TOLERANCE_PX = 8;
const ZOOM_MIN = 0.35;
const ZOOM_MAX = 2.6;
const ZOOM_STEP = 1.25;
const EMPTY_SELECTED_NODE_IDS: ReadonlySet<string> = new Set();

type TopologyViewMode = "graph" | "list";

function subscribeNarrowViewport(onChange: () => void): () => void {
  if (typeof window.matchMedia !== "function") return () => {};
  const media = window.matchMedia(NARROW_VIEWPORT_QUERY);
  if (typeof media.addEventListener === "function") {
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }
  media.addListener(onChange);
  return () => media.removeListener(onChange);
}

function narrowViewportSnapshot(): boolean {
  return typeof window.matchMedia === "function"
    ? window.matchMedia(NARROW_VIEWPORT_QUERY).matches
    : false;
}

function useNarrowViewport(): boolean {
  return useSyncExternalStore(
    subscribeNarrowViewport,
    narrowViewportSnapshot,
    () => false,
  );
}

function useTouchLongPress(
  onLongPress: (nodeId: string, x: number, y: number) => void,
) {
  const timerRef = useRef<number | null>(null);
  const originRef = useRef<{
    nodeId: string;
    x: number;
    y: number;
  } | null>(null);
  const suppressedNodeRef = useRef<string | null>(null);

  const cancel = useCallback(function cancelLongPress(): void {
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = null;
    originRef.current = null;
    document.removeEventListener("scroll", cancelLongPress, true);
  }, []);

  const start = useCallback(
    (event: ReactPointerEvent<Element>, nodeId: string): void => {
      if (event.pointerType === "mouse" || event.button !== 0) return;
      cancel();
      const target = event.currentTarget;
      originRef.current = { nodeId, x: event.clientX, y: event.clientY };
      document.addEventListener("scroll", cancel, true);
      timerRef.current = window.setTimeout(() => {
        const origin = originRef.current;
        if (!origin || origin.nodeId !== nodeId) return;
        suppressedNodeRef.current = nodeId;
        (target as HTMLElement).focus({ preventScroll: true });
        onLongPress(nodeId, origin.x, origin.y);
        cancel();
      }, TOUCH_LONG_PRESS_MS);
    },
    [cancel, onLongPress],
  );

  const move = useCallback(
    (event: ReactPointerEvent<Element>): void => {
      const origin = originRef.current;
      if (!origin) return;
      if (
        Math.hypot(event.clientX - origin.x, event.clientY - origin.y) >
        TOUCH_MOVE_TOLERANCE_PX
      ) {
        cancel();
      }
    },
    [cancel],
  );

  const consumeActivation = useCallback((nodeId: string): boolean => {
    if (suppressedNodeRef.current !== nodeId) return false;
    suppressedNodeRef.current = null;
    return true;
  }, []);

  useEffect(() => () => cancel(), [cancel]);

  return { start, move, end: cancel, consumeActivation };
}

function polar(cx: number, cy: number, radius: number, angleDegrees: number) {
  const angle = (angleDegrees * Math.PI) / 180;
  return { x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle) };
}

function arcPath(
  cx: number,
  cy: number,
  radius: number,
  startAngle: number,
  endAngle: number,
): string {
  const start = polar(cx, cy, radius, startAngle);
  const end = polar(cx, cy, radius, endAngle);
  const largeArc = endAngle - startAngle > 180 ? 1 : 0;
  return `M ${start.x} ${start.y} A ${radius} ${radius} 0 ${largeArc} 1 ${end.x} ${end.y}`;
}

function nodeName(node: TopologyNode): string {
  return node.display_name?.trim() || node.node_id;
}

function membershipFor(node: TopologyNode, networkId: string | null | undefined) {
  return (
    node.networks.find((network) => network.network_id === networkId) ??
    node.networks[0]
  );
}

function nodeRoleText(
  locale: Locale,
  node: TopologyNode,
  networkId: string | null | undefined,
): string {
  const membership = membershipFor(node, networkId);
  return membership
    ? label(locale, `join_request.role.${membership.role}`)
    : label(locale, "common.not_available");
}

function nodeCapabilityText(
  locale: Locale,
  node: TopologyNode,
  member: NetworkMember | undefined,
): string {
  const capabilities = node.capabilities ?? member?.capabilities;
  if (capabilities == null) {
    return label(locale, "member_directory.capabilities_unknown");
  }
  if (capabilities.length === 0) return label(locale, "common.none");
  return capabilities
    .map((capability) => label(locale, `capability.${capability}`))
    .join(label(locale, "common.list_separator"));
}

function healthLabel(locale: Locale, health: TopologyNode["health"]): string {
  return label(locale, `topology.health.${health}`);
}

function nodeRelationshipText(
  locale: Locale,
  nodeId: string,
  index: TopologyIndex,
): string {
  const counts: TopologyConnectionCounts = index.connectionCountsByNode.get(
    nodeId,
  ) ?? { active: 0, idle: 0, stale: 0 };
  const summary = CONNECTION_ORDER.filter((state) => counts[state] > 0)
    .map(
      (state) =>
        `${label(locale, `topology.connection.${state}`)} ${counts[state]}`,
    )
    .join(label(locale, "common.list_separator"));
  return summary || label(locale, "topology.aria.no_connections");
}

function nodeAriaLabel(
  locale: Locale,
  node: TopologyNode,
  networkNames: Map<string, string>,
  index: TopologyIndex,
): string {
  const capabilities = nodeCapabilityText(locale, node, undefined);
  const networks = node.networks
    .map(
      (network) =>
        `${networkNames.get(network.network_id) ?? network.network_id} (${label(
          locale,
          `join_request.role.${network.role}`,
        )})`,
    )
    .join(label(locale, "common.list_separator"));
  const relationships = nodeRelationshipText(locale, node.node_id, index);
  return `${nodeName(node)} · ${healthLabel(locale, node.health)} · ${capabilities} · ${networks} · ${label(locale, "topology.aria.relationships")}: ${relationships}`;
}

function rectPosition(rect: DOMRect): { x: number; y: number } {
  return {
    x: rect.left + Math.max(8, rect.width / 2),
    y: rect.top + Math.max(8, rect.height / 2),
  };
}

function clampOverlayPosition(
  x: number,
  y: number,
  width: number,
  height: number,
): { x: number; y: number } {
  const margin = 12;
  const viewportWidth = window.innerWidth || 1024;
  const viewportHeight = window.innerHeight || 768;
  return {
    x: Math.max(margin, Math.min(x, viewportWidth - width - margin)),
    y: Math.max(margin, Math.min(y, viewportHeight - height - margin)),
  };
}

function HealthBadge({
  encoding,
  x,
  y,
}: {
  encoding: HealthEncoding;
  x: number;
  y: number;
}) {
  const common = {
    className: `topology-health-badge ${encoding.tone}`,
    "aria-hidden": true,
  } as const;
  return (
    <g transform={`translate(${x} ${y})`} {...common}>
      {encoding.shape === "circle" && <circle r="7" />}
      {encoding.shape === "square" && (
        <rect x="-6" y="-6" width="12" height="12" rx="2" />
      )}
      {encoding.shape === "diamond" && (
        <path d="M 0 -7 L 7 0 L 0 7 L -7 0 Z" />
      )}
      {encoding.shape === "triangle" && <path d="M 0 -7 L 7 6 L -7 6 Z" />}
      <text x="0" y="0.5" textAnchor="middle" dominantBaseline="middle">
        {encoding.glyph}
      </text>
    </g>
  );
}

function HealthBadgeInline({
  health,
}: {
  health: TopologyNode["health"];
}): JSX.Element {
  const encoding = healthEncoding(health);
  return (
    <span className={`topology-health-inline ${encoding.tone}`}>
      <svg viewBox="-8 -8 16 16" aria-hidden="true">
        {encoding.shape === "circle" && <circle r="7" />}
        {encoding.shape === "square" && (
          <rect x="-6" y="-6" width="12" height="12" rx="2" />
        )}
        {encoding.shape === "diamond" && (
          <path d="M 0 -7 L 7 0 L 0 7 L -7 0 Z" />
        )}
        {encoding.shape === "triangle" && <path d="M 0 -7 L 7 6 L -7 6 Z" />}
        <text x="0" y="0.5" textAnchor="middle" dominantBaseline="middle">
          {encoding.glyph}
        </text>
      </svg>
    </span>
  );
}

function NodeHoverCard({
  node,
  member,
  locale,
  networkId,
  hint,
  x,
  y,
}: {
  node: TopologyNode;
  member: NetworkMember | undefined;
  locale: Locale;
  networkId: string | null;
  hint?: TopologyNodeHint | null;
  x: number;
  y: number;
}) {
  const membership = membershipFor(node, networkId);
  const presence = membership?.presence ?? member?.presence;
  return (
    <section
      className="topology-node-hover"
      role="tooltip"
      style={{ left: x, top: y }}
    >
      <div className="topology-node-hover-heading">
        <strong>{nodeName(node)}</strong>
        <span className={`status-pill ${healthEncoding(node.health).tone}`}>
          {healthLabel(locale, node.health)}
        </span>
      </div>
      <dl>
        <div>
          <dt>{label(locale, "topology.hover.role")}</dt>
          <dd>{nodeRoleText(locale, node, networkId)}</dd>
        </div>
        <div>
          <dt>{label(locale, "topology.hover.capabilities")}</dt>
          <dd>{nodeCapabilityText(locale, node, member)}</dd>
        </div>
        {hint?.ipv6 ? (
          <div>
            <dt>IPv6</dt>
            <dd>
              <code>{hint.ipv6}</code>
            </dd>
          </div>
        ) : null}
        {hint?.ipv4 ? (
          <div>
            <dt>IPv4</dt>
            <dd>
              <code>{hint.ipv4}</code>
            </dd>
          </div>
        ) : null}
        {hint && (hint.rttMs ?? 0) > 0 ? (
          <div>
            <dt>{label(locale, "overview.connections.latency")}</dt>
            <dd>
              {formatLatencyText(locale, hint.rttMs) ?? ""}
              {hint.lossRate
                ? ` · ${label(locale, "exit_quality.p2p_health")}: ${
                    hint.p2pHealthy
                      ? label(locale, "status.peer.online")
                      : label(locale, "common.not_available")
                  }`
                : ""}
            </dd>
          </div>
        ) : null}
        <div>
          <dt>{label(locale, "topology.hover.health")}</dt>
          <dd>
            {healthLabel(locale, node.health)}
            {presence
              ? ` · ${label(locale, `member_directory.presence.${presence.state}`)}`
              : ""}
          </dd>
        </div>
      </dl>
      <p>{label(locale, "topology.hover.hint")}</p>
    </section>
  );
}

function NodeActionMenu({
  node,
  locale,
  selected,
  lifecycleActions,
  layoutPinned,
  layoutPosition,
  x,
  y,
  menuRef,
  onOpen,
  onToggle,
  onPrepareLifecycle,
  onPinLayout,
  onClose,
}: {
  node: TopologyNode;
  locale: Locale;
  selected: boolean;
  lifecycleActions: MemberLifecycleAction[];
  layoutPinned: boolean;
  layoutPosition?: TopologyNodePosition;
  x: number;
  y: number;
  menuRef: React.RefObject<HTMLDivElement | null>;
  onOpen(nodeId: string): void;
  onToggle(nodeId: string): void;
  onPrepareLifecycle(nodeId: string, action: BatchMemberAction): void;
  onPinLayout(nodeId: string, position: TopologyNodePosition): void;
  onClose(restoreFocus?: boolean): void;
}) {
  function menuItems(menu: HTMLDivElement): HTMLButtonElement[] {
    return [
      ...menu.querySelectorAll<HTMLButtonElement>(
        'button[role="menuitem"]:not([aria-disabled="true"])',
      ),
    ];
  }

  function handleMenuKey(event: ReactKeyboardEvent<HTMLDivElement>): void {
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
    const items = menuItems(event.currentTarget);
    if (items.length === 0) return;
    event.preventDefault();
    const currentIndex = items.indexOf(document.activeElement as HTMLButtonElement);
    let nextIndex = 0;
    if (event.key === "End") nextIndex = items.length - 1;
    else if (event.key === "ArrowUp") {
      nextIndex = currentIndex <= 0 ? items.length - 1 : currentIndex - 1;
    } else if (event.key === "ArrowDown") {
      nextIndex = currentIndex < 0 || currentIndex === items.length - 1
        ? 0
        : currentIndex + 1;
    }
    items[nextIndex]?.focus();
  }

  return (
    <div
      ref={menuRef}
      className="topology-node-menu"
      role="menu"
      aria-orientation="vertical"
      aria-label={tr(locale, "topology.menu.label", { name: nodeName(node) })}
      style={{ left: x, top: y }}
      tabIndex={-1}
      onKeyDown={handleMenuKey}
      onContextMenu={(event) => event.preventDefault()}
    >
      <div className="topology-node-menu-heading">
        <strong>{nodeName(node)}</strong>
        <code>{node.node_id}</code>
      </div>
      <button
        type="button"
        role="menuitem"
        onClick={() => {
          onClose(false);
          onOpen(node.node_id);
        }}
      >
        {label(locale, "topology.menu.open")}
      </button>
      <button
        type="button"
        role="menuitem"
        onClick={() => {
          onClose(false);
          onToggle(node.node_id);
        }}
      >
        {label(
          locale,
          selected ? "topology.menu.unselect" : "topology.menu.select",
        )}
      </button>
      {layoutPosition ? (
        <button
          type="button"
          role="menuitem"
          onClick={() => {
            onClose(false);
            onPinLayout(node.node_id, layoutPosition);
          }}
        >
          <Pin size={13} aria-hidden="true" />
          {label(
            locale,
            layoutPinned
              ? "topology.menu.update_layout"
              : "topology.menu.pin_layout",
          )}
        </button>
      ) : null}
      <div className="topology-node-menu-separator" role="separator" />
      <div className="topology-node-menu-label">
        <ShieldCheck size={13} />
        {label(locale, "topology.menu.govern")}
      </div>
      {lifecycleActions.length === 0 ? (
        <div
          className="topology-node-menu-unavailable"
          role="menuitem"
          aria-disabled="true"
        >
          {label(locale, "topology.menu.no_actions")}
        </div>
      ) : (
        lifecycleActions.map((action) => (
          <button
            key={action}
            type="button"
            role="menuitem"
            onClick={() => {
              onClose(false);
              onPrepareLifecycle(node.node_id, action as BatchMemberAction);
            }}
          >
            {label(locale, `choice.member_lifecycle.${action}`)}
          </button>
        ))
      )}
    </div>
  );
}

function FilterToolbar({
  topology,
  locale,
  filters,
  visibleCount,
  onChange,
}: {
  topology: TopologySnapshot;
  locale: Locale;
  filters: TopologyFilters;
  visibleCount: number;
  onChange(filters: TopologyFilters): void;
}) {
  const filtered =
    filters.search.trim() !== "" ||
    filters.networkId !== "all" ||
    filters.role !== "all" ||
    filters.capability !== "all" ||
    filters.health !== "all";
  return (
    <section
      className="topology-filters"
      aria-label={label(locale, "topology.filters.label")}
    >
      <label className="topology-filter-search">
        <Search size={15} aria-hidden="true" />
        <span className="sr-only">{label(locale, "topology.filters.search")}</span>
        <input
          type="search"
          value={filters.search}
          aria-controls="topology-object-navigation"
          placeholder={label(locale, "topology.filters.search_placeholder")}
          onChange={(event) =>
            onChange({ ...filters, search: event.currentTarget.value })
          }
        />
      </label>
      <label>
        <span>{label(locale, "topology.filters.network")}</span>
        <select
          value={filters.networkId}
          onChange={(event) =>
            onChange({ ...filters, networkId: event.currentTarget.value })
          }
        >
          <option value="all">{label(locale, "topology.filters.all")}</option>
          {topology.boundaries.map((boundary) => (
            <option key={boundary.network_id} value={boundary.network_id}>
              {boundary.name}
            </option>
          ))}
        </select>
      </label>
      <label>
        <span>{label(locale, "topology.filters.role")}</span>
        <select
          value={filters.role}
          onChange={(event) =>
            onChange({ ...filters, role: event.currentTarget.value })
          }
        >
          <option value="all">{label(locale, "topology.filters.all")}</option>
          {MEMBERSHIP_ROLES.map((role) => (
            <option key={role} value={role}>
              {label(locale, `join_request.role.${role}`)}
            </option>
          ))}
        </select>
      </label>
      <label>
        <span>{label(locale, "topology.filters.capability")}</span>
        <select
          value={filters.capability}
          onChange={(event) =>
            onChange({ ...filters, capability: event.currentTarget.value })
          }
        >
          <option value="all">{label(locale, "topology.filters.all")}</option>
          {CAPABILITY_ORDER.map((capability) => (
            <option key={capability} value={capability}>
              {label(locale, `capability.${capability}`)}
            </option>
          ))}
        </select>
      </label>
      <label>
        <span>{label(locale, "topology.filters.health")}</span>
        <select
          value={filters.health}
          onChange={(event) =>
            onChange({
              ...filters,
              health: event.currentTarget.value as TopologyFilters["health"],
            })
          }
        >
          <option value="all">{label(locale, "topology.filters.all")}</option>
          {HEALTH_ORDER.map((health) => (
            <option key={health} value={health}>
              {healthLabel(locale, health)}
            </option>
          ))}
        </select>
      </label>
      <span className="topology-filter-count" role="status" aria-live="polite">
        {tr(locale, "topology.filters.count", {
          visible: String(visibleCount),
          total: String(topology.nodes.length),
        })}
      </span>
      <button
        type="button"
        className="secondary-button topology-filter-clear"
        disabled={!filtered}
        onClick={() => onChange({ ...EMPTY_TOPOLOGY_FILTERS })}
      >
        <X size={14} />
        {label(locale, "topology.filters.clear")}
      </button>
    </section>
  );
}

type TopologyLayoutState = {
  layout: TopologyLayout | null;
  pending: boolean;
};

const MAX_SYNC_LAYOUT_NODES = 80;

/** Large layouts are computed in a worker; small layouts stay synchronous so
 * tests and first paint never depend on an asynchronous round trip. */
function useTopologyLayout(topology: TopologySnapshot): TopologyLayoutState {
  const layoutKey = useMemo(() => topologyLayoutKey(topology), [topology]);
  const synchronousLayout = useMemo(
    () =>
      topology.nodes.length <= MAX_SYNC_LAYOUT_NODES
        ? layoutTopology(topology)
        : null,
    [topology],
  );
  const topologyForLayoutRef = useRef(topology);
  const layoutRequestSequence = useRef(0);
  const [workerLayout, setWorkerLayout] = useState<{
    key: string;
    layout: TopologyLayout;
  } | null>(null);

  useEffect(() => {
    topologyForLayoutRef.current = topology;
  }, [topology]);

  useEffect(() => {
    if (topology.nodes.length <= MAX_SYNC_LAYOUT_NODES) {
      return;
    }
    const layoutTopologySnapshot = topologyForLayoutRef.current;
    const requestId = ++layoutRequestSequence.current;
    let active = true;
    const commitLayout = (layout: TopologyLayout): void => {
      if (!active || layoutRequestSequence.current !== requestId) return;
      startTransition(() => setWorkerLayout({ key: layoutKey, layout }));
    };
    if (typeof Worker === "undefined") {
      queueMicrotask(() => commitLayout(layoutTopology(layoutTopologySnapshot)));
      return;
    }
    const worker = new Worker(
      new URL("../topology-layout-worker.ts", import.meta.url),
      { type: "module" },
    );
    worker.onmessage = (
      event: MessageEvent<{
        requestId: number;
        layout: TopologyLayout;
      }>,
    ) => {
      if (event.data.requestId !== requestId) return;
      commitLayout(event.data.layout);
    };
    worker.onerror = () => {
      commitLayout(layoutTopology(layoutTopologySnapshot));
    };
    worker.postMessage({
      requestId,
      snapshot: { ...layoutTopologySnapshot, connections: [] },
      width: 720,
      height: 360,
    });
    return () => {
      active = false;
      worker.terminate();
    };
  }, [layoutKey, topology.nodes.length]);

  if (synchronousLayout) return { layout: synchronousLayout, pending: false };
  const currentWorkerLayout =
    workerLayout?.key === layoutKey ? workerLayout.layout : null;
  return { layout: currentWorkerLayout, pending: currentWorkerLayout === null };
}

/* --- 分层拓扑画布：HTML 节点卡 + SVG 连接线，原生滚动平移 + 滚轮/双指缩放 --- */

const MIN_SCALE = 0.35;
const MAX_SCALE = 2.6;
const FIT_INSET = 36;
const DRAG_THRESHOLD_PX = 5;
const CARD_W = TOPOLOGY_NODE_W;
const CARD_H = TOPOLOGY_NODE_H;
const CARD_NETWORK_LIMIT = 2;
const LABEL_LINK_LIMIT = 60;

type ViewFallback = { zh: string; en: string };
type CanvasPoint = { x: number; y: number };

const VIEW_TEXT: Record<string, ViewFallback> = {
  fit: { zh: "适应视图", en: "Fit view" },
  canvasHint: {
    zh: "拖拽空白处平移 · 滚轮或双指缩放 · 双击适应视图 · 拖动节点即固定其位置",
    en: "Drag empty space to pan · scroll or pinch to zoom · double-click to fit · drag a node to pin it",
  },
  deriveHint: {
    zh: "连线按本机 peer 传输信息判定直连或中继",
    en: "Links are labelled direct or relay from local peer transport data",
  },
  graphTitle: { zh: "分层网络拓扑", en: "Layered network topology" },
  latencyValue: { zh: "延迟 {value} ms", en: "{value} ms" },
  lossValue: { zh: "丢包 {value}%", en: "{value}% loss" },
  networksValue: { zh: "{count} 个网络", en: "{count} networks" },
  noAddress: { zh: "暂无内网地址", en: "No tunnel address" },
  viaName: { zh: "经 {name}", en: "via {name}" },
  linkKind: { zh: "{kind} 链路", en: "{kind} link" },
  linkPair: { zh: "{from} 到 {to}", en: "{from} to {to}" },
  linkWord: { zh: "连接", en: "Link" },
  nodesGroup: { zh: "拓扑节点", en: "Topology nodes" },
  linksGroup: { zh: "拓扑连线", en: "Topology links" },
  zoomWord: { zh: "当前缩放 {percent}%", en: "Zoom {percent}%" },
  hiddenMembers: { zh: "还有 {count} 位成员未显示", en: "{count} more members hidden" },
};

function textOr(
  locale: Locale,
  key: string,
  fallback: ViewFallback,
  params?: Record<string, string | number>,
): string {
  const resolved = params ? tr(locale, key, params) : label(locale, key);
  let value =
    resolved && resolved !== key
      ? resolved
      : locale === "zh-CN"
        ? fallback.zh
        : fallback.en;
  if (!params) return value;
  for (const [name, replacement] of Object.entries(params)) {
    value = value.split(`{${name}}`).join(String(replacement));
  }
  return value;
}

function fallbackText(locale: Locale, fallback: ViewFallback, params?: Record<string, string | number>): string {
  let value = locale === "zh-CN" ? fallback.zh : fallback.en;
  if (!params) return value;
  for (const [name, replacement] of Object.entries(params)) {
    value = value.split(`{${name}}`).join(String(replacement));
  }
  return value;
}

function clampScale(value: number): number {
  if (!Number.isFinite(value)) return 1;
  return Math.min(MAX_SCALE, Math.max(MIN_SCALE, value));
}

function cubicPath(start: CanvasPoint, c1: CanvasPoint, c2: CanvasPoint, end: CanvasPoint): string {
  return `M ${start.x.toFixed(1)} ${start.y.toFixed(1)} C ${c1.x.toFixed(1)} ${c1.y.toFixed(1)}, ${c2.x.toFixed(1)} ${c2.y.toFixed(1)}, ${end.x.toFixed(1)} ${end.y.toFixed(1)}`;
}

function cubicMidpoint(start: CanvasPoint, c1: CanvasPoint, c2: CanvasPoint, end: CanvasPoint): CanvasPoint {
  return {
    x: (start.x + 3 * c1.x + 3 * c2.x + end.x) / 8,
    y: (start.y + 3 * c1.y + 3 * c2.y + end.y) / 8,
  };
}

// 连线从卡片边缘出发：跨层走上下端口，同层走左右端口。
function linkGeometry(from: CanvasPoint, to: CanvasPoint): { d: string; mid: CanvasPoint } {
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  if (Math.abs(dy) >= CARD_H * 0.7) {
    const down = dy > 0;
    const start = { x: from.x, y: from.y + (down ? CARD_H / 2 : -CARD_H / 2) };
    const finish = { x: to.x, y: to.y + (down ? -CARD_H / 2 : CARD_H / 2) };
    const span = Math.max(Math.abs(finish.y - start.y) * 0.45, 26);
    const c1 = { x: start.x, y: start.y + (down ? span : -span) };
    const c2 = { x: finish.x, y: finish.y - (down ? span : -span) };
    return { d: cubicPath(start, c1, c2, finish), mid: cubicMidpoint(start, c1, c2, finish) };
  }
  const right = dx >= 0;
  const start = { x: from.x + (right ? CARD_W / 2 : -CARD_W / 2), y: from.y };
  const finish = { x: to.x + (right ? -CARD_W / 2 : CARD_W / 2), y: to.y };
  const span = Math.max(Math.abs(finish.x - start.x) * 0.4, 22);
  const c1 = { x: start.x + (right ? span : -span), y: start.y };
  const c2 = { x: finish.x - (right ? span : -span), y: finish.y };
  return { d: cubicPath(start, c1, c2, finish), mid: cubicMidpoint(start, c1, c2, finish) };
}

function linkKindText(locale: Locale, kind: TopologyLinkKind): string {
  if (kind === "p2p") return textOr(locale, "peer.transport.p2p", { zh: "P2P", en: "P2P" });
  if (kind === "relay") return textOr(locale, "peer.transport.relay", { zh: "中继", en: "Relay" });
  return textOr(locale, "common.not_available", { zh: "未知", en: "unknown" });
}

function linkStateText(locale: Locale, state: TopologyConnectionState): string {
  if (state === "active") return label(locale, "topology.connection.active");
  if (state === "idle") return label(locale, "topology.connection.idle");
  return label(locale, "topology.connection.stale");
}

function formatLatencyText(locale: Locale, ms: number | null | undefined): string | null {
  if (ms == null || !Number.isFinite(ms) || ms <= 0) return null;
  const value = ms >= 10 ? Math.round(ms) : Math.round(ms * 10) / 10;
  return textOr(locale, "peer.rtt", VIEW_TEXT.latencyValue, { value });
}

type TopologyNodeCardProps = {
  node: TopologyNode;
  point: CanvasPoint;
  hint: TopologyNodeHint | undefined;
  locale: Locale;
  boundaryNames: Map<string, string>;
  visuals: Map<string, NetworkVisual>;
  ariaLabel: string;
  selected: boolean;
  pinned: boolean;
  focused: boolean;
  dimmed: boolean;
  tabIndex: number;
  onPointerDown(event: ReactPointerEvent<HTMLElement>, nodeId: string): void;
  onClick(event: ReactMouseEvent<HTMLElement>, nodeId: string): void;
  onContextMenu(event: ReactMouseEvent<HTMLElement>, nodeId: string): void;
  onKeyDown(event: ReactKeyboardEvent<HTMLElement>, nodeId: string): void;
  onHover(nodeId: string, rect: DOMRect | null): void;
  setNodeRef(nodeId: string, element: HTMLElement | null): void;
};

const TopologyNodeCard = memo(function TopologyNodeCard({
  node,
  point,
  hint,
  locale,
  boundaryNames,
  visuals,
  ariaLabel,
  selected,
  pinned,
  focused,
  dimmed,
  tabIndex,
  onPointerDown,
  onClick,
  onContextMenu,
  onKeyDown,
  onHover,
  setNodeRef,
}: TopologyNodeCardProps): JSX.Element {
  const name = nodeName(node);
  const avatar = nodeAvatar(name, node.node_id);
  const isSelf = node.is_self || hint?.isSelf === true;
  const ipv4 = hint?.ipv4 ?? null;
  const ipv6 = hint?.ipv6 ?? null;
  const latency = formatLatencyText(locale, hint?.rttMs);
  const loss =
    hint?.lossRate != null && hint.lossRate > 0
      ? fallbackText(locale, VIEW_TEXT.lossValue, {
          value: Math.round(hint.lossRate * 1000) / 10,
        })
      : null;
  const networks = node.networks.slice(0, CARD_NETWORK_LIMIT);
  const extraNetworks = Math.max(0, node.networks.length - networks.length);
  const primaryColor =
    visuals.get(node.networks[0]?.network_id ?? "")?.color ?? designTokens()["--neutral"];
  return (
    <div
      ref={(element) => setNodeRef(node.node_id, element)}
      className="topo-node"
      data-node-id={node.node_id}
      data-self={isSelf ? "true" : undefined}
      data-selected={selected ? "true" : undefined}
      data-focused={focused ? "true" : undefined}
      data-dimmed={dimmed ? "true" : undefined}
      data-pinned={pinned ? "true" : undefined}
      data-health={healthEncoding(node.health).tone}
      style={
        {
          left: point.x - CARD_W / 2,
          top: point.y - CARD_H / 2,
          width: CARD_W,
          height: CARD_H,
          "--avatar-hue": String(avatar.hue),
          "--net-color": primaryColor,
        } as CSSProperties
      }
      role="option"
      aria-selected={selected}
      tabIndex={tabIndex}
      aria-label={ariaLabel}
      onPointerDown={(event) => onPointerDown(event, node.node_id)}
      onClick={(event) => onClick(event, node.node_id)}
      onContextMenu={(event) => onContextMenu(event, node.node_id)}
      onKeyDown={(event) => onKeyDown(event, node.node_id)}
      onPointerEnter={(event) => onHover(node.node_id, event.currentTarget.getBoundingClientRect())}
      onPointerLeave={() => onHover(node.node_id, null)}
      onFocus={(event) => onHover(node.node_id, event.currentTarget.getBoundingClientRect())}
    >
      <div className="topo-node-head">
        <span className="topo-avatar has-initials" aria-hidden="true">
          {avatar.initials}
        </span>
        <span className="topo-node-title">
          <strong className="topo-node-name">{name}</strong>
          <span className="topo-node-meta">
            {nodeRoleText(locale, node, node.networks[0]?.network_id)}
            {isSelf ? ` · ${label(locale, "topology.list.self")}` : ""}
          </span>
        </span>
        <HealthBadgeInline health={node.health} />
      </div>
      <div className="topo-node-addr">
        {ipv6 ? (
          <code className="topo-ip topo-ip--v6" title={`IPv6 ${ipv6}`}>
            {ipv6}
          </code>
        ) : null}
        {ipv4 ? (
          <code className="topo-ip topo-ip--v4" title={`IPv4 ${ipv4}`}>
            {ipv4}
          </code>
        ) : null}
        {!ipv6 && !ipv4 ? (
          <span className="topo-ip topo-ip--none">{VIEW_TEXT.noAddress[locale === "zh-CN" ? "zh" : "en"]}</span>
        ) : null}
      </div>
      <div className="topo-node-foot">
        <span className="topo-node-networks">
          {networks.map((membership) => (
            <span
              key={membership.network_id}
              className="topo-net-chip"
              style={
                {
                  "--net-color": visuals.get(membership.network_id)?.color ?? primaryColor,
                } as CSSProperties
              }
              title={boundaryNames.get(membership.network_id) ?? membership.network_id}
            >
              <i aria-hidden="true" />
              {boundaryNames.get(membership.network_id) ?? membership.network_id}
            </span>
          ))}
          {extraNetworks > 0 ? (
            <span className="topo-net-chip topo-net-chip--more">
              {textOr(
                locale,
                "topology.node.networks_count",
                VIEW_TEXT.networksValue,
                { count: node.networks.length },
              )}
            </span>
          ) : null}
        </span>
        {latency || loss ? (
          <span className="topo-node-latency">{[latency, loss].filter(Boolean).join(" · ")}</span>
        ) : null}
        {pinned ? <Pin size={12} aria-hidden="true" /> : null}
      </div>
    </div>
  );
});

type TopologyLinkShape = {
  id: string;
  d: string;
  mid: CanvasPoint;
  label: string;
  color: string;
  tone: string;
  title: string;
  dimmed: boolean;
  focused: boolean;
};

const TopologyLink = memo(function TopologyLink({
  shape,
  onHover,
}: {
  shape: TopologyLinkShape;
  onHover(linkId: string | null): void;
}): JSX.Element {
  const labelWidth = shape.label ? Math.min(190, shape.label.length * 6.6 + 16) : 0;
  return (
    <g
      className={`topo-link ${shape.tone}${shape.focused ? " is-focused" : ""}${shape.dimmed ? " is-dimmed" : ""}`}
      style={{ "--net-color": shape.color } as CSSProperties}
      onPointerEnter={() => onHover(shape.id)}
      onPointerLeave={() => onHover(null)}
    >
      <title>{shape.title}</title>
      <path className="topo-link-hit" d={shape.d} />
      <path className="topo-link-line" d={shape.d} />
      {shape.label ? (
        <g
          className="topo-link-label"
          transform={`translate(${shape.mid.x.toFixed(1)} ${shape.mid.y.toFixed(1)})`}
        >
          <rect x={-labelWidth / 2} y={-9} width={labelWidth} height={18} rx={9} />
          <text textAnchor="middle" dominantBaseline="middle">
            {shape.label}
          </text>
        </g>
      ) : null}
    </g>
  );
});

const GraphView = memo(function GraphView({
  topology,
  index,
  locale,
  mode,
  zoom,
  fixedPositions,
  focusRequest,
  focusTargetNodeId,
  selectedNodeIds,
  hints,
  onOpenNode,
  onToggleNode,
  onPinNode,
  onShowHover,
  onHideHover,
  onShowMenu,
  onZoomChange,
}: {
  topology: TopologySnapshot;
  index: TopologyIndex;
  locale: Locale;
  mode: TopologyColorMode;
  zoom: number;
  fixedPositions: TopologyFixedPositions;
  focusRequest: number;
  focusTargetNodeId: string | null;
  selectedNodeIds: ReadonlySet<string>;
  hints: TopologyGraphHints;
  onOpenNode?: (nodeId: string) => void;
  onToggleNode?: (nodeId: string) => void;
  onPinNode(nodeId: string, position: TopologyNodePosition): void;
  onShowHover(nodeId: string, rect: DOMRect): void;
  onHideHover(): void;
  onShowMenu(
    nodeId: string,
    x: number,
    y: number,
    layoutPosition?: TopologyNodePosition,
  ): void;
  onZoomChange(scale: number): void;
}): JSX.Element {
  const budget = useMemo(
    () => topologyGraphBudget(topology, selectedNodeIds),
    [selectedNodeIds, topology],
  );
  const graphTopology = useMemo(
    () => ({
      ...topology,
      nodes: budget.nodes,
      connections: budget.connections,
    }),
    [budget.connections, budget.nodes, topology],
  );
  const { layout: automaticLayout, pending: layoutPending } =
    useTopologyLayout(graphTopology);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const nodeRefs = useRef(new Map<string, HTMLElement>());
  const scaleRef = useRef(clampScale(zoom));
  const [scale, setScale] = useState(scaleRef.current);
  const [highlightNodeId, setHighlightNodeId] = useState<string | null>(null);
  const [hoveredLinkId, setHoveredLinkId] = useState<string | null>(null);
  const [dragPreview, setDragPreview] = useState<{
    nodeId: string;
    position: TopologyNodePosition;
  } | null>(null);
  const dragPreviewRef = useRef<{
    nodeId: string;
    position: TopologyNodePosition;
  } | null>(null);
  const dragRef = useRef<{
    pointerId: number;
    nodeId: string;
    startX: number;
    startY: number;
    moved: boolean;
    target: HTMLElement;
  } | null>(null);
  const panRef = useRef<{
    pointerId: number;
    startX: number;
    startY: number;
    scrollLeft: number;
    scrollTop: number;
  } | null>(null);
  const pinchRef = useRef<number | null>(null);
  const scrollIntentRef = useRef<
    | { mode: "center" }
    | { mode: "anchor"; worldX: number; worldY: number; cx: number; cy: number }
    | null
  >(null);
  const suppressClickRef = useRef<string | null>(null);
  const didFitRef = useRef(false);
  const effectiveFixedPositions = useMemo(() => {
    if (!dragPreview) return fixedPositions;
    const positions = new Map(fixedPositions);
    positions.set(dragPreview.nodeId, dragPreview.position);
    return positions;
  }, [dragPreview, fixedPositions]);
  const layout = useMemo(
    () =>
      automaticLayout
        ? applyFixedTopologyPositions(automaticLayout, effectiveFixedPositions)
        : null,
    [automaticLayout, effectiveFixedPositions],
  );
  const visuals = useMemo(() => networkVisuals(topology, mode), [mode, topology]);
  const placements = useMemo(
    () =>
      new Map(
        (layout?.placements ?? []).map((placement) => [placement.nodeId, placement]),
      ),
    [layout],
  );
  const renderedNodes = useMemo(
    () => graphTopology.nodes.filter((node) => placements.has(node.node_id)),
    [graphTopology.nodes, placements],
  );
  const links = useMemo(
    () => buildTopologyGraphLinks(graphTopology, hints),
    [graphTopology, hints],
  );
  const renderedLinks = useMemo(
    () => links.filter((link) => placements.has(link.from) && placements.has(link.to)),
    [links, placements],
  );
  const boundaryNames = useMemo(
    () =>
      new Map(
        topology.boundaries.map((boundary) => [boundary.network_id, boundary.name]),
      ),
    [topology.boundaries],
  );
  const nodeLabels = useMemo(
    () =>
      new Map(
        graphTopology.nodes.map((node) => [
          node.node_id,
          nodeAriaLabel(locale, node, boundaryNames, index),
        ]),
      ),
    [boundaryNames, graphTopology.nodes, index, locale],
  );
  const nodeIds = graphTopology.nodes.map((node) => node.node_id);
  const nodeIdsRef = useRef(nodeIds);
  useEffect(() => {
    nodeIdsRef.current = nodeIds;
  }, [nodeIds]);
  const fallbackNodeId =
    graphTopology.nodes.find((node) => node.is_self)?.node_id ??
    graphTopology.nodes[0]?.node_id ??
    null;
  const resolvedActiveNodeId = renderedNodes.some(
    (node) => node.node_id === focusTargetNodeId,
  )
    ? focusTargetNodeId
    : fallbackNodeId;
  const neighborIds = useMemo(() => {
    if (!highlightNodeId) return null;
    const set = new Set<string>([highlightNodeId]);
    for (const link of renderedLinks) {
      if (link.from === highlightNodeId) set.add(link.to);
      else if (link.to === highlightNodeId) set.add(link.from);
    }
    return set;
  }, [highlightNodeId, renderedLinks]);
  const showLinkLabels = renderedLinks.length <= LABEL_LINK_LIMIT;

  const applyScale = useCallback(
    (
      next: number,
      anchor?: { worldX: number; worldY: number; cx: number; cy: number },
    ): void => {
      const value = clampScale(next);
      if (Math.abs(value - scaleRef.current) < 0.001) return;
      scaleRef.current = value;
      setScale(value);
      onZoomChange(value);
      scrollIntentRef.current = anchor ? { mode: "anchor", ...anchor } : { mode: "center" };
    },
    [onZoomChange],
  );

  const zoomAt = useCallback(
    (clientX: number, clientY: number, factor: number): void => {
      const el = containerRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const cx = clientX - rect.left;
      const cy = clientY - rect.top;
      const prev = scaleRef.current;
      const next = clampScale(prev * factor);
      if (Math.abs(next - prev) < 0.001) return;
      const off = centerOffsetRef.current;
      applyScale(next, {
        worldX: (el.scrollLeft + cx - off.x) / prev,
        worldY: (el.scrollTop + cy - off.y) / prev,
        cx,
        cy,
      });
    },
    [applyScale],
  );

  // 画布可视尺寸：内容比画布小时把世界居中，避免大片空白。
  const [viewport, setViewport] = useState({ width: 0, height: 0 });
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const measure = (): void => setViewport({ width: el.clientWidth, height: el.clientHeight });
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const centerOffset = useMemo(() => {
    const contentWidth = (layout?.width ?? 0) * scaleRef.current;
    const contentHeight = (layout?.height ?? 0) * scaleRef.current;
    return {
      x: Math.max(0, (viewport.width - contentWidth) / 2),
      y: Math.max(0, (viewport.height - contentHeight) / 2),
    };
  }, [layout, scale, viewport]);
  const centerOffsetRef = useRef(centerOffset);
  centerOffsetRef.current = centerOffset;

  const fitView = useCallback((): void => {
    const el = containerRef.current;
    if (!el || !layout) return;
    const availableWidth = el.clientWidth - FIT_INSET * 2;
    const availableHeight = el.clientHeight - FIT_INSET * 2;
    if (availableWidth <= 0 || availableHeight <= 0) return;
    applyScale(Math.min(availableWidth / layout.width, availableHeight / layout.height, 1.1));
    scrollIntentRef.current = { mode: "center" };
  }, [applyScale, layout]);

  useEffect(() => {
    if (!layout) return;
    // 首帧容器可能还是 0×0（绝对定位 + 高度依赖父级），
    // 直接 fit 会得到 40% 这种下限值且不再重算。这里轮询到有尺寸再 fit，
    // 并额外补一次延时 fit 兜底字体/换行引起的尺寸抖动。
    let tries = 0;
    let raf = 0;
    const tick = (): void => {
      const el = containerRef.current;
      if (el && el.clientWidth > 0 && el.clientHeight > 0) {
        fitView();
        return;
      }
      if (tries++ < 60) raf = window.requestAnimationFrame(tick);
    };
    raf = window.requestAnimationFrame(tick);
    const timer = window.setTimeout(() => {
      didFitRef.current = true;
      fitView();
    }, 400);
    return () => {
      window.cancelAnimationFrame(raf);
      window.clearTimeout(timer);
    };
  }, [fitView, layout]);

  // 工具栏的缩放按钮改变 zoom 时保持视口中心不动。
  useEffect(() => {
    const next = clampScale(zoom);
    if (Math.abs(next - scaleRef.current) < 0.001) return;
    const el = containerRef.current;
    if (!el) {
      applyScale(next);
      return;
    }
    const prev = scaleRef.current;
    const off = centerOffsetRef.current;
    applyScale(next, {
      worldX: (el.scrollLeft + el.clientWidth / 2 - off.x) / prev,
      worldY: (el.scrollTop + el.clientHeight / 2 - off.y) / prev,
      cx: el.clientWidth / 2,
      cy: el.clientHeight / 2,
    });
  }, [applyScale, zoom]);

  // 缩放之后按锚点意图修正滚动位置。
  useEffect(() => {
    const el = containerRef.current;
    const intent = scrollIntentRef.current;
    if (!el || !intent || !layout) return;
    scrollIntentRef.current = null;
    if (intent.mode === "center") {
      el.scrollLeft = Math.max(0, (layout.width * scale - el.clientWidth) / 2);
      el.scrollTop = Math.max(0, (layout.height * scale - el.clientHeight) / 2);
      return;
    }
    const off = centerOffsetRef.current;
    el.scrollLeft = Math.max(0, intent.worldX * scale + off.x - intent.cx);
    el.scrollTop = Math.max(0, intent.worldY * scale + off.y - intent.cy);
  }, [layout, scale]);

  // 滚轮/双指缩放需要非 passive 监听器才能拦下页面滚动。
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    function handleWheel(event: WheelEvent): void {
      if (event.ctrlKey) {
        event.preventDefault();
        zoomAt(event.clientX, event.clientY, Math.exp(-event.deltaY * 0.01));
        return;
      }
      if (event.shiftKey) return;
      event.preventDefault();
      const delta = event.deltaMode === 1 ? event.deltaY * 16 : event.deltaY;
      zoomAt(event.clientX, event.clientY, Math.exp(-delta * 0.0016));
    }
    function handleTouchMove(event: TouchEvent): void {
      if (event.touches.length < 2) {
        pinchRef.current = null;
        return;
      }
      event.preventDefault();
      const first = event.touches[0];
      const second = event.touches[1];
      const distance = Math.hypot(
        first.clientX - second.clientX,
        first.clientY - second.clientY,
      );
      const previous = pinchRef.current;
      pinchRef.current = distance;
      if (!previous || previous <= 0 || distance <= 0) return;
      zoomAt(
        (first.clientX + second.clientX) / 2,
        (first.clientY + second.clientY) / 2,
        distance / previous,
      );
    }
    function handleTouchEnd(): void {
      pinchRef.current = null;
    }
    el.addEventListener("wheel", handleWheel, { passive: false });
    el.addEventListener("touchmove", handleTouchMove, { passive: false });
    el.addEventListener("touchend", handleTouchEnd);
    el.addEventListener("touchcancel", handleTouchEnd);
    return () => {
      el.removeEventListener("wheel", handleWheel);
      el.removeEventListener("touchmove", handleTouchMove);
      el.removeEventListener("touchend", handleTouchEnd);
      el.removeEventListener("touchcancel", handleTouchEnd);
    };
  }, [zoomAt]);

  const showNodeMenu = useCallback(
    (nodeId: string, x: number, y: number): void => {
      const placement = placements.get(nodeId);
      onShowMenu(
        nodeId,
        x,
        y,
        placement ? { x: placement.x, y: placement.y } : undefined,
      );
    },
    [onShowMenu, placements],
  );
  const longPress = useTouchLongPress(showNodeMenu);

  const setNodeRef = useCallback(
    (nodeId: string, element: HTMLElement | null): void => {
      if (element) nodeRefs.current.set(nodeId, element);
      else nodeRefs.current.delete(nodeId);
    },
    [],
  );

  const focusNode = useCallback((nodeId: string): void => {
    const element = nodeRefs.current.get(nodeId);
    if (!element) return;
    element.focus({ preventScroll: true });
    element.scrollIntoView({ block: "center", inline: "center" });
  }, []);

  const handledFocusRequest = useRef(focusRequest);
  useEffect(() => {
    if (focusRequest === handledFocusRequest.current) return;
    const nodeId = focusTargetNodeId ?? fallbackNodeId;
    if (!nodeId) return;
    handledFocusRequest.current = focusRequest;
    setHighlightNodeId(nodeId);
    focusNode(nodeId);
  }, [fallbackNodeId, focusNode, focusRequest, focusTargetNodeId, layout]);

  const handleNodePointerDown = useCallback(
    (event: ReactPointerEvent<HTMLElement>, nodeId: string): void => {
      if (event.pointerType === "mouse" && event.button !== 0) return;
      event.stopPropagation();
      const el = containerRef.current;
      if (!el) return;
      dragRef.current = {
        pointerId: event.pointerId,
        nodeId,
        startX: event.clientX,
        startY: event.clientY,
        moved: false,
        target: event.currentTarget,
      };
      setHighlightNodeId(nodeId);
      // 捕获放在节点元素上：画布才能在拖出节点后继续收到 move/up，
      // 而 click 事件仍会派发给节点本身（捕获到画布会把 click 吞掉）。
      try {
        event.currentTarget.setPointerCapture(event.pointerId);
      } catch {
        // 合成事件可能不允许捕获，忽略。
      }
      longPress.start(event, nodeId);
    },
    [longPress],
  );

  const handleCanvasPointerDown = useCallback(
    (event: ReactPointerEvent<HTMLDivElement>): void => {
      const target = event.target as HTMLElement;
      if (target.closest("[data-node-id]") || target.closest(".topo-canvas-tools")) return;
      if (event.pointerType === "mouse" && event.button !== 0) return;
      const el = containerRef.current;
      if (!el) return;
      panRef.current = {
        pointerId: event.pointerId,
        startX: event.clientX,
        startY: event.clientY,
        scrollLeft: el.scrollLeft,
        scrollTop: el.scrollTop,
      };
      // 捕获指针：拖到画布外也要继续平移并收到 pointerup，否则 is-panning 会卡住。
      try {
        el.setPointerCapture(event.pointerId);
      } catch {
        // 合成事件可能不允许捕获，忽略。
      }
      el.classList.add("is-panning");
      setHighlightNodeId(null);
      onHideHover();
    },
    [onHideHover],
  );

  const handleCanvasPointerMove = useCallback(
    (event: ReactPointerEvent<HTMLDivElement>): void => {
      const el = containerRef.current;
      if (!el || !layout) return;
      const drag = dragRef.current;
      if (drag && drag.pointerId === event.pointerId) {
        const dx = event.clientX - drag.startX;
        const dy = event.clientY - drag.startY;
        if (!drag.moved && Math.hypot(dx, dy) < DRAG_THRESHOLD_PX) return;
        drag.moved = true;
        longPress.move(event);
        const rect = el.getBoundingClientRect();
        const current = scaleRef.current;
        const off = centerOffsetRef.current;
        const clamped = clampTopologyNodePosition(
          {
            x: (event.clientX - rect.left + el.scrollLeft - off.x) / current,
            y: (event.clientY - rect.top + el.scrollTop - off.y) / current,
          },
          layout,
        );
        dragPreviewRef.current = { nodeId: drag.nodeId, position: clamped };
        setDragPreview(dragPreviewRef.current);
        return;
      }
      const pan = panRef.current;
      if (!pan || pan.pointerId !== event.pointerId) return;
      el.scrollLeft = pan.scrollLeft - (event.clientX - pan.startX);
      el.scrollTop = pan.scrollTop - (event.clientY - pan.startY);
    },
    [layout, longPress],
  );

  const endCanvasGesture = useCallback(
    (event: ReactPointerEvent<HTMLDivElement>): void => {
      const el = containerRef.current;
      const drag = dragRef.current;
      if (drag && drag.pointerId === event.pointerId) {
        dragRef.current = null;
        longPress.end();
        if (drag.target?.hasPointerCapture?.(event.pointerId)) {
          try {
            drag.target.releasePointerCapture(event.pointerId);
          } catch {
            // 重复释放忽略。
          }
        }
        if (drag.moved) {
          suppressClickRef.current = drag.nodeId;
          const preview = dragPreviewRef.current;
          if (preview) onPinNode(preview.nodeId, preview.position);
        }
        dragPreviewRef.current = null;
        setDragPreview(null);
      }
      const pan = panRef.current;
      if (pan && pan.pointerId === event.pointerId) {
        panRef.current = null;
        el?.classList.remove("is-panning");
      }
      if (el?.hasPointerCapture?.(event.pointerId)) {
        try {
          el.releasePointerCapture(event.pointerId);
        } catch {
          // 重复释放忽略。
        }
      }
    },
    [longPress, onPinNode],
  );

  const handleNodeClick = useCallback(
    (event: ReactMouseEvent<HTMLElement>, nodeId: string): void => {
      event.stopPropagation();
      if (longPress.consumeActivation(nodeId)) return;
      if (suppressClickRef.current === nodeId) {
        suppressClickRef.current = null;
        return;
      }
      setHighlightNodeId(nodeId);
      if (event.ctrlKey || event.metaKey || event.shiftKey) onToggleNode?.(nodeId);
      else onOpenNode?.(nodeId);
    },
    [longPress, onOpenNode, onToggleNode],
  );

  const handleNodeContextMenu = useCallback(
    (event: ReactMouseEvent<HTMLElement>, nodeId: string): void => {
      event.preventDefault();
      event.stopPropagation();
      showNodeMenu(nodeId, event.clientX, event.clientY);
    },
    [showNodeMenu],
  );

  const handleNodeHover = useCallback(
    (nodeId: string, rect: DOMRect | null): void => {
      if (!rect) {
        setHighlightNodeId(null);
        onHideHover();
        return;
      }
      setHighlightNodeId(nodeId);
      onShowHover(nodeId, rect);
    },
    [onHideHover, onShowHover],
  );

  const handleNodeKeyDown = useCallback(
    (event: ReactKeyboardEvent<HTMLElement>, nodeId: string): void => {
      const ordered = nodeIdsRef.current;
      const currentIndex = Math.max(0, ordered.indexOf(nodeId));
      const moveTo = (nextIndex: number): void => {
        const nextNodeId = ordered[nextIndex];
        if (!nextNodeId) return;
        setHighlightNodeId(nextNodeId);
        focusNode(nextNodeId);
      };
      switch (event.key) {
        case "Enter":
          event.preventDefault();
          if (event.shiftKey) onToggleNode?.(nodeId);
          else onOpenNode?.(nodeId);
          return;
        case " ":
          event.preventDefault();
          onToggleNode?.(nodeId);
          return;
        case "ContextMenu":
        case "F10": {
          if (event.key === "F10" && !event.shiftKey) return;
          event.preventDefault();
          const rect = event.currentTarget.getBoundingClientRect();
          showNodeMenu(nodeId, rect.left + rect.width / 2, rect.top + rect.height / 2);
          return;
        }
        case "ArrowRight":
        case "ArrowDown":
          event.preventDefault();
          moveTo((currentIndex + 1) % ordered.length);
          return;
        case "ArrowLeft":
        case "ArrowUp":
          event.preventDefault();
          moveTo((currentIndex - 1 + ordered.length) % ordered.length);
          return;
        case "Home":
          event.preventDefault();
          moveTo(0);
          return;
        case "End":
          event.preventDefault();
          moveTo(Math.max(0, ordered.length - 1));
          return;
        case "Escape":
          onHideHover();
          return;
        default:
          return;
      }
    },
    [focusNode, onHideHover, onOpenNode, onToggleNode, showNodeMenu],
  );

  const linkShapes = useMemo(() => {
    if (!layout) return [];
    const shapes: TopologyLinkShape[] = [];
    for (const link of renderedLinks) {
      const from = placements.get(link.from);
      const to = placements.get(link.to);
      if (!from || !to) continue;
      const geometry = linkGeometry(from, to);
      const visual = visuals.get(link.networkIds[0] ?? "");
      const latency = formatLatencyText(locale, link.rttMs);
      const kindText = linkKindText(locale, link.kind);
      const fromNode = index.nodesById.get(link.from);
      const toNode = index.nodesById.get(link.to);
      const fromName = fromNode ? nodeName(fromNode) : link.from;
      const toName = toNode ? nodeName(toNode) : link.to;
      const via = link.viaNodeIds
        .map((viaId) => {
          const viaNode = index.nodesById.get(viaId);
          return viaNode ? nodeName(viaNode) : viaId;
        })
        .join(" / ");
      const titleParts = [
        fallbackText(locale, VIEW_TEXT.linkWord),
        fallbackText(locale, VIEW_TEXT.linkPair, { from: fromName, to: toName }),
        fallbackText(locale, VIEW_TEXT.linkKind, { kind: kindText }),
        linkStateText(locale, link.state),
      ];
      if (latency) titleParts.push(latency);
      if (via) titleParts.push(fallbackText(locale, VIEW_TEXT.viaName, { name: via }));
      const touches =
        highlightNodeId !== null && (link.from === highlightNodeId || link.to === highlightNodeId);
      shapes.push({
        id: link.id,
        d: geometry.d,
        mid: geometry.mid,
        label: showLinkLabels || touches || hoveredLinkId === link.id
          ? [kindText, latency].filter(Boolean).join(" · ")
          : "",
        color: visual?.color ?? designTokens()["--neutral"],
        tone: `is-${link.kind} is-${link.state}${link.derived ? " is-derived" : ""}`,
        title: titleParts.join(" · "),
        dimmed: highlightNodeId !== null && !touches,
        focused: touches || hoveredLinkId === link.id,
      });
    }
    return shapes;
  }, [
    highlightNodeId,
    hoveredLinkId,
    index.nodesById,
    layout,
    locale,
    placements,
    renderedLinks,
    showLinkLabels,
    visuals,
  ]);

  const hiddenClusters = useMemo(
    () =>
      (topology.clusters ?? [])
        .filter((cluster) => cluster.hidden_member_count > 0)
        .map((cluster) => ({
          networkId: cluster.network_id,
          name: boundaryNames.get(cluster.network_id) ?? cluster.network_id,
          hidden: cluster.hidden_member_count,
          color: visuals.get(cluster.network_id)?.color ?? designTokens()["--neutral"],
        })),
    [boundaryNames, topology.clusters, visuals],
  );

  if (!layout) {
    return (
      <div
        className="topology-canvas topology-canvas-pending"
        id="topology-object-navigation"
        role="status"
        data-layout-pending="true"
      >
        {label(locale, "topology.layout.pending")}
      </div>
    );
  }

  const layoutWidth = Math.max(layout.width, CARD_W);
  const layoutHeight = Math.max(layout.height, CARD_H);

  return (
    <div className="topo-graph" data-color-mode={mode}>
      <div
        ref={containerRef}
        className="topology-canvas topo-canvas"
        id="topology-object-navigation"
        role="group"
        aria-label={textOr(locale, "topology.aria.graph_title", VIEW_TEXT.graphTitle)}
        aria-keyshortcuts="ArrowLeft ArrowRight ArrowUp ArrowDown Home End Enter Space Shift+F10 ContextMenu"
        data-layout-pending={layoutPending ? "true" : "false"}
        data-rendered-nodes={renderedNodes.length}
        data-rendered-connections={renderedLinks.length}
        data-zoom={scale.toFixed(2)}
        data-labels={scale < 0.45 ? "hidden" : "visible"}
        onPointerDown={handleCanvasPointerDown}
        onPointerMove={handleCanvasPointerMove}
        onPointerUp={endCanvasGesture}
        onPointerCancel={endCanvasGesture}
        onDoubleClick={fitView}
      >
        <div
          className="topo-sizer"
          style={{
            width: Math.max(layoutWidth * scale, viewport.width),
            height: Math.max(layoutHeight * scale, viewport.height),
          }}
        >
          <div
            className="topo-world"
            style={{
              width: layoutWidth,
              height: layoutHeight,
              transform: `translate(${centerOffset.x}px, ${centerOffset.y}px) scale(${scale})`,
            }}
          >
            <svg
              className="topo-links"
              viewBox={`0 0 ${layoutWidth} ${layoutHeight}`}
              width={layoutWidth}
              height={layoutHeight}
              aria-hidden="true"
            >
              {linkShapes.map((shape) => (
                <TopologyLink key={shape.id} shape={shape} onHover={setHoveredLinkId} />
              ))}
            </svg>
            <div
              className="topo-node-layer"
              role="listbox"
              aria-label={fallbackText(locale, VIEW_TEXT.nodesGroup)}
              aria-multiselectable="true"
            >
              {renderedNodes.map((node) => {
                const placement = placements.get(node.node_id);
                if (!placement) return null;
                return (
                  <TopologyNodeCard
                    key={node.node_id}
                    node={node}
                    point={{ x: placement.x, y: placement.y }}
                    hint={hints.nodes.get(node.node_id)}
                    locale={locale}
                    boundaryNames={boundaryNames}
                    visuals={visuals}
                    ariaLabel={nodeLabels.get(node.node_id) ?? ""}
                    selected={selectedNodeIds.has(node.node_id)}
                    pinned={fixedPositions.has(node.node_id)}
                    focused={highlightNodeId === node.node_id}
                    dimmed={neighborIds !== null && !neighborIds.has(node.node_id)}
                    tabIndex={resolvedActiveNodeId === node.node_id ? 0 : -1}
                    onPointerDown={handleNodePointerDown}
                    onClick={handleNodeClick}
                    onContextMenu={handleNodeContextMenu}
                    onKeyDown={handleNodeKeyDown}
                    onHover={handleNodeHover}
                    setNodeRef={setNodeRef}
                  />
                );
              })}
            </div>
          </div>
        </div>
      </div>
        {layoutPending ? (
          <div className="topo-pending" role="status">
            <LoaderCircle size={14} aria-hidden="true" />
            <span>{label(locale, "topology.layout.pending")}</span>
          </div>
        ) : null}
        <div className="topo-canvas-meta">
        <div
          className="topo-canvas-tools"
          role="group"
          onPointerDown={(event) => event.stopPropagation()}
        >
          <button type="button" onClick={fitView}>
            <LocateFixed size={14} aria-hidden="true" />
            <span>{fallbackText(locale, VIEW_TEXT.fit)}</span>
          </button>
        </div>
        <p className="topo-canvas-hint">
          {fallbackText(locale, VIEW_TEXT.canvasHint)}
        </p>
        </div>
      {hiddenClusters.length > 0 ? (
        <div className="topo-cluster-strip" role="list">
          {hiddenClusters.map((cluster) => (
            <span
              key={cluster.networkId}
              className="topo-cluster-chip"
              role="listitem"
              style={{ "--net-color": cluster.color } as CSSProperties}
            >
              <i aria-hidden="true" />
              <strong>{cluster.name}</strong>
              {textOr(locale, "topology.cluster.hidden", VIEW_TEXT.hiddenMembers, {
                count: cluster.hidden,
              })}
            </span>
          ))}
        </div>
      ) : null}
      {budget.hiddenNodes > 0 || budget.hiddenConnections > 0 ? (
        <p className="topology-graph-budget" role="status">
          {label(locale, "topology.graph.compact")
            .replace("{nodes}", String(graphTopology.nodes.length))
            .replace("{totalNodes}", String(topology.nodes.length))
            .replace("{connections}", String(graphTopology.connections.length))
            .replace("{totalConnections}", String(topology.connections.length))}
        </p>
      ) : null}
      {renderedLinks.length === 0 && renderedNodes.length > 1 ? (
        <p className="topo-no-links" role="note">
          {label(locale, "topology.connection.status.empty")}
        </p>
      ) : null}
    </div>
  );
}, (previous, next) =>
  previous.topology === next.topology &&
  previous.index === next.index &&
  previous.locale === next.locale &&
  previous.mode === next.mode &&
  previous.zoom === next.zoom &&
  previous.hints === next.hints &&
  previous.fixedPositions === next.fixedPositions &&
  previous.focusRequest === next.focusRequest &&
  previous.focusTargetNodeId === next.focusTargetNodeId &&
  previous.selectedNodeIds === next.selectedNodeIds &&
  previous.onOpenNode === next.onOpenNode &&
  previous.onToggleNode === next.onToggleNode &&
  previous.onPinNode === next.onPinNode &&
  previous.onShowHover === next.onShowHover &&
  previous.onHideHover === next.onHideHover &&
  previous.onShowMenu === next.onShowMenu &&
  previous.onZoomChange === next.onZoomChange,
);

function ListView({
  topology,
  index,
  locale,
  mode,
  focusRequest,
  focusTargetNodeId,
  selectedNodeIds,
  onOpenNode,
  onToggleNode,
  onShowHover,
  onHideHover,
  onShowMenu,
}: {
  topology: TopologySnapshot;
  index: TopologyIndex;
  locale: Locale;
  mode: TopologyColorMode;
  focusRequest: number;
  focusTargetNodeId: string | null;
  selectedNodeIds: ReadonlySet<string>;
  onOpenNode?: (nodeId: string) => void;
  onToggleNode?: (nodeId: string) => void;
  onShowHover(nodeId: string, rect: DOMRect): void;
  onHideHover(): void;
  onShowMenu(nodeId: string, x: number, y: number): void;
}): JSX.Element {
  const rows = useMemo(
    () => topologyListRows(topology, mode, index),
    [index, mode, topology],
  );
  const nodes = index.nodesById;
  const networkNames = useMemo(
    () =>
      new Map(
        [...index.boundariesById.values()].map((boundary) => [
          boundary.network_id,
          boundary.name,
        ]),
      ),
    [index],
  );
  const rowIndexById = useMemo(
    () => new Map(rows.map((row, rowIndex) => [row.nodeId, rowIndex])),
    [rows],
  );
  const scrollRef = useRef<HTMLDivElement>(null);
  // TanStack Virtual intentionally exposes non-memoizable callbacks. Keep the
  // virtualizer scoped here so it never crosses a memoized component boundary.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 72,
    overscan: 8,
    initialRect: { width: 840, height: 420 },
  });
  const rowRefs = useRef(new Map<string, HTMLTableRowElement>());
  const focusedRowIdRef = useRef<string | null>(null);
  const pendingFocusRowIdRef = useRef<string | null>(null);
  const focusRequestTokenRef = useRef(0);
  const focusTimerRef = useRef<number | null>(null);
  const [activeRowId, setActiveRowId] = useState<string | null>(
    () => rows[0]?.nodeId ?? null,
  );
  const resolvedActiveRowId = rows.some((row) => row.nodeId === activeRowId)
    ? activeRowId
    : rows[0]?.nodeId ?? null;
  const longPress = useTouchLongPress(onShowMenu);
  const focusTargetNodeRef = useRef(focusTargetNodeId);
  const handledFocusRequest = useRef(focusRequest);
  const tryFocusPendingRow = useCallback((): boolean => {
    const nodeId = pendingFocusRowIdRef.current;
    if (!nodeId) return true;
    const element = rowRefs.current.get(nodeId);
    if (!element) return false;
    pendingFocusRowIdRef.current = null;
    if (focusTimerRef.current !== null) {
      window.clearTimeout(focusTimerRef.current);
      focusTimerRef.current = null;
    }
    element.focus({ preventScroll: true });
    element.scrollIntoView?.({ block: "center", inline: "center" });
    return true;
  }, []);
  const focusRow = useCallback(
    (nodeId: string): void => {
      const rowIndex = rowIndexById.get(nodeId);
      if (rowIndex === undefined) return;
      const requestToken = ++focusRequestTokenRef.current;
      pendingFocusRowIdRef.current = nodeId;
      setActiveRowId(nodeId);
      focusedRowIdRef.current = nodeId;
      if (focusTimerRef.current !== null) {
        window.clearTimeout(focusTimerRef.current);
        focusTimerRef.current = null;
      }
      virtualizer.scrollToIndex(rowIndex, { align: "center" });
      const focusWhenMounted = (attempt: number): void => {
        if (focusRequestTokenRef.current !== requestToken) return;
        // A jump to the far end of a large virtual list needs more than half a second:
        // scrollToIndex has to mount a new window first, and abandoning the focus there
        // leaves the keyboard user on <body>.
        if (tryFocusPendingRow() || attempt >= 120) {
          if (attempt >= 120) pendingFocusRowIdRef.current = null;
          return;
        }
        focusTimerRef.current = window.setTimeout(
          () => focusWhenMounted(attempt + 1),
          16,
        );
      };
      focusWhenMounted(0);
    },
    [rowIndexById, tryFocusPendingRow, virtualizer],
  );

  useEffect(() => {
    focusTargetNodeRef.current = focusTargetNodeId;
  }, [focusTargetNodeId]);

  useEffect(() => {
    const focusedRowId = focusedRowIdRef.current;
    const activeElement = document.activeElement;
    const focusLostToDocument =
      activeElement === document.body ||
      activeElement == null ||
      !activeElement.isConnected;
    if (
      !focusedRowId ||
      !focusLostToDocument ||
      rows.some((row) => row.nodeId === focusedRowId)
    ) {
      return;
    }
    focusedRowIdRef.current = resolvedActiveRowId;
    if (resolvedActiveRowId) focusRow(resolvedActiveRowId);
  }, [focusRow, resolvedActiveRowId, rows]);

  useEffect(() => {
    if (focusRequest === handledFocusRequest.current) return;
    handledFocusRequest.current = focusRequest;
    const nodeId = focusTargetNodeRef.current;
    if (!nodeId) return;
    focusRow(nodeId);
  }, [focusRequest, focusRow]);

  useEffect(
    () => () => {
      focusRequestTokenRef.current += 1;
      pendingFocusRowIdRef.current = null;
      if (focusTimerRef.current !== null) {
        window.clearTimeout(focusTimerRef.current);
      }
    },
    [],
  );

  function handleRowKey(
    event: ReactKeyboardEvent<HTMLTableRowElement>,
    nodeId: string,
  ): void {
    if (event.target !== event.currentTarget) return;
    if (
      ["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(
        event.key,
      )
    ) {
      event.preventDefault();
      const currentIndex = rowIndexById.get(nodeId) ?? 0;
      let nextIndex = 0;
      if (event.key === "End") nextIndex = rows.length - 1;
      else if (event.key === "ArrowRight" || event.key === "ArrowDown") {
        nextIndex = (currentIndex + 1) % rows.length;
      } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
        nextIndex = (currentIndex - 1 + rows.length) % rows.length;
      }
      const nextNodeId = rows[nextIndex]?.nodeId;
      if (!nextNodeId) return;
      focusRow(nextNodeId);
      return;
    }
    if (event.key === "Enter") {
      event.preventDefault();
      onOpenNode?.(nodeId);
      return;
    }
    if (event.key === " ") {
      event.preventDefault();
      onToggleNode?.(nodeId);
      return;
    }
    if (event.key === "ContextMenu" || (event.shiftKey && event.key === "F10")) {
      event.preventDefault();
      const position = rectPosition(event.currentTarget.getBoundingClientRect());
      onShowMenu(nodeId, position.x, position.y);
    }
  }

  const measuredVirtualRows = virtualizer.getVirtualItems();
  const virtualRows =
    measuredVirtualRows.length > 0
      ? measuredVirtualRows
      : rows.slice(0, 12).map((row, rowIndex) => ({
          index: rowIndex,
          key: row.nodeId,
          start: rowIndex * 72,
          size: 72,
          end: (rowIndex + 1) * 72,
        }));
  useEffect(() => {
    tryFocusPendingRow();
  }, [tryFocusPendingRow, virtualRows]);

  const firstVirtualRow = virtualRows[0];
  const lastVirtualRow = virtualRows[virtualRows.length - 1];
  const topSpacer = firstVirtualRow?.start ?? 0;
  const bottomSpacer = lastVirtualRow
    ? Math.max(0, virtualizer.getTotalSize() - lastVirtualRow.end)
    : 0;

  return (
    <div
      ref={scrollRef}
      className="table-shell topology-list-table"
      id="topology-object-navigation"
      data-rendered-rows={virtualRows.length}
    >
      <table aria-rowcount={rows.length + 1}>
        <caption className="sr-only">
          {tr(locale, "topology.list.caption", {
            count: String(rows.length),
          })}
        </caption>
        <thead>
          <tr>
            <th scope="col">
              <span className="sr-only">
                {label(locale, "topology.selection.column")}
              </span>
            </th>
            <th scope="col">{label(locale, "topology.list.name")}</th>
            <th scope="col">{label(locale, "topology.list.networks")}</th>
            <th scope="col">{label(locale, "topology.list.capabilities")}</th>
            <th scope="col">{label(locale, "topology.list.health")}</th>
            <th scope="col">{label(locale, "topology.list.connections")}</th>
          </tr>
        </thead>
        <tbody>
          <tr
            className="topology-list-spacer"
            role="presentation"
            aria-hidden="true"
          >
            <td colSpan={6} style={{ height: `${topSpacer}px` }} />
          </tr>
          {virtualRows.map((virtualRow) => {
            const row = rows[virtualRow.index];
            if (!row) return null;
            const node = nodes.get(row.nodeId);
            if (!node) return null;
            const selected = selectedNodeIds.has(row.nodeId);
            return (
              <tr
                key={row.nodeId}
                ref={(element) => {
                  if (element) rowRefs.current.set(row.nodeId, element);
                  else rowRefs.current.delete(row.nodeId);
                  virtualizer.measureElement(element);
                }}
                data-index={virtualRow.index}
                data-node-id={row.nodeId}
                data-selected={selected ? "true" : "false"}
                className={selected ? "selected" : undefined}
                aria-selected={selected}
                aria-rowindex={virtualRow.index + 2}
                aria-keyshortcuts="ArrowLeft ArrowRight ArrowUp ArrowDown Home End Enter Space Shift+F10 ContextMenu"
                aria-label={nodeAriaLabel(locale, node, networkNames, index)}
                tabIndex={resolvedActiveRowId === row.nodeId ? 0 : -1}
                onClick={(event) => {
                  if (longPress.consumeActivation(row.nodeId)) return;
                  const target = event.target as HTMLElement;
                  if (target.closest("button, input, a, select")) return;
                  if (event.ctrlKey || event.metaKey || event.shiftKey) {
                    onToggleNode?.(row.nodeId);
                  } else {
                    onOpenNode?.(row.nodeId);
                  }
                }}
                onKeyDown={(event) => handleRowKey(event, row.nodeId)}
                onMouseEnter={(event) =>
                  onShowHover(row.nodeId, event.currentTarget.getBoundingClientRect())
                }
                onMouseLeave={onHideHover}
                onFocus={(event) => {
                  setActiveRowId(row.nodeId);
                  focusedRowIdRef.current = row.nodeId;
                  onShowHover(
                    row.nodeId,
                    event.currentTarget.getBoundingClientRect(),
                  );
                }}
                onBlur={onHideHover}
                onPointerDown={(event) => longPress.start(event, row.nodeId)}
                onPointerMove={longPress.move}
                onPointerUp={longPress.end}
                onPointerCancel={longPress.end}
                onPointerLeave={longPress.end}
                onContextMenu={(event) => {
                  event.preventDefault();
                  onShowMenu(row.nodeId, event.clientX, event.clientY);
                }}
              >
                <td className="topology-list-select">
                  <input
                    type="checkbox"
                    checked={selected}
                    aria-label={tr(locale, "topology.selection.toggle", {
                      name: row.name,
                    })}
                    onChange={() => onToggleNode?.(row.nodeId)}
                    onClick={(event) => event.stopPropagation()}
                    onKeyDown={(event) => event.stopPropagation()}
                  />
                </td>
                <td>
                  <strong>{row.name}</strong>
                  {row.isSelf && (
                    <span className="topology-list-self">
                      {label(locale, "topology.list.self")}
                    </span>
                  )}
                </td>
                <td>
                  <ul className="topology-list-networks">
                    {row.networks.map((network) => (
                      <li key={network.networkId}>
                        <svg
                          viewBox="0 0 24 12"
                          className="topology-network-swatch"
                          aria-hidden="true"
                        >
                          <line
                            x1="1"
                            y1="6"
                            x2="23"
                            y2="6"
                            stroke={network.color}
                            strokeDasharray={network.dash}
                            strokeWidth="2"
                          />
                        </svg>
                        {network.name}
                        <span className="topology-list-role">
                          {label(locale, `join_request.role.${network.role}`)}
                        </span>
                      </li>
                    ))}
                  </ul>
                </td>
                <td>
                  {row.capabilities.length === 0
                    ? label(locale, "status.capability.unknown")
                    : row.capabilities
                        .map((capability) =>
                          label(locale, `capability.${capability}`),
                        )
                        .join(" · ")}
                </td>
                <td>
                  <span className="topology-health-text">
                    <HealthBadgeInline health={row.health} />
                    {healthLabel(locale, row.health)}
                  </span>
                </td>
                <td>
                  <ul className="topology-list-connections">
                    {CONNECTION_ORDER.map((state) => (
                      <li key={state} className={state}>
                        <span>{label(locale, `topology.connection.${state}`)}</span>
                        <strong>{row.connections[state]}</strong>
                      </li>
                    ))}
                  </ul>
                </td>
              </tr>
            );
          })}
          <tr
            className="topology-list-spacer"
            role="presentation"
            aria-hidden="true"
          >
            <td colSpan={6} style={{ height: `${bottomSpacer}px` }} />
          </tr>
        </tbody>
      </table>
    </div>
  );
}

function Legend({
  topology,
  locale,
  mode,
}: {
  topology: TopologySnapshot;
  locale: Locale;
  mode: TopologyColorMode;
}): JSX.Element {
  const visuals = networkVisuals(topology, mode);
  return (
    <details className="topology-legend">
      <summary>{label(locale, "topology.legend.title")}</summary>
      <div className="topology-legend-grid">
        <section aria-label={label(locale, "topology.legend.networks")}>
          <h3>{label(locale, "topology.legend.networks")}</h3>
          <ul>
            {topology.boundaries.map((boundary) => {
              const visual = visuals.get(boundary.network_id);
              return (
                <li key={boundary.network_id}>
                  <svg
                    viewBox="0 0 24 12"
                    aria-hidden="true"
                    className="topology-legend-line"
                  >
                    <line
                      x1="1"
                      y1="6"
                      x2="23"
                      y2="6"
                      stroke={visual?.color}
                      strokeDasharray={visual?.dash}
                      strokeWidth="2"
                    />
                  </svg>
                  <span>{boundary.name}</span>
                </li>
              );
            })}
          </ul>
        </section>
        <section aria-label={label(locale, "topology.legend.capabilities")}>
          <h3>{label(locale, "topology.legend.capabilities")}</h3>
          <ul>
            {CAPABILITY_ORDER.map((capability: CapabilityKind) => (
              <li key={capability}>
                <span
                  className="topology-capability-swatch"
                  style={{ background: capabilityColor(capability, mode) }}
                  aria-hidden="true"
                />
                <span>{label(locale, `capability.${capability}`)}</span>
              </li>
            ))}
          </ul>
        </section>
        <section aria-label={label(locale, "topology.legend.health")}>
          <h3>{label(locale, "topology.legend.health")}</h3>
          <ul>
            {HEALTH_ORDER.map((health) => (
              <li key={health}>
                <HealthBadgeInline health={health} />
                <span>{healthLabel(locale, health)}</span>
              </li>
            ))}
          </ul>
        </section>
        <section aria-label={label(locale, "topology.legend.connections")}>
          <h3>{label(locale, "topology.legend.connections")}</h3>
          <ul>
            {(["active", "idle", "stale"] as const).map((state) => (
              <li key={state}>
                <svg
                  viewBox="0 0 24 12"
                  aria-hidden="true"
                  className="topology-legend-line"
                >
                  <line
                    x1="1"
                    y1="6"
                    x2="23"
                    y2="6"
                    stroke="currentColor"
                    strokeDasharray={connectionDash(state)}
                    strokeWidth="2"
                  />
                </svg>
                <span>{label(locale, `topology.connection.${state}`)}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>
      <p className="topology-legend-note">
        {label(locale, "topology.legend.overlap")}
      </p>
    </details>
  );
}

export function TopologyView({
  topology,
  locale,
  presentationSignals,
  emptyDetailKey,
  filters,
  onFiltersChange,
  selectedNodeIds = EMPTY_SELECTED_NODE_IDS,
  onToggleNode,
  onOpenNode,
  networkId = null,
  membersByNodeId = new Map<string, NetworkMember>(),
  lifecycleActions,
  onPrepareLifecycle,
  onClearSelection,
  onSelectNetwork,
  selectionNotice = "",
  peers = null,
  relayConnections = null,
  networks = null,
}: Props): JSX.Element {
  const presentation = topologyPresentation(topology, presentationSignals);
  const narrowViewport = useNarrowViewport();
  const [view, setView] = useState<TopologyViewMode>(() =>
    narrowViewport ? "list" : "graph",
  );
  const viewWasExplicitRef = useRef(false);
  const [mode, setMode] = useState<TopologyColorMode>("default");
  const [highContrast, setHighContrast] = useState(false);
  const [zoom, setZoom] = useState<number>(1);
  const [frozenTopology, setFrozenTopology] = useState<TopologySnapshot | null>(
    null,
  );
  const [focusRequest, setFocusRequest] = useState(0);
  const [layoutPersistence, setLayoutPersistence] = useState(() =>
    loadPersistedTopologyPositions(),
  );
  const [internalFilters, setInternalFilters] = useState<TopologyFilters>({
    ...EMPTY_TOPOLOGY_FILTERS,
  });
  const [hover, setHover] = useState<HoverState | null>(null);
  const [menu, setMenu] = useState<NodeMenuState | null>(null);
  const menuOpenRef = useRef(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuNodeIdRef = useRef<string | null>(null);
  const activeFilters = filters ?? internalFilters;
  const scopedFilters = useMemo(
    () => ({
      ...activeFilters,
      networkId: networkId ?? activeFilters.networkId,
    }),
    [activeFilters, networkId],
  );
  const fixedPositions = layoutPersistence.positions;
  const layoutStorageStatus = layoutPersistence.status;
  const deferredFilters = useDeferredValue(scopedFilters);
  const sourceTopology = frozenTopology ?? topology;
  const sourceIndex = useMemo(
    () => (sourceTopology ? cachedTopologyIndex(sourceTopology) : null),
    [sourceTopology],
  );
  const filtered = useMemo(
    () =>
      sourceTopology && sourceIndex
        ? filteredTopologySnapshot(
            sourceTopology,
            deferredFilters,
            sourceIndex,
          )
        : null,
    [deferredFilters, sourceIndex, sourceTopology],
  );
  const visible = filtered ?? sourceTopology;
  const displayed = visible ?? sourceTopology;
  const displayedIndex = useMemo(() => {
    if (!displayed) return null;
    if (displayed === sourceTopology && sourceIndex) return sourceIndex;
    return createTopologyIndex(displayed, sourceIndex);
  }, [displayed, sourceIndex, sourceTopology]);
  const transportHints = useMemo(
    () =>
      displayed
        ? buildTopologyGraphHints({
            topology: displayed,
            peers,
            relayConnections,
            networks,
          })
        : EMPTY_GRAPH_HINTS,
    [displayed, networks, peers, relayConnections],
  );
  const focusTargetNodeId =
    visible?.nodes.find((node) => node.is_self)?.node_id ?? null;
  const visibleTopologyRef = useRef(visible);

  useEffect(() => {
    visibleTopologyRef.current = visible;
  }, [visible]);

  useEffect(() => {
    menuOpenRef.current = menu !== null;
  }, [menu]);

  const restoreTopologyFocus = useCallback((nodeId: string): void => {
    window.setTimeout(() => {
      const nodes = [
        ...document.querySelectorAll<HTMLElement>("[data-node-id]"),
      ];
      const preferred = nodes.find(
        (element) => element.dataset.nodeId === nodeId,
      );
      const fallback =
        visibleTopologyRef.current?.nodes.find((node) => node.is_self)
          ?.node_id ??
        visibleTopologyRef.current?.nodes[0]?.node_id ??
        null;
      const target =
        preferred ??
        nodes.find((element) => element.dataset.nodeId === fallback);
      target?.focus();
      target?.scrollIntoView?.({ block: "center", inline: "center" });
    }, 0);
  }, []);

  const closeMenu = useCallback(
    (restoreFocus = true): void => {
      const nodeId = menuNodeIdRef.current;
      menuNodeIdRef.current = null;
      setMenu(null);
      if (restoreFocus && nodeId) restoreTopologyFocus(nodeId);
    },
    [restoreTopologyFocus],
  );

  useEffect(() => {
    if (!viewWasExplicitRef.current) {
      setView(narrowViewport ? "list" : "graph");
    }
  }, [narrowViewport]);

  useEffect(() => {
    if (!menu) return;
    const focusTimer = window.setTimeout(() => {
      const firstAction = menuRef.current?.querySelector<HTMLButtonElement>(
        'button[role="menuitem"]:not([aria-disabled="true"])',
      );
      (firstAction ?? menuRef.current)?.focus();
    }, 0);
    function closeOnOutside(event: PointerEvent): void {
      if (!menuRef.current?.contains(event.target as Node)) closeMenu(false);
    }
    function closeOnEscape(event: KeyboardEvent): void {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopPropagation();
      closeMenu(true);
    }
    document.addEventListener("pointerdown", closeOnOutside);
    document.addEventListener("keydown", closeOnEscape);
    return () => {
      window.clearTimeout(focusTimer);
      document.removeEventListener("pointerdown", closeOnOutside);
      document.removeEventListener("keydown", closeOnEscape);
    };
  }, [closeMenu, menu]);

  function changeView(nextView: TopologyViewMode): void {
    viewWasExplicitRef.current = true;
    setView(nextView);
  }

  function changeFilters(next: TopologyFilters): void {
    if (onFiltersChange) onFiltersChange(next);
    else setInternalFilters(next);
  }

  const showHover = useCallback((nodeId: string, rect: DOMRect): void => {
    setHover((current) => {
      if (menuOpenRef.current) return current;
      const position = rectPosition(rect);
      const clamped = clampOverlayPosition(
        position.x + 14,
        position.y + 14,
        340,
        190,
      );
      return { nodeId, x: clamped.x, y: clamped.y };
    });
  }, []);

  const hideHover = useCallback((): void => setHover(null), []);

  const showMenu = useCallback(
    (
      nodeId: string,
      x: number,
      y: number,
      layoutPosition?: TopologyNodePosition,
    ): void => {
      setHover(null);
      const clamped = clampOverlayPosition(x, y, 270, 360);
      menuNodeIdRef.current = nodeId;
      setMenu({ nodeId, x: clamped.x, y: clamped.y, layoutPosition });
    },
    [],
  );

  const pinNodePosition = useCallback(
    (nodeId: string, position: TopologyNodePosition): void => {
      const next = new Map(fixedPositions);
      next.set(nodeId, position);
      const persisted = savePersistedTopologyPositions(next);
      setLayoutPersistence({
        positions: next,
        status: persisted ? "loaded" : "unavailable",
      });
    },
    [fixedPositions],
  );

  function resetLayout(): void {
    const cleared = clearPersistedTopologyPositions();
    setLayoutPersistence({
      positions: new Map<string, TopologyNodePosition>(),
      status: cleared ? "empty" : "unavailable",
    });
  }

  function zoomBy(direction: -1 | 1): void {
    setZoom((current) => {
      const next = direction === 1 ? current * ZOOM_STEP : current / ZOOM_STEP;
      return Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, next));
    });
  }

  function toggleFrozen(): void {
    setFrozenTopology((current) => (current ? null : topology));
  }

  function locateCurrentNode(event: ReactMouseEvent<HTMLButtonElement>): void {
    if (!focusTargetNodeId) return;
    const options = event.currentTarget.closest("details");
    if (options) options.open = false;
    setFocusRequest((current) => current + 1);
  }

  if (!presentation.canRender || !sourceTopology) {
    return (
      <div className="topology-stage topology-stage-empty">
        <TopologyPresentationNotices
          presentation={presentation}
          locale={locale}
          emptyDetailKey={emptyDetailKey}
        />
      </div>
    );
  }

  if (!displayed || !displayedIndex) {
    return (
      <div className="empty-state">
        {label(locale, "topology.empty.unavailable")}
      </div>
    );
  }
  const hoverNode = hover ? sourceIndex?.nodesById.get(hover.nodeId) : null;
  const menuNode = menu ? sourceIndex?.nodesById.get(menu.nodeId) : null;
  const selectionCount = [...selectedNodeIds].filter((nodeId) =>
    sourceIndex?.nodesById.has(nodeId),
  ).length;
  const percentage = Math.round(zoom * 100);

  return (
    <div
      className={`topology-view ${highContrast ? "topology-high-contrast" : ""}`}
      data-color-mode={mode}
      data-frozen={frozenTopology ? "true" : "false"}
      data-layout-fixed-count={fixedPositions.size}
      data-layout-pinned={fixedPositions.size > 0 ? "true" : "false"}
      data-layout-storage-status={layoutStorageStatus}
      data-topology-state={presentation.kind}
      data-view={view}
    >
      <TopologyPresentationNotices
        presentation={presentation}
        locale={locale}
      />
      <div className="topology-stage">
        <div
          className="topology-floating-toolbar"
          role="group"
          aria-label={label(locale, "topology.navigation.label")}
        >
          <button
            type="button"
            className="topology-icon-button"
            aria-label={label(locale, "topology.zoom.out")}
            title={label(locale, "topology.zoom.out")}
            disabled={view !== "graph" || zoom <= ZOOM_MIN}
            onClick={() => zoomBy(-1)}
          >
            <Minus size={16} aria-hidden="true" />
          </button>
          <span
            className="topology-zoom-status"
            role="status"
            aria-live="polite"
          >
            {tr(locale, "topology.zoom.level", {
              percent: String(percentage),
            })}
          </span>
          <button
            type="button"
            className="topology-icon-button"
            aria-label={label(locale, "topology.zoom.in")}
            title={label(locale, "topology.zoom.in")}
            disabled={view !== "graph" || zoom >= ZOOM_MAX}
            onClick={() => zoomBy(1)}
          >
            <Plus size={16} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="topology-icon-button"
            aria-label={label(locale, "topology.zoom.reset")}
            title={label(locale, "topology.zoom.reset")}
            disabled={view !== "graph" || zoom === 1}
            onClick={() => setZoom(1)}
          >
            <RotateCcw size={15} aria-hidden="true" />
          </button>
        </div>

        <div
          className="topology-stage-actions"
          role="group"
          aria-label={label(locale, "topology.view.label")}
        >
          <div className="topology-view-switch" role="group">
            <button
              type="button"
              aria-label={label(locale, "topology.view.graph")}
              aria-pressed={view === "graph"}
              title={label(locale, "topology.view.graph")}
              onClick={() => changeView("graph")}
            >
              <Network size={16} aria-hidden="true" />
            </button>
            <button
              type="button"
              aria-label={label(locale, "topology.view.list")}
              aria-pressed={view === "list"}
              title={label(locale, "topology.view.list")}
              onClick={() => changeView("list")}
            >
              <List size={16} aria-hidden="true" />
            </button>
          </div>
          <details className="topology-options">
            <summary
              className="topology-icon-button"
              aria-label={label(locale, "topology.view.label")}
            >
              <MoreHorizontal size={17} aria-hidden="true" />
            </summary>
            <div className="topology-options-panel">
              <div
                className="topology-color-switch"
                role="group"
                aria-label={label(locale, "topology.mode.label")}
              >
                <button
                  type="button"
                  aria-pressed={mode === "default"}
                  onClick={() => setMode("default")}
                >
                  {label(locale, "topology.mode.default")}
                </button>
                <button
                  type="button"
                  aria-pressed={mode === "colorblind"}
                  onClick={() => setMode("colorblind")}
                >
                  {label(locale, "topology.mode.colorblind")}
                </button>
              </div>
              <label className="topology-contrast-toggle">
                <input
                  type="checkbox"
                  checked={highContrast}
                  onChange={(event) =>
                    setHighContrast(event.currentTarget.checked)
                  }
                />
                <span>{label(locale, "topology.mode.high_contrast")}</span>
              </label>
              <div className="topology-option-actions">
                <button
                  type="button"
                  className="topology-control-button topology-control-wide"
                  disabled={view !== "graph" || fixedPositions.size === 0}
                  onClick={resetLayout}
                >
                  <PinOff size={15} aria-hidden="true" />
                  <span>{label(locale, "topology.layout.reset")}</span>
                </button>
                <button
                  type="button"
                  className="topology-control-button topology-control-wide"
                  aria-pressed={Boolean(frozenTopology)}
                  onClick={toggleFrozen}
                >
                  {frozenTopology ? (
                    <Play size={15} aria-hidden="true" />
                  ) : (
                    <Pause size={15} aria-hidden="true" />
                  )}
                  <span>
                    {label(
                      locale,
                      frozenTopology
                        ? "topology.freeze.unfreeze"
                        : "topology.freeze.freeze",
                    )}
                  </span>
                </button>
                <button
                  type="button"
                  className="topology-control-button topology-control-wide"
                  disabled={!focusTargetNodeId}
                  onClick={locateCurrentNode}
                >
                  <LocateFixed size={15} aria-hidden="true" />
                  <span>{label(locale, "topology.locate.current")}</span>
                </button>
              </div>
              <FilterToolbar
                topology={sourceTopology}
                locale={locale}
                filters={activeFilters}
                visibleCount={displayed.nodes.length}
                onChange={changeFilters}
              />
              {layoutStorageStatus === "unavailable" ? (
                <p className="topology-layout-status warning" role="status">
                  {label(locale, "topology.layout.storage_unavailable")}
                </p>
              ) : layoutStorageStatus === "invalid" ||
                layoutStorageStatus === "unsupported_version" ? (
                <p className="topology-layout-status warning" role="status">
                  {label(locale, "topology.layout.storage_invalid")}
                </p>
              ) : fixedPositions.size > 0 ? (
                <p className="topology-layout-status" role="status">
                  {tr(locale, "topology.layout.pinned", {
                    count: String(fixedPositions.size),
                  })}
                </p>
              ) : null}
            </div>
          </details>
        </div>

        {displayed.nodes.length === 0 ? (
          <div className="empty-state">
            {label(locale, "topology.filters.empty")}
          </div>
        ) : view === "graph" ? (
          <GraphView
            topology={displayed}
            index={displayedIndex}
            locale={locale}
            mode={mode}
            zoom={zoom}
            fixedPositions={fixedPositions}
            focusRequest={focusRequest}
            focusTargetNodeId={focusTargetNodeId}
            selectedNodeIds={selectedNodeIds}
            onOpenNode={onOpenNode}
            onToggleNode={onToggleNode}
            onPinNode={pinNodePosition}
            onShowHover={showHover}
            onHideHover={hideHover}
            onShowMenu={showMenu}
            hints={transportHints}
            onZoomChange={setZoom}
          />
        ) : (
          <ListView
            topology={displayed}
            index={displayedIndex}
            locale={locale}
            mode={mode}
            focusRequest={focusRequest}
            focusTargetNodeId={focusTargetNodeId}
            selectedNodeIds={selectedNodeIds}
            onOpenNode={onOpenNode}
            onToggleNode={onToggleNode}
            onShowHover={showHover}
            onHideHover={hideHover}
            onShowMenu={showMenu}
          />
        )}
        <footer className="topology-canvas-footer">
          <div className="topology-network-chips">
            {displayed.boundaries.map((boundary) => (
              <button
                type="button"
                className={
                  boundary.network_id === networkId ? "active" : undefined
                }
                aria-pressed={boundary.network_id === networkId}
                key={boundary.network_id}
                onClick={() => onSelectNetwork?.(boundary.network_id)}
              >
                <span aria-hidden="true" />
                {boundary.name}
              </button>
            ))}
          </div>
          <Legend topology={displayed} locale={locale} mode={mode} />
        </footer>
      </div>
      {selectionCount > 0 ? (
        <section className="topology-selection-bar" aria-live="polite">
          <div>
            <strong>
              {tr(locale, "topology.selection.count", {
                count: String(selectionCount),
              })}
            </strong>
            <span>{label(locale, "topology.selection.hint")}</span>
          </div>
          <button
            type="button"
            className="secondary-button"
            onClick={() => {
              setHover(null);
              onClearSelection?.();
            }}
          >
            <X size={14} />
            {label(locale, "topology.selection.clear")}
          </button>
        </section>
      ) : null}
      {selectionNotice ? (
        <p className="topology-selection-notice" role="status">
          {selectionNotice}
        </p>
      ) : null}
      {hoverNode ? (
        <NodeHoverCard
          node={hoverNode}
          member={membersByNodeId.get(hoverNode.node_id)}
          locale={locale}
          networkId={networkId}
          hint={transportHints.nodes.get(hoverNode.node_id)}
          x={hover?.x ?? 0}
          y={hover?.y ?? 0}
        />
      ) : null}
      {menu && menuNode ? (
        <NodeActionMenu
          node={menuNode}
          locale={locale}
          selected={selectedNodeIds.has(menuNode.node_id)}
          lifecycleActions={lifecycleActions?.(menuNode.node_id) ?? []}
          layoutPinned={fixedPositions.has(menuNode.node_id)}
          layoutPosition={menu.layoutPosition}
          x={menu.x}
          y={menu.y}
          menuRef={menuRef}
          onOpen={(nodeId) => onOpenNode?.(nodeId)}
          onToggle={(nodeId) => onToggleNode?.(nodeId)}
          onPinLayout={pinNodePosition}
          onPrepareLifecycle={(nodeId, action) =>
            onPrepareLifecycle?.(nodeId, action)
          }
          onClose={closeMenu}
        />
      ) : null}
    </div>
  );
}
