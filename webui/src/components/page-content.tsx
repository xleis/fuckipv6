import * as ContextMenu from "@radix-ui/react-context-menu";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { useQueryClient } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  flexRender,
  getCoreRowModel,
  useReactTable,
  type ColumnDef,
} from "@tanstack/react-table";
import {
  Activity,
  AlertTriangle,
  ArrowDownToLine,
  ArrowUpFromLine,
  Boxes,
  Check,
  CheckCircle2,
  CircleDot,
  Copy,
  Cpu,
  Database,
  DoorOpen,
  Ellipsis,
  FolderOpen,
  Gauge,
  Globe2,
  KeyRound,
  Network,
  Plus,
  RadioTower,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  UserPlus,
  Waypoints,
  Wifi,
  WifiOff,
  type LucideIcon,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type JSX,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from "react";
import type {
  ActivityEntry,
  EffectiveAccessReason,
  EffectivePolicyLayer,
  ExitHealthEvidence,
  ExitHealthLayer,
  ExitHealthProtocol,
  ExitHealthTarget,
  ExitSelectionSource,
  LeakDetectionEvidence,
  LeakDetectionProtocol,
  LeakDetectionState,
  LeakDetectionTarget,
  NodeDiagnosticLayer,
  NodeDiagnosticState,
  NodeDiagnosticsSnapshot,
  NodeExitSelectionSnapshot,
  NodeLogEntry,
  NodeNetworkSnapshot,
  NodePeerSnapshot,
  NodeProblem,
  LocalExitCapabilityStage,
  NodeRoutingDefaultAction,
  NodeRoutingSummarySnapshot,
  NodeRoutingTargetSnapshot,
  NodeSnapshot,
  NodeUiAction,
  NodeUiPage,
  RelayAuthorizationAuditSnapshot,
  RelayAuthorizationDiagnostic,
  RelayAuthorizationSourceDiagnostic,
  RelayExistingSessionPolicy,
  RelayGovernanceAction,
  RelayGovernanceAuditSnapshot,
  RelayGovernanceEvent,
  RelayHealthIssue,
  RelayHealthSnapshot,
  RelayHealthStatus,
  RelayLimitPolicy,
  RelayLimitSource,
  RelayMeasurementState,
  TrafficFailureKind,
} from "../../../contracts/typescript/node-contract-v1";
import {
  EMPTY_ACTIVITY_FILTERS,
  activityCategory,
  activityFilterOptions,
  activityObjectTarget,
  activitySeverity,
  activityTimeBound,
  filterActivityEntries,
  orderedActivityEntries,
  type ActivityFilters,
  type ActivityPresentationSignals,
} from "../activity";
import type {
  RelayAuditExportReceipt,
  RelayAuditExportRequest,
} from "../api/owner-audit";
import { ownerPasswordErrorKey, SESSION_QUERY_KEY, updateOwnerPassword } from "../api/session";
import {
  i18n,
  label,
  primaryStatus,
  problemText,
  problemTextWithRecovery,
  trafficProtectionStatus,
  type ActionValues,
} from "../contract/invariants";
import {
  EMPTY_DISCOVERY_FILTERS,
  discoveryFacets,
  discoveryHasStaleResults,
  projectDiscovery,
  type DiscoveryFilters,
  type DiscoveryProjection,
  type DiscoveryResult,
} from "../discovery";
import { t, tr } from "../i18n";
import { resolveNetworkMembershipId } from "../members";
import { projectSecurityState } from "../security-state";
import { advancedSettingsGroups } from "../settings";
import type { TopologyActionSubmit } from "../topology-actions";
import type { TopologyPresentationSignals } from "../topology-presentation";
import { FilesPage } from "./files-page";
import { TopologyPage } from "./topology-page";

const TOPOLOGY_ACTION_IDS = new Set([
  "list_network_members",
  "preview_member_removal",
  "change_member_lifecycle",
]);

type PageContentProps = {
  ownerPasswordConfigured?: boolean;
  page: NodeUiPage;
  snapshot: NodeSnapshot;
  locale: Locale;
  selectedNetwork: string;
  recentDiagnostics: NodeDiagnosticsSnapshot | null;
  headingActions?: ReactNode;
  pageStatus?: ReactNode;
  footer?: ReactNode;
  onSelectNetwork(name: string): void;
  onNavigate(pageId: string): void;
  onRequestAction(actionId: string, initialValues?: ActionValues): void;
  onRunAction(actionId: string): Promise<void>;
  manifestActions?: NodeUiAction[];
  onSubmitAction?: TopologyActionSubmit;
  topologySignals?: TopologyPresentationSignals;
  activitySignals?: ActivityPresentationSignals;
  onExportRelayAudit?: (
    request: RelayAuditExportRequest,
  ) => Promise<RelayAuditExportReceipt>;
};

function empty(text: string): JSX.Element {
  return <div className="empty-state">{text}</div>;
}

function localExitTone(stage: LocalExitCapabilityStage): string {
  if (stage === "enabled") return "good";
  if (stage === "failed") return "bad";
  if (["listening", "health_checking", "draining", "cleaning"].includes(stage))
    return "warn";
  return "neutral";
}

function exitSelectionSourceLabel(
  locale: Locale,
  source: ExitSelectionSource,
): string {
  if (source.scope === "group")
    return tr(locale, "exit_governance.source.group", {
      group_id: source.group_id,
    });
  return label(locale, `exit_governance.source.${source.scope}`);
}

function exitSelectionReasonLabel(locale: Locale, code: string): string {
  const suffix = code
    .replace(/^domain\.exit_selection_/, "")
    .replace(/^exit\.selection\./, "")
    .replace(/^exit\.availability\./, "");
  const key = `exit_governance.reason.${suffix}`;
  const localized = label(locale, key);
  return localized === key ? code : localized;
}

function statusTone(value: string): string {
  if (
    ["online", "running", "enabled", "available", "up", "protected"].includes(
      value,
    )
  )
    return "good";
  if (
    [
      "failed",
      "error",
      "unavailable",
      "unsupported",
      "down",
      "fail_closed",
    ].includes(value)
  )
    return "bad";
  if (
    [
      "degraded",
      "connecting",
      "starting",
      "stopping",
      "migrating",
      "explicit_direct_fallback",
    ].includes(value)
  )
    return "warn";
  return "neutral";
}

function trafficFailureLabel(
  locale: Locale,
  failure: TrafficFailureKind,
): string {
  const key = `traffic.session.failure.${failure}`;
  const localized = label(locale, key);
  return localized === key ? failure : localized;
}

function routingTone(status: NodeRoutingSummarySnapshot["status"]): string {
  if (status === "current") return "good";
  if (status === "stale") return "warn";
  return "bad";
}

function routingActionLabel(
  locale: Locale,
  action: NodeRoutingDefaultAction,
): string {
  return label(locale, `routing.action.${action.kind}`);
}

function routingTargetLabel(
  locale: Locale,
  target: NodeRoutingTargetSnapshot | null | undefined,
): string {
  if (!target) return label(locale, "common.none");
  return target.kind === "network"
    ? tr(locale, "routing.target.network", { network: target.network_name })
    : tr(locale, "routing.target.exit", { node: target.node_id });
}

function routingProblemLabel(
  locale: Locale,
  problem: NodeProblem | null | undefined,
): string | null {
  if (!problem) return null;
  return problemText(problem, locale);
}

function NetworkContextMenu({
  network,
  networkId,
  locale,
  onSelectNetwork,
  onNavigate,
  onRequestAction,
}: {
  network: NodeNetworkSnapshot;
  networkId: string | null;
  locale: Locale;
  onSelectNetwork(name: string): void;
  onNavigate(pageId: string): void;
  onRequestAction(actionId: string, initialValues?: ActionValues): void;
}) {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const longPressTimerRef = useRef<number | null>(null);
  const longPressOriginRef = useRef<{ x: number; y: number } | null>(null);
  const longPressScrollAbortRef = useRef<AbortController | null>(null);
  const suppressClickRef = useRef(false);
  const suppressClickTimerRef = useRef<number | null>(null);
  const openedByHistoryRef = useRef(false);

  const cancelLongPress = useCallback(() => {
    if (longPressTimerRef.current !== null) {
      window.clearTimeout(longPressTimerRef.current);
      longPressTimerRef.current = null;
    }
    longPressOriginRef.current = null;
    longPressScrollAbortRef.current?.abort();
    longPressScrollAbortRef.current = null;
  }, []);

  useEffect(() => cancelLongPress, [cancelLongPress]);

  useEffect(() => {
    const closeFromHistory = () => {
      if (!openedByHistoryRef.current) return;
      openedByHistoryRef.current = false;
      setMenuOpen(false);
      window.requestAnimationFrame(() => menuButtonRef.current?.focus());
    };
    window.addEventListener("popstate", closeFromHistory);
    return () => window.removeEventListener("popstate", closeFromHistory);
  }, []);

  function navigate(pageId: string): void {
    onSelectNetwork(network.name);
    onNavigate(pageId);
  }

  function leaveNetwork(): void {
    onSelectNetwork(network.name);
    onRequestAction("leave_network", { network_name: network.name });
  }

  function openMembers(): void {
    if (!networkId) return;
    onSelectNetwork(network.name);
    onRequestAction("list_network_members", { network_id: networkId });
  }

  function handleMenuOpenChange(open: boolean): void {
    if (open) {
      setMenuOpen(true);
      return;
    }
    if (
      openedByHistoryRef.current &&
      window.history.state?.networkActionSheet === network.name
    ) {
      window.history.back();
      return;
    }
    setMenuOpen(false);
  }

  function startLongPress(event: ReactPointerEvent<HTMLElement>): void {
    if (
      event.pointerType === "mouse" ||
      (event.target as Element).closest("button")
    ) {
      return;
    }
    cancelLongPress();
    longPressOriginRef.current = { x: event.clientX, y: event.clientY };
    const scrollAbort = new AbortController();
    longPressScrollAbortRef.current = scrollAbort;
    window.addEventListener("scroll", cancelLongPress, {
      capture: true,
      passive: true,
      signal: scrollAbort.signal,
    });
    longPressTimerRef.current = window.setTimeout(() => {
      longPressTimerRef.current = null;
      longPressOriginRef.current = null;
      suppressClickRef.current = true;
      openedByHistoryRef.current = true;
      window.history.pushState(
        {
          ...(window.history.state ?? {}),
          networkActionSheet: network.name,
        },
        "",
      );
      setMenuOpen(true);
    }, 450);
  }

  function finishLongPress(): void {
    cancelLongPress();
    if (!suppressClickRef.current) return;
    if (suppressClickTimerRef.current !== null) {
      window.clearTimeout(suppressClickTimerRef.current);
    }
    suppressClickTimerRef.current = window.setTimeout(() => {
      suppressClickRef.current = false;
      suppressClickTimerRef.current = null;
    }, 500);
  }

  function moveLongPress(event: ReactPointerEvent<HTMLElement>): void {
    const origin = longPressOriginRef.current;
    if (
      origin &&
      (Math.abs(event.clientX - origin.x) > 10 ||
        Math.abs(event.clientY - origin.y) > 10)
    ) {
      cancelLongPress();
    }
  }

  function blockClickAfterLongPress(event: ReactMouseEvent<HTMLElement>): void {
    if (!suppressClickRef.current) return;
    suppressClickRef.current = false;
    if (suppressClickTimerRef.current !== null) {
      window.clearTimeout(suppressClickTimerRef.current);
      suppressClickTimerRef.current = null;
    }
    event.preventDefault();
    event.stopPropagation();
  }

  return (
    <ContextMenu.Root
      onOpenChange={(open) => {
        if (!open && document.activeElement === document.body) {
          menuButtonRef.current?.focus();
        }
      }}
    >
      <ContextMenu.Trigger asChild>
        <article
          className={`network-card ${statusTone(network.status)}`}
          tabIndex={-1}
          onPointerDown={startLongPress}
          onPointerMove={moveLongPress}
          onPointerUp={finishLongPress}
          onPointerCancel={cancelLongPress}
          onPointerLeave={cancelLongPress}
          onClickCapture={blockClickAfterLongPress}
        >
          <div className="network-card-head">
            <div className="network-icon">
              <Network size={18} />
            </div>
            <div className="network-name">
              <strong>{network.name}</strong>
              <span>{network.tun_name}</span>
            </div>
            <span className={`status-pill ${statusTone(network.status)}`}>
              {t(locale, `status.network.${network.status}`)}
            </span>
            <DropdownMenu.Root
              open={menuOpen}
              onOpenChange={handleMenuOpenChange}
            >
              <DropdownMenu.Trigger asChild>
                <button
                  ref={menuButtonRef}
                  className="icon-button network-actions-trigger"
                  type="button"
                  aria-label={`${label(locale, "common.actions")} · ${network.name}`}
                >
                  <Ellipsis size={16} />
                </button>
              </DropdownMenu.Trigger>
              <DropdownMenu.Portal>
                <DropdownMenu.Content
                  className="dropdown-content network-actions-menu"
                  align="end"
                  sideOffset={8}
                >
                  <DropdownMenu.Label className="dropdown-label">
                    {label(locale, "common.navigation")}
                  </DropdownMenu.Label>
                  <DropdownMenu.Item
                    className="dropdown-item"
                    onSelect={() => navigate("peers")}
                  >
                    {label(locale, "nav.peers")}
                  </DropdownMenu.Item>
                  <DropdownMenu.Item
                    className="dropdown-item"
                    onSelect={() => navigate("routing")}
                  >
                    {label(locale, "nav.routing")}
                  </DropdownMenu.Item>
                  <DropdownMenu.Item
                    className="dropdown-item"
                    onSelect={() => navigate("traffic")}
                  >
                    {label(locale, "nav.traffic")}
                  </DropdownMenu.Item>
                  {networkId ? (
                    <DropdownMenu.Item
                      className="dropdown-item"
                      onSelect={openMembers}
                    >
                      {label(locale, "action.list_network_members")}
                    </DropdownMenu.Item>
                  ) : null}
                  <DropdownMenu.Separator className="context-separator" />
                  <DropdownMenu.Item
                    className="dropdown-item danger"
                    onSelect={leaveNetwork}
                  >
                    {label(locale, "action.leave_network")}
                  </DropdownMenu.Item>
                </DropdownMenu.Content>
              </DropdownMenu.Portal>
            </DropdownMenu.Root>
          </div>
          <div className="network-metrics">
            <div>
              <span>{label(locale, "common.node_navigation")}</span>
              <strong>{network.peer_count}</strong>
            </div>
            <div>
              <span>{formatDuration(locale, network.uptime_secs)}</span>
              <strong>{network.roles.join(" · ") || "member"}</strong>
            </div>
          </div>
          <div className="network-addresses">
            <code>{network.assigned_ipv4 ?? "IPv4 —"}</code>
            <code>{network.assigned_ipv6 ?? "IPv6 —"}</code>
          </div>
        </article>
      </ContextMenu.Trigger>
      <ContextMenu.Portal>
        <ContextMenu.Content className="context-menu network-actions-menu">
          <ContextMenu.Label className="dropdown-label">
            {label(locale, "common.navigation")}
          </ContextMenu.Label>
          <ContextMenu.Item
            className="context-item"
            onSelect={() => navigate("peers")}
          >
            {label(locale, "nav.peers")}
          </ContextMenu.Item>
          <ContextMenu.Item
            className="context-item"
            onSelect={() => navigate("routing")}
          >
            {label(locale, "nav.routing")}
          </ContextMenu.Item>
          <ContextMenu.Item
            className="context-item"
            onSelect={() => navigate("traffic")}
          >
            {label(locale, "nav.traffic")}
          </ContextMenu.Item>
          {networkId ? (
            <ContextMenu.Item className="context-item" onSelect={openMembers}>
              {label(locale, "action.list_network_members")}
            </ContextMenu.Item>
          ) : null}
          <ContextMenu.Separator className="context-separator" />
          <ContextMenu.Item
            className="context-item danger"
            onSelect={leaveNetwork}
          >
            {label(locale, "action.leave_network")}
          </ContextMenu.Item>
        </ContextMenu.Content>
      </ContextMenu.Portal>
    </ContextMenu.Root>
  );
}

function membershipExitModeLabelKey(
  mode: NonNullable<
    NonNullable<NodeSnapshot["memberships"]>[number]["exit_contribution_mode"]
  >,
): string {
  switch (mode) {
    case "autonomous":
      return "join.exit.autonomous";
    case "required_on_join":
      return "join.exit.required";
    case "approval_required":
      return "join.exit.approval_required";
    case "disabled":
      return "join.exit.not_required";
  }
}

function MembershipPolicyNotice({
  membership,
  snapshot,
  locale,
  onRequestAction,
}: {
  membership: NonNullable<NodeSnapshot["memberships"]>[number];
  snapshot: NodeSnapshot;
  locale: Locale;
  onRequestAction(actionId: string, initialValues?: ActionValues): void;
}) {
  const [exitConfirmed, setExitConfirmed] = useState(false);
  const currentTerms = membership.current_terms;
  const currentHash = membership.current_terms_hash;
  const currentExitObligation =
    currentTerms?.exit_contribution ?? membership.exit_contribution;
  const currentExitScope =
    currentTerms?.exit_contribution_scope ??
    membership.exit_contribution_scope ??
    "not_applicable";
  const currentExitMode =
    currentTerms?.exit_contribution_mode ??
    membership.exit_contribution_mode ??
    (currentExitObligation === "required" ? "required_on_join" : "disabled");
  const exitRequired = currentExitMode === "required_on_join";
  const policyChanged =
    Boolean(currentHash) && currentHash !== membership.terms_hash;
  const confirmationRequired = membership.policy_confirmation_required;
  const localSupported = snapshot.exit_node_capabilities?.supported === true;
  const localEnabled = snapshot.networks.some(
    (network) =>
      network.name === membership.network_name &&
      network.roles.includes("exit_node"),
  );

  return (
    <article
      className="membership-policy-card"
      data-testid={`membership-policy-${membership.network_id}`}
    >
      <div className="membership-policy-heading">
        <div>
          <strong>{membership.network_name}</strong>
          <span>{label(locale, "membership.policy.title")}</span>
        </div>
        <span
          className={`status-pill ${confirmationRequired ? "warn" : "good"}`}
        >
          {tr(
            locale,
            confirmationRequired
              ? "membership.policy.confirmation_required"
              : policyChanged
                ? "membership.policy.notice_only"
                : "membership.policy.acknowledged",
            {
              network: membership.network_name,
            },
          )}
        </span>
      </div>
      <dl className="profile-definition-list membership-policy-details">
        <div>
          <dt>{label(locale, "join.network_policy_revision")}</dt>
          <dd>
            {(currentTerms?.network_policy_revision ??
              membership.network_policy_revision) == null
              ? label(locale, "common.none")
              : i18n().formatInteger(
                  locale,
                  currentTerms?.network_policy_revision ??
                    membership.network_policy_revision ??
                    0,
                )}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "join.privacy_policy_revision")}</dt>
          <dd>
            {(currentTerms?.privacy_policy_revision ??
              membership.privacy_policy_revision) == null
              ? label(locale, "common.none")
              : i18n().formatInteger(
                  locale,
                  currentTerms?.privacy_policy_revision ??
                    membership.privacy_policy_revision ??
                    0,
                )}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "join.exit.scope")}</dt>
          <dd>{label(locale, membershipExitModeLabelKey(currentExitMode))}</dd>
        </div>
        <div>
          <dt>{label(locale, "join.exit_contribution")}</dt>
          <dd>{label(locale, `join.exit.scope.${currentExitScope}`)}</dd>
        </div>
        <div>
          <dt>{label(locale, "membership.policy.current")}</dt>
          <dd>
            {currentHash ??
              membership.terms_hash ??
              label(locale, "common.none")}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "membership.policy.local_exit_state")}</dt>
          <dd>
            {label(
              locale,
              localSupported
                ? "join.exit.local_supported"
                : "join.exit.local_unsupported",
            )}
            {" · "}
            {label(
              locale,
              localEnabled
                ? "join.exit.local_enabled"
                : "join.exit.local_not_enabled",
            )}
          </dd>
        </div>
      </dl>
      {confirmationRequired && currentTerms ? (
        <div className="membership-policy-confirmation">
          <div className="inline-notice warning">
            <ShieldCheck size={15} />
            <span>
              {label(locale, "join.exit.disclosure.purpose")}{" "}
              {label(locale, "join.exit.disclosure.bandwidth")}{" "}
              {label(locale, "join.exit.disclosure.traffic")}{" "}
              {label(locale, "join.exit.disclosure.logging")}{" "}
              {label(locale, "join.exit.disclosure.operational_impact")}{" "}
              {label(locale, "join.exit.disclosure.disable")}
            </span>
          </div>
          {exitRequired ? (
            <label className="check-field join-terms-check">
              <input
                type="checkbox"
                checked={exitConfirmed}
                onChange={(event) => setExitConfirmed(event.target.checked)}
              />
              <span>{label(locale, "membership.policy.confirm_exit")}</span>
            </label>
          ) : null}
          <p>{label(locale, "membership.policy.local_exit_separate")}</p>
          <button
            className="primary-button"
            type="button"
            disabled={!currentHash || (exitRequired && !exitConfirmed)}
            onClick={() =>
              onRequestAction("acknowledge_membership_policy", {
                network_id: membership.network_id,
                expected_terms_hash: currentHash ?? "",
                acknowledged_at_unix_ms: String(Date.now()),
                ...(exitRequired
                  ? { exit_contribution_acknowledged: "true" }
                  : {}),
              })
            }
          >
            {label(locale, "membership.policy.confirm")}
          </button>
        </div>
      ) : null}
    </article>
  );
}

const OVERVIEW_ACTIVITY_ACTIONS = new Set([
  "network.create",
  "network.join",
  "network.leave",
  "network.start",
  "network.stop",
  "network.restart",
  "network.leave",
  "routing.update",
  "network.role.set",
  "membership.change",
  "policy.apply",
  "policy.rollback",
  "node.local_exit.set",
  "network.blacklist.ban",
  "network.blacklist.unban",
  "network.allocation.update",
  "peer.probe",
  "node.start",
  "node.stop",
  "node.restart",
  "node.cleanup_residuals",
  "node.shutdown",
]);

function overviewIssues(snapshot: NodeSnapshot, locale: Locale): string[] {
  const issues: Array<{ key: string; text: string }> = [];
  const seen = new Set<string>();
  const add = (key: string, text: string) => {
    if (seen.has(key)) return;
    seen.add(key);
    issues.push({ key, text });
  };

  for (const network of snapshot.lifecycle.failed_networks) {
    add(
      `network:${network}`,
      tr(locale, "overview.issue.network", {
        network,
        status: label(locale, "status.network.failed"),
      }),
    );
  }

  if (snapshot.last_error) {
    add("last_error", problemTextWithRecovery(snapshot.last_error, locale));
  }

  for (const network of snapshot.networks) {
    if (
      !["connecting", "degraded", "stopping", "failed"].includes(network.status)
    )
      continue;
    add(
      `network:${network.name}`,
      tr(locale, "overview.issue.network", {
        network: network.name,
        status: label(locale, `status.network.${network.status}`),
      }),
    );
  }

  for (const service of snapshot.embedded_services ?? []) {
    if (service.status !== "failed") continue;
    add(
      `service:${service.network_name}`,
      tr(locale, "overview.issue.service", {
        network: service.network_name,
        status: label(locale, "status.service.failed"),
      }),
    );
  }

  return issues.slice(0, 3).map((issue) => issue.text);
}

function activityTitle(entry: ActivityEntry, locale: Locale): string {
  return label(
    locale,
    OVERVIEW_ACTIVITY_ACTIONS.has(entry.action)
      ? `activity.action.${entry.action}`
      : "activity.action.node.command",
  );
}

function recentOverviewActivity(
  snapshot: NodeSnapshot,
  locale: Locale,
): Array<{
  id: string;
  title: string;
  detail: string;
  command?: string;
  auditId: string;
}> {
  return orderedActivityEntries(snapshot.recent_activity)
    .slice(0, 5)
    .map((entry) => ({
      id: entry.audit_id,
      title: activityTitle(entry, locale),
      detail: tr(locale, "overview.activity.detail", {
        outcome: label(locale, `activity.outcome.${entry.outcome}`),
        resource: entry.resource,
      }),
      command: entry.details.command,
      auditId: entry.audit_id,
    }));
}

/** Internal command identifiers never reach the screen: the user sees the
 *  action name, not `node_command:start_node`. */
/** Server detail strings sometimes embed the raw command id; drop it so the
 *  row reads as an outcome, not as a wire identifier. */
function sanitizeActivityDetail(detail: string): string {
  return detail
    .replace(/\s*·?\s*node_command:[a-z0-9_]+/g, "")
    .replace(/node_command:[a-z0-9_]+\s*·?\s*/g, "")
    .trim();
}

function activityCommandLabel(locale: Locale, command: string): string {
  const key = `action.${command.replace(/^node_command:/, "").replace(/_/g, ".")}`;
  const text = label(locale, key);
  return text === key ? "" : text;
}

const OVERVIEW_SHORTCUTS = [
  ["create_network", "action.create_network", Plus],
  ["refresh_discovery_index", "shortcut.discover_networks", Search],
  ["join_network", "action.join_network", UserPlus],
] as const;

function Overview({
  snapshot,
  locale,
  onSelectNetwork,
  onNavigate,
  onRequestAction,
}: Pick<
  PageContentProps,
  "snapshot" | "locale" | "onSelectNetwork" | "onNavigate" | "onRequestAction"
>) {
  const status = primaryStatus(snapshot, locale);
  const traffic = trafficProtectionStatus(snapshot, locale);
  const trafficSession = snapshot.traffic_session;
  const trafficValidation = trafficSession?.validation;
  const trafficEvents = (trafficSession?.events ?? []).slice(-8).reverse();
  const issues = overviewIssues(snapshot, locale);
  const activity = recentOverviewActivity(snapshot, locale);
  const nodeName =
    snapshot.identity?.display_name?.trim() ||
    label(locale, "overview.node_name_fallback");
  const nodeId = snapshot.identity?.node_id;
  const nodeIdCharacters = Array.from(nodeId ?? "");
  const shownNodeId =
    nodeIdCharacters.length <= 20
      ? nodeId
      : `${nodeIdCharacters.slice(0, 12).join("")}…${nodeIdCharacters.slice(-6).join("")}`;
  const unknown = label(locale, "common.unknown");
  const tun = snapshot.tun_capabilities;
  const observedTun = tun?.reasons?.includes("unknown") ? undefined : tun;
  const metrics = [
    ["overview.row.networks", snapshot.networks.length],
    [
      "overview.metric.peers",
      snapshot.networks.reduce((total, network) => total + network.peer_count, 0),
    ],
    [
      "runtime.metric.configured_networks",
      snapshot.configuration?.networks.length ?? unknown,
    ],
    ["common.snapshot", `v${snapshot.revision}`],
  ] as const;
  const environment = [
    [
      "runtime.row.tun_platform",
      observedTun
        ? label(locale, `runtime.value.tun_platform.${observedTun.platform}`)
        : unknown,
    ],
    [
      "runtime.row.tun_supported",
      observedTun
        ? label(locale, observedTun.supported ? "common.yes" : "common.no")
        : unknown,
    ],
    ["runtime.section.services", snapshot.embedded_services?.length ?? unknown],
    [
      "settings.row.granted_permissions",
      snapshot.permissions?.permissions.length ?? unknown,
    ],
  ] as const;
  const shortcut = (actionId: string) => {
    onNavigate("networks");
    onRequestAction(actionId);
  };
  const shortcutButtons = (
    <div className="overview-shortcuts">
      {OVERVIEW_SHORTCUTS.map(([id, key, Icon]) => (
        <button
          className="overview-shortcut"
          type="button"
          key={id}
          onClick={() => shortcut(id)}
        >
          <Icon size={18} aria-hidden="true" />
          <span>{label(locale, key)}</span>
        </button>
      ))}
    </div>
  );
  const hasNetworks = snapshot.networks.length > 0;

  return (
    <div className="page-stack overview-stack">
      <section className={`hero-status ${statusTone(status.id)}`}>
        <div className="hero-status-icon">
          {status.id === "running" ? (
            <CheckCircle2 size={30} />
          ) : status.id === "failed" ? (
            <AlertTriangle size={30} />
          ) : (
            <Activity size={30} />
          )}
        </div>
        <div className="hero-status-copy">
          <span>{label(locale, "common.primary_status")}</span>
          <h2>{nodeName}</h2>
          {nodeId ? (
            <div className="hero-node-identity">
              <span>{label(locale, "overview.node_id")}</span>
              <code title={nodeId}>{shownNodeId}</code>
            </div>
          ) : null}
          <p className="overview-status-line">
            <strong>{status.label}</strong>
            <span>{status.detail}</span>
          </p>
        </div>
        <button
          className="primary-button overview-primary-action"
          type="button"
          onClick={() => onNavigate("node_runtime")}
        >
          {label(locale, "overview.manage_runtime")}
        </button>
      </section>

      <dl className="overview-metrics" data-testid="overview-metrics">
        {metrics.map(([key, value]) => (
          <div key={key}>
            <dt>{label(locale, key)}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>

      <div className="overview-content-grid">
        <div className="overview-column">
        {issues.length > 0 ? (
          <section
            className="surface-card issues-card overview-issues-card"
            data-testid="overview-issues"
          >
            <div className="card-heading">
              <h3>{label(locale, "overview.need_attention")}</h3>
              <AlertTriangle size={17} />
            </div>
            {issues.map((issue) => (
              <p className="issue-row" key={issue}>
                <AlertTriangle size={15} />
                <span>{issue}</span>
              </p>
            ))}
          </section>
        ) : null}

          <section
            className="surface-card overview-networks-card"
            data-testid="overview-networks"
          >
          <div className="card-heading">
            <h3>{label(locale, "overview.networks_title")}</h3>
            <span>{snapshot.networks.length}</span>
          </div>
          {!hasNetworks
            ? empty(label(locale, "common.no_running_networks"))
            : snapshot.networks.map((network) => {
                const config = snapshot.configuration?.networks.find(
                  (candidate) => candidate.network_name === network.name,
                );
                const routing = config
                  ? label(locale, `choice.routing.${config.routing_mode}`)
                  : "—";
                const exit = config?.exit_node
                  ? tr(locale, "overview.exit.selected", {
                      node: config.exit_node,
                    })
                  : label(locale, "overview.exit.none");
                return (
                  <button
                    className="compact-row overview-network-row"
                    type="button"
                    key={network.name}
                    onClick={() => {
                      onSelectNetwork(network.name);
                      onNavigate("networks");
                    }}
                  >
                    <CircleDot size={15} className={statusTone(network.status)} />
                    <span>
                      <strong>{network.name}</strong>
                      <small>
                        {tr(locale, "overview.network.detail", {
                          peers: network.peer_count,
                          tun: network.tun_name,
                        })}
                      </small>
                      <small>
                        {tr(locale, "overview.network.path", { routing, exit })}
                      </small>
                    </span>
                    <span className={`status-pill ${statusTone(network.status)}`}>
                      {label(locale, `status.network.${network.status}`)}
                    </span>
                  </button>
                );
              })}
          </section>

          {hasNetworks ? (
            <section className="surface-card" data-testid="overview-shortcuts">
              <div className="card-heading">
                <h3>{label(locale, "overview.shortcuts")}</h3>
                <Waypoints size={17} aria-hidden="true" />
              </div>
              {shortcutButtons}
            </section>
          ) : null}

          <section className="surface-card" data-testid="overview-environment">
            <div className="card-heading">
              <h3>{label(locale, "overview.environment")}</h3>
              <Cpu size={17} aria-hidden="true" />
            </div>
            <dl className="overview-environment">
              {environment.map(([key, value]) => (
                <div key={key}>
                  <dt>{label(locale, key)}</dt>
                  <dd>{value}</dd>
                </div>
              ))}
            </dl>
          </section>
        </div>

        <div className="overview-column">
        <section
          className={`surface-card traffic-session-card overview-traffic-card ${traffic.tone}`}
          data-testid="overview-traffic-session"
        >
        <div className="card-heading">
          <div>
            <h3>{label(locale, "traffic.session.title")}</h3>
            <p>
              {trafficSession?.changed_at_unix_ms
                ? tr(locale, "traffic.session.changed_at_value", {
                    time: formatTimestamp(
                      locale,
                      trafficSession.changed_at_unix_ms,
                    ),
                  })
                : label(locale, "traffic.session.not_observed")}
            </p>
          </div>
          {traffic.id === "protected" ? (
            <ShieldCheck size={17} />
          ) : traffic.id === "fail_closed" ? (
            <AlertTriangle size={17} />
          ) : (
            <Activity size={17} />
          )}
        </div>
        <div className="traffic-session-summary">
          <span className={`status-pill ${traffic.tone}`}>{traffic.label}</span>
        </div>
        <div className="traffic-session-meta">
            {trafficSession?.reason_code ? (
              <span>
                {label(locale, "traffic.session.reason")}
                <code>{trafficSession.reason_code}</code>
              </span>
            ) : null}
            {trafficSession?.failure ? (
              <span>
                {label(locale, "traffic.session.failure")}
                <code>{trafficFailureLabel(locale, trafficSession.failure)}</code>
              </span>
            ) : null}
        </div>
        {trafficValidation ? (
          <>
            <h4>{label(locale, "traffic.session.validation.title")}</h4>
            <p className="traffic-session-validation-time">
              {tr(locale, "traffic.session.validation.observed_at", {
                time: formatTimestamp(
                  locale,
                  trafficValidation.observed_at_unix_ms,
                ),
              })}
            </p>
            <div className="traffic-session-validation">
              {(
                [
                  ["tun", trafficValidation.tun_validated],
                  ["routes", trafficValidation.routes_validated],
                  ["dns", trafficValidation.dns_validated],
                  ["reachability", trafficValidation.reachability_validated],
                ] as Array<[string, boolean]>
              ).map(([key, passed]) => (
                <span
                  className={`status-pill ${passed ? "good" : "bad"}`}
                  key={key}
                >
                  {label(locale, `traffic.session.validation.${key}`)}:{" "}
                  {label(
                    locale,
                    passed
                      ? "traffic.session.validation.passed"
                      : "traffic.session.validation.failed",
                  )}
                </span>
              ))}
            </div>
          </>
        ) : (
          <p className="traffic-session-empty">
            {label(locale, "traffic.session.validation.none")}
          </p>
        )}
        {trafficEvents.length > 0 ? (
          <>
            <h4>{label(locale, "traffic.session.events.title")}</h4>
            <div className="traffic-session-events">
              {trafficEvents.map((event, index) => (
                <div
                  className="traffic-session-event"
                  data-event-kind={event.kind}
                  key={`${event.occurred_at_unix_ms}-${event.kind}-${index}`}
                >
                  <CircleDot size={14} className={statusTone(event.state)} />
                  <span>
                    <strong>
                      {label(locale, `traffic.session.event.${event.kind}`)}
                    </strong>
                    <small>
                      {label(locale, `traffic.session.state.${event.state}`)} ·{" "}
                      {formatTimestamp(locale, event.occurred_at_unix_ms)}
                    </small>
                    {event.failure ? (
                      <code>
                        {label(locale, "traffic.session.failure")}:{" "}
                        {trafficFailureLabel(locale, event.failure)}
                      </code>
                    ) : null}
                    {event.reason_code ? <code>{event.reason_code}</code> : null}
                  </span>
                </div>
              ))}
            </div>
          </>
        ) : null}
        </section>

        <section
          className="surface-card overview-activity-card"
          data-testid="overview-activity"
        >
        <div className="card-heading">
          <h3>{label(locale, "overview.activity_title")}</h3>
          <Activity size={17} />
        </div>
        {activity.length === 0
          ? empty(label(locale, "overview.activity.empty"))
          : activity.map((entry) => (
              <div
                className="overview-activity-row"
                key={entry.id}
                data-activity-action={entry.title}
                data-audit-id={entry.auditId}
              >
                <CircleDot size={14} />
                <span>
                  <strong>{entry.title}</strong>
                  <small>{sanitizeActivityDetail(entry.detail)}</small>
                  {entry.command &&
                  activityCommandLabel(locale, entry.command) ? (
                    <small className="activity-command">
                      {activityCommandLabel(locale, entry.command)}
                    </small>
                  ) : null}
                </span>
              </div>
            ))}
        </section>
        </div>
      </div>

      {!hasNetworks ? (
        <section
          className="surface-card overview-onboarding"
          data-testid="overview-onboarding"
        >
          <Network size={28} aria-hidden="true" />
          <h3>{label(locale, "overview.onboarding.title")}</h3>
          <p>{label(locale, "overview.onboarding.body")}</p>
          {shortcutButtons}
        </section>
      ) : null}
    </div>
  );
}

function diagnosticStateTone(state: NodeDiagnosticState): string {
  if (state === "passed") return "good";
  if (state === "failed") return "bad";
  if (state === "unsupported" || state === "no_permission") return "warn";
  return "neutral";
}

function exitHealthStateTone(
  state: "available" | "degraded" | "unavailable" | "unknown",
): string {
  if (state === "available") return "good";
  if (state === "degraded") return "warn";
  if (state === "unavailable") return "bad";
  return "neutral";
}

function exitHealthLayerLabel(locale: Locale, layer: ExitHealthLayer): string {
  return label(locale, `diagnostic.exit_health.layer.${layer}`);
}

function exitHealthTargetLabel(
  locale: Locale,
  target: ExitHealthTarget,
): string {
  return target.kind === "controlled"
    ? tr(locale, "diagnostic.exit_health.controlled_target", {
        target: target.id,
      })
    : label(locale, `diagnostic.exit_health.target.${target.kind}`);
}

function exitHealthProtocolLabel(
  locale: Locale,
  protocol: ExitHealthProtocol,
): string {
  return label(locale, `diagnostic.exit_health.protocol.${protocol}`);
}

function exitHealthEvidenceStateLabel(
  locale: Locale,
  evidence: ExitHealthEvidence,
): string {
  return label(
    locale,
    `diagnostic.exit_health.evidence_state.${evidence.state}`,
  );
}

function leakDetectionStateTone(state: LeakDetectionState): string {
  if (state === "leak_free") return "good";
  if (state === "isolated" || state === "insufficient_evidence") return "warn";
  return "bad";
}

function leakDetectionTargetLabel(
  locale: Locale,
  target: LeakDetectionTarget,
): string {
  return label(locale, `diagnostic.leak_detection.target.${target}`);
}

function leakDetectionProtocolLabel(
  locale: Locale,
  protocol: LeakDetectionProtocol,
): string {
  return label(locale, `diagnostic.leak_detection.protocol.${protocol}`);
}

function leakDetectionEvidenceStateLabel(
  locale: Locale,
  evidence: LeakDetectionEvidence,
): string {
  return label(
    locale,
    `diagnostic.leak_detection.evidence_state.${evidence.state}`,
  );
}

function diagnosticDuration(locale: Locale, durationMs: number): string {
  if (durationMs < 1000) {
    return tr(locale, "diagnostic.duration_ms_value", {
      duration: formatInteger(locale, durationMs),
    });
  }
  const seconds = Math.round((durationMs / 1000) * 10) / 10;
  return tr(locale, "diagnostic.duration_value", {
    duration: seconds.toFixed(Number.isInteger(seconds) ? 0 : 1),
  });
}

const DIAGNOSTIC_LAYERS: NodeDiagnosticLayer[] = [
  "network",
  "dns",
  "tun",
  "coordinator",
  "relay",
  "exit",
];

function DiagnosticsPanel({
  diagnostics,
  locale,
}: {
  diagnostics: NodeDiagnosticsSnapshot | null;
  locale: Locale;
}) {
  const [copyFeedback, setCopyFeedback] = useState<
    "id" | "report" | "failed" | null
  >(null);

  async function copy(value: string, kind: "id" | "report"): Promise<void> {
    try {
      await navigator.clipboard.writeText(value);
      setCopyFeedback(kind);
    } catch {
      setCopyFeedback("failed");
    }
  }

  if (!diagnostics) {
    return (
      <section className="surface-card" data-testid="runtime-diagnostics">
        <div className="card-heading">
          <h3>{label(locale, "diagnostic.title")}</h3>
        </div>
        <div className="empty-state">
          <strong>{label(locale, "diagnostic.empty_title")}</strong>
          <span>{label(locale, "diagnostic.empty_detail")}</span>
        </div>
      </section>
    );
  }

  const duration = Math.max(
    0,
    diagnostics.completed_at_unix_ms - diagnostics.started_at_unix_ms,
  );
  const residue = diagnostics.residue;
  const exitHealth = diagnostics.exit_health ?? {
    evidence: [],
    max_age_ms: 90_000,
    retest: { phase: "idle" as const, requested_at_unix_ms: 1 },
  };
  const exitHealthAssessment = diagnostics.exit_health_assessment ?? {
    state: "unknown" as const,
    default_candidate: false,
    reason_code: "exit.health.not_observed",
    affected_layers: [
      "process",
      "listening",
      "network",
      "dns",
      "internet_reachability",
    ] as ExitHealthLayer[],
    affected_targets: [] as ExitHealthTarget[],
    affected_protocols: [] as ExitHealthProtocol[],
    fresh_evidence_count: 0,
    observed_at_unix_ms: null,
    source: null,
  };
  const exitHealthEvidence = exitHealth.evidence ?? [];
  const exitHealthRetest = exitHealth.retest ?? {
    phase: "idle" as const,
    requested_at_unix_ms: 1,
  };
  const leakAssessment = diagnostics.leak_detection_assessment ?? {
    state: "insufficient_evidence" as const,
    reason_code: "leak_detection.evidence_missing",
    fail_closed_required: true,
    affected_protocols: ["dns", "ipv4", "ipv6"] as LeakDetectionProtocol[],
    affected_targets: [] as LeakDetectionTarget[],
  };
  const leakEnvironment = diagnostics.leak_detection?.environment ?? {};
  const leakEvidence = diagnostics.leak_detection?.evidence ?? [];
  const listSeparator = label(locale, "common.list_separator");
  const affectedLayers =
    exitHealthAssessment.affected_layers.length === 0
      ? label(locale, "diagnostic.exit_health.none")
      : exitHealthAssessment.affected_layers
          .map((layer) => exitHealthLayerLabel(locale, layer))
          .join(listSeparator);
  const affectedTargets =
    exitHealthAssessment.affected_targets.length === 0
      ? label(locale, "diagnostic.exit_health.none")
      : exitHealthAssessment.affected_targets
          .map((target) => exitHealthTargetLabel(locale, target))
          .join(listSeparator);
  const affectedProtocols =
    exitHealthAssessment.affected_protocols.length === 0
      ? label(locale, "diagnostic.exit_health.none")
      : exitHealthAssessment.affected_protocols
          .map((protocol) => exitHealthProtocolLabel(locale, protocol))
          .join(listSeparator);
  const leakAffectedTargets =
    leakAssessment.affected_targets.length === 0
      ? label(locale, "diagnostic.leak_detection.none")
      : leakAssessment.affected_targets
          .map((target) => leakDetectionTargetLabel(locale, target))
          .join(listSeparator);
  const leakAffectedProtocols =
    leakAssessment.affected_protocols.length === 0
      ? label(locale, "diagnostic.leak_detection.none")
      : leakAssessment.affected_protocols
          .map((protocol) => leakDetectionProtocolLabel(locale, protocol))
          .join(listSeparator);
  const residueSummary =
    residue.sessions_remaining === 0 &&
    residue.listeners_remaining === 0 &&
    residue.peers_remaining === 0 &&
    residue.embedded_services_remaining === 0 &&
    residue.residual_networks.length === 0 &&
    residue.issues.length === 0
      ? label(locale, "diagnostic.residue_clean")
      : tr(locale, "diagnostic.residue_counts", {
          sessions: String(residue.sessions_remaining),
          listeners: String(residue.listeners_remaining),
          peers: String(residue.peers_remaining),
          services: String(residue.embedded_services_remaining),
          networks: String(residue.residual_networks.length),
        });

  return (
    <section className="surface-card" data-testid="runtime-diagnostics">
      <div className="card-heading">
        <h3>{label(locale, "diagnostic.title")}</h3>
      </div>

      <dl className="detail-list diagnostic-metadata">
        <div>
          <dt>{label(locale, "diagnostic.id")}</dt>
          <dd>
            <span className="diagnostic-copy-value">
              <code>{diagnostics.diagnostic_id}</code>
              <button
                className="icon-button"
                type="button"
                aria-label={label(locale, "operation.copy_diagnostic_id")}
                onClick={() => void copy(diagnostics.diagnostic_id, "id")}
              >
                {copyFeedback === "id" ? (
                  <Check size={15} />
                ) : (
                  <Copy size={15} />
                )}
              </button>
            </span>
          </dd>
        </div>
        <div>
          <dt>{label(locale, "diagnostic.started_at")}</dt>
          <dd>{formatTimestamp(locale, diagnostics.started_at_unix_ms)}</dd>
        </div>
        <div>
          <dt>{label(locale, "diagnostic.completed_at")}</dt>
          <dd>{formatTimestamp(locale, diagnostics.completed_at_unix_ms)}</dd>
        </div>
        <div>
          <dt>{label(locale, "diagnostic.duration")}</dt>
          <dd>{diagnosticDuration(locale, duration)}</dd>
        </div>
        <div>
          <dt>{label(locale, "diagnostic.timeout")}</dt>
          <dd>
            {label(
              locale,
              diagnostics.timed_out
                ? "diagnostic.timed_out_yes"
                : "diagnostic.timed_out_no",
            )}
          </dd>
        </div>
      </dl>

      <div className="diagnostic-checks">
        {DIAGNOSTIC_LAYERS.map((layer) => {
          const check = diagnostics.checks.find(
            (candidate) => candidate.layer === layer,
          );
          if (!check) {
            const stateLabel = label(locale, "diagnostic.state.not_tested");
            return (
              <article
                className="diagnostic-check neutral"
                data-diagnostic-layer={layer}
                data-diagnostic-state="not_tested"
                key={layer}
              >
                <div className="diagnostic-check-heading">
                  <strong>{label(locale, `diagnostic.layer.${layer}`)}</strong>
                  <span className="status-pill neutral">{stateLabel}</span>
                </div>
                <p>{label(locale, "diagnostic.check_missing")}</p>
              </article>
            );
          }
          const message = label(locale, check.message_key);
          const suggestion = check.suggestion_key
            ? label(locale, check.suggestion_key)
            : label(locale, "diagnostic.no_suggestion");
          return (
            <article
              className={`diagnostic-check ${diagnosticStateTone(check.state)}`}
              data-diagnostic-layer={check.layer}
              data-diagnostic-state={check.state}
              key={layer}
            >
              <div className="diagnostic-check-heading">
                <strong>
                  {label(locale, `diagnostic.layer.${check.layer}`)}
                </strong>
                <span
                  className={`status-pill ${diagnosticStateTone(check.state)}`}
                >
                  {label(locale, `diagnostic.state.${check.state}`)}
                </span>
              </div>
              <p>{message}</p>
              <dl className="diagnostic-check-meta">
                <div>
                  <dt>{label(locale, "diagnostic.started_at")}</dt>
                  <dd>{formatTimestamp(locale, check.started_at_unix_ms)}</dd>
                </div>
                <div>
                  <dt>{label(locale, "diagnostic.duration")}</dt>
                  <dd>{diagnosticDuration(locale, check.duration_ms)}</dd>
                </div>
                <div>
                  <dt>{label(locale, "diagnostic.error_code")}</dt>
                  <dd>
                    <code>
                      {check.error_code ?? label(locale, "common.none")}
                    </code>
                  </dd>
                </div>
                <div>
                  <dt>{label(locale, "diagnostic.suggestion")}</dt>
                  <dd>{suggestion}</dd>
                </div>
              </dl>
            </article>
          );
        })}
      </div>

      <section
        className="diagnostic-exit-health"
        data-testid="diagnostic-exit-health"
        data-exit-health-state={exitHealthAssessment.state}
        data-exit-health-default-candidate={
          exitHealthAssessment.default_candidate ? "true" : "false"
        }
      >
        <div className="diagnostic-exit-health-heading">
          <div>
            <h4>{label(locale, "diagnostic.exit_health.title")}</h4>
            <p>{label(locale, "diagnostic.exit_health.disclaimer")}</p>
          </div>
          <span
            className={`status-pill ${exitHealthStateTone(exitHealthAssessment.state)}`}
            data-exit-health-retest-phase={exitHealthRetest.phase ?? "idle"}
          >
            {label(
              locale,
              `diagnostic.exit_health.state.${exitHealthAssessment.state}`,
            )}
          </span>
        </div>
        <dl className="detail-list diagnostic-exit-health-summary">
          <div>
            <dt>{label(locale, "diagnostic.exit_health.default_candidate")}</dt>
            <dd>
              {label(
                locale,
                exitHealthAssessment.default_candidate
                  ? "diagnostic.exit_health.yes"
                  : "diagnostic.exit_health.no",
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.exit_health.reason")}</dt>
            <dd>
              <code>{exitHealthAssessment.reason_code}</code>
            </dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.exit_health.affected_layers")}</dt>
            <dd>{affectedLayers}</dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.exit_health.affected_targets")}</dt>
            <dd>{affectedTargets}</dd>
          </div>
          <div>
            <dt>
              {label(locale, "diagnostic.exit_health.affected_protocols")}
            </dt>
            <dd>{affectedProtocols}</dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.exit_health.fresh_evidence")}</dt>
            <dd>{exitHealthAssessment.fresh_evidence_count}</dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.exit_health.observed_at")}</dt>
            <dd>
              {exitHealthAssessment.observed_at_unix_ms
                ? formatTimestamp(
                    locale,
                    exitHealthAssessment.observed_at_unix_ms,
                  )
                : label(locale, "common.not_available")}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.exit_health.retest")}</dt>
            <dd>
              {label(
                locale,
                `diagnostic.exit_health.retest_phase.${exitHealthRetest.phase ?? "idle"}`,
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.exit_health.max_age")}</dt>
            <dd>{diagnosticDuration(locale, exitHealth.max_age_ms ?? 0)}</dd>
          </div>
        </dl>
        <div className="diagnostic-exit-health-evidence">
          {exitHealthEvidence.length === 0 ? (
            <p className="empty-copy">
              {label(locale, "diagnostic.exit_health.no_evidence")}
            </p>
          ) : (
            exitHealthEvidence.map((evidence, index) => (
              <article
                data-exit-health-layer={evidence.layer}
                data-exit-health-state={evidence.state}
                key={`${evidence.layer}-${evidence.observed_at_unix_ms}-${index}`}
              >
                <div>
                  <strong>
                    {exitHealthLayerLabel(locale, evidence.layer)}
                  </strong>
                  <span>{exitHealthEvidenceStateLabel(locale, evidence)}</span>
                </div>
                <dl className="detail-list">
                  <div>
                    <dt>{label(locale, "diagnostic.exit_health.source")}</dt>
                    <dd>
                      {label(
                        locale,
                        `diagnostic.exit_health.source.${evidence.source}`,
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "diagnostic.exit_health.target")}</dt>
                    <dd>
                      {evidence.target
                        ? exitHealthTargetLabel(locale, evidence.target)
                        : label(locale, "diagnostic.exit_health.none")}
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "diagnostic.exit_health.protocol")}</dt>
                    <dd>
                      {evidence.protocol
                        ? exitHealthProtocolLabel(locale, evidence.protocol)
                        : label(locale, "diagnostic.exit_health.none")}
                    </dd>
                  </div>
                  <div>
                    <dt>
                      {label(locale, "diagnostic.exit_health.observed_at")}
                    </dt>
                    <dd>
                      {formatTimestamp(locale, evidence.observed_at_unix_ms)}
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "diagnostic.duration")}</dt>
                    <dd>{diagnosticDuration(locale, evidence.duration_ms)}</dd>
                  </div>
                  <div>
                    <dt>{label(locale, "diagnostic.error_code")}</dt>
                    <dd>
                      <code>
                        {evidence.error_code ?? label(locale, "common.none")}
                      </code>
                    </dd>
                  </div>
                </dl>
              </article>
            ))
          )}
        </div>
      </section>

      <section
        className="diagnostic-leak-detection"
        data-testid="diagnostic-leak-detection"
        data-leak-detection-state={leakAssessment.state}
        data-leak-detection-fail-closed={
          leakAssessment.fail_closed_required ? "true" : "false"
        }
      >
        <div className="diagnostic-leak-detection-heading">
          <div>
            <h4>{label(locale, "diagnostic.leak_detection.title")}</h4>
            <p>{label(locale, "diagnostic.leak_detection.disclaimer")}</p>
          </div>
          <span
            className={`status-pill ${leakDetectionStateTone(leakAssessment.state)}`}
          >
            {label(
              locale,
              `diagnostic.leak_detection.state.${leakAssessment.state}`,
            )}
          </span>
        </div>
        <dl className="detail-list diagnostic-leak-detection-summary">
          <div>
            <dt>{label(locale, "diagnostic.leak_detection.reason")}</dt>
            <dd>
              <code>{leakAssessment.reason_code}</code>
            </dd>
          </div>
          <div>
            <dt>
              {label(locale, "diagnostic.leak_detection.fail_closed_required")}
            </dt>
            <dd>
              {label(
                locale,
                leakAssessment.fail_closed_required
                  ? "diagnostic.leak_detection.yes"
                  : "diagnostic.leak_detection.no",
              )}
            </dd>
          </div>
          <div>
            <dt>
              {label(locale, "diagnostic.leak_detection.affected_protocols")}
            </dt>
            <dd>{leakAffectedProtocols}</dd>
          </div>
          <div>
            <dt>
              {label(locale, "diagnostic.leak_detection.affected_targets")}
            </dt>
            <dd>{leakAffectedTargets}</dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.leak_detection.dns_mode")}</dt>
            <dd>
              {label(
                locale,
                `diagnostic.leak_detection.dns_mode.${leakEnvironment.dns_mode ?? "unmanaged"}`,
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.leak_detection.platform")}</dt>
            <dd>
              {label(
                locale,
                `diagnostic.leak_detection.platform.${leakEnvironment.platform ?? "other"}`,
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.leak_detection.protected_path")}</dt>
            <dd>
              {label(
                locale,
                leakEnvironment.protected_path_active
                  ? "diagnostic.leak_detection.yes"
                  : "diagnostic.leak_detection.no",
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.leak_detection.ipv4_carrier")}</dt>
            <dd>
              {label(
                locale,
                leakEnvironment.ipv4_carrier_available
                  ? "diagnostic.leak_detection.available"
                  : "diagnostic.leak_detection.unavailable_or_unverified",
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.leak_detection.ipv6_carrier")}</dt>
            <dd>
              {label(
                locale,
                leakEnvironment.ipv6_carrier_available
                  ? "diagnostic.leak_detection.available"
                  : "diagnostic.leak_detection.unavailable_or_unverified",
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.leak_detection.generated_at")}</dt>
            <dd>
              {diagnostics.leak_detection?.generated_at_unix_ms
                ? formatTimestamp(
                    locale,
                    diagnostics.leak_detection.generated_at_unix_ms,
                  )
                : label(locale, "common.not_available")}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "diagnostic.leak_detection.max_age")}</dt>
            <dd>
              {diagnosticDuration(
                locale,
                diagnostics.leak_detection?.max_age_ms ?? 0,
              )}
            </dd>
          </div>
        </dl>
        <div className="diagnostic-leak-detection-evidence">
          {leakEvidence.length === 0 ? (
            <p className="empty-copy">
              {label(locale, "diagnostic.leak_detection.no_evidence")}
            </p>
          ) : (
            leakEvidence.map((evidence, index) => (
              <article
                data-leak-target={evidence.target}
                data-leak-state={evidence.state}
                key={`${evidence.target}-${evidence.observed_at_unix_ms}-${index}`}
              >
                <div>
                  <strong>
                    {leakDetectionTargetLabel(locale, evidence.target)}
                  </strong>
                  <span>
                    {leakDetectionEvidenceStateLabel(locale, evidence)}
                  </span>
                </div>
                <dl className="detail-list">
                  <div>
                    <dt>
                      {label(locale, "diagnostic.leak_detection.protocol")}
                    </dt>
                    <dd>
                      {leakDetectionProtocolLabel(
                        locale,
                        evidence.target === "dns_resolver" ||
                          evidence.target === "browser_application_dns"
                          ? "dns"
                          : evidence.target.startsWith("ipv4_")
                            ? "ipv4"
                            : "ipv6",
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "diagnostic.leak_detection.source")}</dt>
                    <dd>
                      {label(
                        locale,
                        `diagnostic.leak_detection.source.${evidence.source}`,
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt>
                      {label(locale, "diagnostic.leak_detection.observed_at")}
                    </dt>
                    <dd>
                      {formatTimestamp(locale, evidence.observed_at_unix_ms)}
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "diagnostic.duration")}</dt>
                    <dd>{diagnosticDuration(locale, evidence.duration_ms)}</dd>
                  </div>
                  <div>
                    <dt>{label(locale, "diagnostic.error_code")}</dt>
                    <dd>
                      <code>
                        {evidence.error_code ?? label(locale, "common.none")}
                      </code>
                    </dd>
                  </div>
                  <div>
                    <dt>
                      {label(
                        locale,
                        "diagnostic.leak_detection.isolation_action",
                      )}
                    </dt>
                    <dd>
                      {evidence.isolation_action
                        ? label(
                            locale,
                            `diagnostic.leak_detection.isolation_action.${evidence.isolation_action}`,
                          )
                        : label(locale, "diagnostic.leak_detection.none")}
                    </dd>
                  </div>
                </dl>
              </article>
            ))
          )}
        </div>
      </section>

      <div className="diagnostic-residue">
        <strong>{label(locale, "diagnostic.residue")}</strong>
        <span>{residueSummary}</span>
        {diagnostics.cleanup_candidate_networks.length > 0 ? (
          <span>
            {tr(locale, "diagnostic.cleanup_candidates", {
              networks: diagnostics.cleanup_candidate_networks.join(
                label(locale, "common.list_separator"),
              ),
            })}
          </span>
        ) : null}
      </div>

      <section className="diagnostic-recovery">
        <div>
          <h4>{label(locale, "diagnostic.recovery.title")}</h4>
          <p>{label(locale, "diagnostic.recovery.disclaimer")}</p>
        </div>
        {diagnostics.recovery_actions.length === 0 ? (
          <p className="empty-copy">
            {label(locale, "diagnostic.recovery.none")}
          </p>
        ) : (
          <div className="diagnostic-recovery-list">
            {diagnostics.recovery_actions.map((action) => (
              <article
                className="diagnostic-recovery-action"
                data-recovery-action-id={action.action_id}
                key={action.action_id}
              >
                <div className="diagnostic-recovery-heading">
                  <strong>{label(locale, `action.${action.action_id}`)}</strong>
                  <code>{action.action_id}</code>
                </div>
                <dl className="detail-list">
                  <div>
                    <dt>{label(locale, "diagnostic.recovery.impact")}</dt>
                    <dd>{label(locale, action.impact_key)}</dd>
                  </div>
                  <div>
                    <dt>{label(locale, "diagnostic.recovery.action")}</dt>
                    <dd>
                      {label(
                        locale,
                        action.confirmation_required
                          ? "diagnostic.recovery.confirmation_required"
                          : "diagnostic.recovery.no_confirmation",
                      )}
                    </dd>
                  </div>
                </dl>
              </article>
            ))}
          </div>
        )}
      </section>

      <details className="diagnostic-report">
        <summary>{label(locale, "diagnostic.report")}</summary>
        <div className="diagnostic-report-actions">
          <button
            className="secondary-button"
            type="button"
            onClick={() => void copy(diagnostics.sanitized_report, "report")}
          >
            {copyFeedback === "report" ? (
              <Check size={14} />
            ) : (
              <Copy size={14} />
            )}
            {label(locale, "diagnostic.copy_report")}
          </button>
          {copyFeedback === "report" ? (
            <span role="status">
              {label(locale, "diagnostic.report_copied")}
            </span>
          ) : null}
        </div>
        <pre>{diagnostics.sanitized_report}</pre>
      </details>

      {copyFeedback === "failed" ? (
        <p className="form-error" role="alert">
          {label(locale, "diagnostic.copy_failed")}
        </p>
      ) : null}
    </section>
  );
}

function NodeRuntime({
  snapshot,
  locale,
  recentDiagnostics,
  onSelectNetwork,
  onNavigate,
}: PageContentProps) {
  const status = primaryStatus(snapshot, locale);
  const phase = label(locale, `status.phase.${snapshot.lifecycle.phase}`);
  const controlHealth = label(
    locale,
    `status.control.${snapshot.control_health ?? "unknown"}`,
  );
  const failedNetworks = snapshot.lifecycle.failed_networks.length
    ? snapshot.lifecycle.failed_networks.join(", ")
    : label(locale, "common.none");
  const lastError = snapshot.last_error
    ? problemTextWithRecovery(snapshot.last_error, locale)
    : label(locale, "common.none");
  const interfaces = snapshot.interfaces ?? [];
  const interfaceProblems = snapshot.interface_problems ?? [];
  const routingSummaries = snapshot.routing_summaries ?? [];
  const embeddedServices = snapshot.embedded_services ?? [];
  const tunCapabilities = snapshot.tun_capabilities;
  const tunPlatform = tunCapabilities
    ? label(locale, `runtime.value.tun_platform.${tunCapabilities.platform}`)
    : label(locale, "common.unknown");
  const tunSupported = tunCapabilities
    ? label(
        locale,
        tunCapabilities.supported ? "common.enabled" : "common.disabled",
      )
    : label(locale, "common.not_available");
  const tunRebuildable = tunCapabilities
    ? label(
        locale,
        tunCapabilities.can_rebuild ? "common.enabled" : "common.disabled",
      )
    : label(locale, "common.not_available");
  const tunReasons = tunCapabilities?.reasons?.length
    ? tunCapabilities.reasons
        .map((reason) => label(locale, `runtime.value.tun_reason.${reason}`))
        .join(label(locale, "common.list_separator"))
    : label(locale, "common.not_available");

  return (
    <div className="page-stack runtime-stack">
      <section
        className={`hero-status ${statusTone(status.id)}`}
        data-testid="runtime-status"
      >
        <div className="hero-status-icon">
          {status.id === "running" ? (
            <CheckCircle2 size={30} />
          ) : status.id === "failed" ? (
            <AlertTriangle size={30} />
          ) : (
            <Server size={30} />
          )}
        </div>
        <div className="hero-status-copy">
          <span>{label(locale, "runtime.metric.status")}</span>
          <h2>{status.label}</h2>
          <p>{status.detail}</p>
        </div>
      </section>

      <div className="metric-grid">
        <div className="metric-card">
          <Activity size={20} />
          <span>{label(locale, "runtime.metric.phase")}</span>
          <strong>{phase}</strong>
        </div>
        <div className="metric-card">
          <Cpu size={20} />
          <span>{label(locale, "runtime.metric.revision")}</span>
          <strong>{snapshot.revision}</strong>
        </div>
        <div className="metric-card">
          <Network size={20} />
          <span>{label(locale, "runtime.metric.active_networks")}</span>
          <strong>{snapshot.lifecycle.active_networks}</strong>
        </div>
        <div className="metric-card">
          <Database size={20} />
          <span>{label(locale, "runtime.metric.configured_networks")}</span>
          <strong>{snapshot.lifecycle.configured_networks}</strong>
        </div>
      </div>

      <DiagnosticsPanel
        diagnostics={recentDiagnostics}
        locale={locale}
      />

      <section className="surface-card" data-testid="runtime-state">
        <div className="card-heading">
          <h3>{label(locale, "runtime.section.state")}</h3>
          <Server size={17} />
        </div>
        <dl className="detail-list">
          <div>
            <dt>{label(locale, "runtime.row.primary_status")}</dt>
            <dd>{status.label}</dd>
          </div>
          <div>
            <dt>{label(locale, "runtime.row.phase")}</dt>
            <dd>{phase}</dd>
          </div>
          <div>
            <dt>{label(locale, "runtime.row.control_health")}</dt>
            <dd>{controlHealth}</dd>
          </div>
          <div>
            <dt>{label(locale, "runtime.row.revision")}</dt>
            <dd>{snapshot.revision}</dd>
          </div>
          <div>
            <dt>{label(locale, "runtime.row.failed_networks")}</dt>
            <dd>{failedNetworks}</dd>
          </div>
          <div>
            <dt>{label(locale, "runtime.row.last_error")}</dt>
            <dd>{lastError}</dd>
          </div>
        </dl>
      </section>

      <section className="surface-card" data-testid="runtime-tun">
        <div className="card-heading">
          <h3>{label(locale, "runtime.section.tun")}</h3>
          <ShieldCheck size={17} />
        </div>
        <dl className="detail-list">
          <div>
            <dt>{label(locale, "runtime.row.tun_platform")}</dt>
            <dd>
              {tunPlatform}
              {/* Only Linux has device evidence so far; say so instead of implying the
                  capability is equally proven everywhere. */}
              {tunCapabilities && tunCapabilities.platform !== "linux" ? (
                <small
                  className="tun-unverified-platform"
                  data-testid="tun-unverified-platform"
                >
                  {label(locale, "runtime.value.tun_unverified_platform")}
                </small>
              ) : null}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "runtime.row.tun_supported")}</dt>
            <dd>{tunSupported}</dd>
          </div>
          <div>
            <dt>{label(locale, "runtime.row.tun_rebuildable")}</dt>
            <dd>{tunRebuildable}</dd>
          </div>
          <div>
            <dt>{label(locale, "runtime.row.tun_reason")}</dt>
            <dd>{tunReasons}</dd>
          </div>
        </dl>
      </section>

      <section className="surface-card" data-testid="runtime-networks">
        <div className="card-heading">
          <h3>{label(locale, "runtime.section.networks")}</h3>
          <span>{snapshot.networks.length}</span>
        </div>
        {snapshot.networks.length === 0
          ? empty(label(locale, "runtime.empty.networks"))
          : snapshot.networks.map((network) => (
              <div className="compact-row" key={network.name}>
                <CircleDot size={15} className={statusTone(network.status)} />
                <span>
                  <strong>{network.name}</strong>
                  <small>
                    {tr(locale, "runtime.row.network_detail", {
                      status: label(locale, `status.network.${network.status}`),
                      peers: network.peer_count,
                      roles:
                        network.roles.join(" · ") ||
                        label(locale, "common.none"),
                    })}
                  </small>
                </span>
              </div>
            ))}
      </section>

      <section className="surface-card" data-testid="runtime-interfaces">
        <div className="card-heading">
          <h3>{label(locale, "runtime.section.interfaces")}</h3>
          <span>{interfaces.length}</span>
        </div>
        {interfaces.length === 0
          ? empty(label(locale, "runtime.empty.interfaces"))
          : interfaces.map((iface) => {
              const addresses = iface.addresses.length
                ? iface.addresses
                    .map(
                      (address) => `${address.address}/${address.prefix_len}`,
                    )
                    .join(", ")
                : label(locale, "common.none");
              const defaults = tr(locale, "runtime.row.interface_defaults", {
                ipv4: label(
                  locale,
                  iface.default_ipv4 ? "common.enabled" : "common.disabled",
                ),
                ipv6: label(
                  locale,
                  iface.default_ipv6 ? "common.enabled" : "common.disabled",
                ),
              });
              return (
                <div
                  className="compact-row"
                  data-interface-index={iface.index}
                  key={iface.name}
                >
                  <CircleDot size={15} className={statusTone(iface.status)} />
                  <span>
                    <strong>{iface.name}</strong>
                    <small>
                      {tr(locale, "runtime.row.interface_detail", {
                        kind: label(locale, `interface.kind.${iface.kind}`),
                        ownership: label(
                          locale,
                          `interface.ownership.${iface.ownership}`,
                        ),
                        status: label(
                          locale,
                          `interface.status.${iface.status}`,
                        ),
                        mtu: iface.mtu,
                        addresses,
                      })}
                    </small>
                    <small>{defaults}</small>
                  </span>
                </div>
              );
            })}
      </section>

      <section className="surface-card" data-testid="runtime-routing">
        <div className="card-heading">
          <h3>{label(locale, "runtime.section.routing")}</h3>
          <span>{routingSummaries.length}</span>
        </div>
        {routingSummaries.length === 0
          ? empty(label(locale, "runtime.empty.routing"))
          : routingSummaries.map((summary) => {
              const revision =
                summary.last_applied_revision == null
                  ? label(locale, "common.not_available")
                  : String(summary.last_applied_revision);
              const applied =
                summary.last_applied_at_unix_ms == null
                  ? label(locale, "common.not_available")
                  : formatTimestamp(locale, summary.last_applied_at_unix_ms);
              const problem =
                summary.status === "current"
                  ? null
                  : routingProblemLabel(locale, summary.problem);
              return (
                <div
                  className="compact-row"
                  data-routing-network={summary.network_name}
                  data-routing-status={summary.status}
                  key={summary.network_name}
                >
                  <CircleDot
                    size={15}
                    className={routingTone(summary.status)}
                  />
                  <span>
                    <strong>{summary.network_name}</strong>
                    <small>
                      {tr(locale, "runtime.routing_summary_detail", {
                        status: label(
                          locale,
                          `routing.status.${summary.status}`,
                        ),
                        action: routingActionLabel(
                          locale,
                          summary.default_action,
                        ),
                        target: routingTargetLabel(
                          locale,
                          summary.effective_target,
                        ),
                        rules: formatInteger(
                          locale,
                          summary.enabled_rule_count,
                        ),
                        revision,
                        applied,
                      })}
                    </small>
                    {problem ? <small className="bad">{problem}</small> : null}
                  </span>
                  <button
                    className="secondary-button"
                    type="button"
                    onClick={() => {
                      onSelectNetwork(summary.network_name);
                      onNavigate("routing");
                    }}
                  >
                    {label(locale, "routing.manage")}
                  </button>
                </div>
              );
            })}
      </section>

      {interfaceProblems.length > 0 ? (
        <section
          className="surface-card"
          data-testid="runtime-interface-problems"
        >
          <div className="card-heading">
            <h3>{label(locale, "runtime.section.interface_problems")}</h3>
            <AlertTriangle size={17} />
          </div>
          {interfaceProblems.map((problem, index) => {
            return (
              <div
                className="compact-row"
                key={`${problem.message_key}-${index}`}
              >
                <AlertTriangle size={15} className="bad" />
                <span>
                  <strong>
                    {problem.network_name ??
                      label(locale, "runtime.interface.host")}
                  </strong>
                  <small>{problemText(problem, locale)}</small>
                </span>
              </div>
            );
          })}
        </section>
      ) : null}

      <section className="surface-card" data-testid="runtime-services">
        <div className="card-heading">
          <h3>{label(locale, "runtime.section.services")}</h3>
          <span>{embeddedServices.length}</span>
        </div>
        {embeddedServices.length === 0
          ? empty(label(locale, "runtime.empty.services"))
          : embeddedServices.map((service) => (
              <div className="compact-row" key={service.network_name}>
                <RadioTower size={15} className={statusTone(service.status)} />
                <span>
                  <strong>{service.network_name}</strong>
                  <small>
                    {tr(locale, "runtime.row.service_detail", {
                      status: label(locale, `status.service.${service.status}`),
                      signaling:
                        service.signaling_addr ??
                        label(locale, "common.not_available"),
                      relay:
                        service.relay_addr ??
                        label(locale, "common.not_available"),
                    })}
                  </small>
                </span>
              </div>
            ))}
      </section>

      <section className="surface-card" data-testid="runtime-control-plane">
        <div className="card-heading">
          <h3>{label(locale, "runtime.section.control_plane")}</h3>
          <ShieldCheck size={17} />
        </div>
        {embeddedServices.length === 0
          ? empty(label(locale, "runtime.empty.control_plane"))
          : embeddedServices.map((service) => {
              const coordinator = service.coordinator_candidates;
              const controlPlane = coordinator?.control_plane;
              const currentLeader = coordinator?.current_leader ?? null;
              const latestTerm = coordinator?.latest_term ?? null;
              const candidates = coordinator?.candidates ?? [];
              const emergencyLeader = coordinator?.emergency_leader;
              const unobserved = controlPlane == null;
              const stateLabel = controlPlane?.state === "available"
                ? label(locale, "runtime.control_plane.available")
                : unobserved
                  ? label(locale, "runtime.control_plane.unobserved")
                  : label(locale, "runtime.control_plane.limited");
              const writable = controlPlane?.governance_writable === true;
              const governanceLabel = label(
                locale,
                writable
                  ? "runtime.control_plane.governance_writable"
                  : "runtime.control_plane.governance_read_only",
              );
              const received = controlPlane?.quorum.received_votes ?? 0;
              const required = controlPlane?.quorum.required_votes ?? 0;
              const participants = controlPlane?.quorum.participant_count ?? 0;
              const reasonCode =
                controlPlane?.reason_code ??
                "coordinator.control_plane.unobserved";
              const emergencyActive =
                emergencyLeader?.state === "active" &&
                emergencyLeader.remaining_ms > 0;
              const emergencyScope = !emergencyActive
                ? "none"
                : snapshot.identity?.node_id == null
                  ? "unknown"
                  : emergencyLeader.leader === snapshot.identity.node_id
                    ? "local"
                    : "remote";
              const emergencyState = !emergencyLeader
                ? "none"
                : emergencyActive
                  ? "active"
                  : "expired";
              const emergencyLabel = !emergencyLeader
                ? null
                : !emergencyActive
                  ? label(locale, "runtime.emergency.expired")
                  : emergencyScope === "local"
                    ? label(locale, "runtime.emergency.active_local")
                    : emergencyScope === "remote"
                      ? label(locale, "runtime.emergency.active_remote")
                      : label(locale, "runtime.emergency.active");
              return (
                <div
                  className="compact-row"
                  data-control-plane-state={controlPlane?.state ?? "unobserved"}
                  data-emergency-scope={emergencyScope}
                  data-current-leader={currentLeader ?? "none"}
                  data-emergency-state={emergencyState}
                  data-governance-writable={writable ? "true" : "false"}
                  data-latest-fencing-token={latestTerm?.fencing_token ?? "none"}
                  data-latest-term={latestTerm?.term ?? "none"}
                  data-testid={`runtime-control-plane-${service.network_name}`}
                  key={service.network_name}
                >
                  <Server size={15} />
                  <span>
                    <strong>{service.network_name}</strong>
                    <small>
                      {stateLabel} · {governanceLabel}
                    </small>
                    <small>
                      {label(locale, "runtime.control_plane.votes")}{" "}
                      {received}/{required} ·{" "}
                      {label(locale, "runtime.control_plane.participants")}{" "}
                      {participants} · <code>{reasonCode}</code>
                    </small>
                    <small data-testid={`runtime-coordinator-leader-${service.network_name}`}>
                      {label(locale, "runtime.coordinator.leader")}{" "}
                      {currentLeader ? (
                        <code>{currentLeader}</code>
                      ) : (
                        label(locale, "runtime.coordinator.leader.none")
                      )}
                    </small>
                    <small data-testid={`runtime-coordinator-term-${service.network_name}`}>
                      {label(locale, "runtime.coordinator.latest_term")}{" "}
                      {latestTerm ? (
                        <>
                          <code>{latestTerm.term}</code> ·{" "}
                          {label(locale, "runtime.coordinator.fencing_token")}{" "}
                          <code>{latestTerm.fencing_token}</code> ·{" "}
                          {label(locale, "runtime.coordinator.leader")}{" "}
                          <code>{latestTerm.leader}</code> ·{" "}
                          {label(
                            locale,
                            `runtime.coordinator.phase.${latestTerm.phase}`,
                          )}
                        </>
                      ) : (
                        label(locale, "runtime.coordinator.latest_term.none")
                      )}
                    </small>
                    {candidates.length === 0 ? (
                      <small data-testid={`runtime-coordinator-candidates-${service.network_name}`}>
                        {label(locale, "runtime.coordinator.candidates")}{" "}
                        {label(locale, "runtime.coordinator.candidates.none")}
                      </small>
                    ) : (
                      candidates.map((candidate) => (
                        <small
                          data-candidate-eligible={
                            candidate.eligible_for_election ? "true" : "false"
                          }
                          data-candidate-health={candidate.health}
                          data-testid={`runtime-coordinator-candidate-${service.network_name}-${candidate.node_id}`}
                          key={candidate.node_id}
                        >
                          {label(locale, "runtime.coordinator.candidates")}{" "}
                          <code>{candidate.node_id}</code> ·{" "}
                          {label(
                            locale,
                            `runtime.coordinator.health.${candidate.health}`,
                          )}{" "}
                          · {label(locale, "runtime.coordinator.eligible")}{" "}
                          {label(
                            locale,
                            candidate.eligible_for_election
                              ? "runtime.coordinator.eligible.yes"
                              : "runtime.coordinator.eligible.no",
                          )}{" "}
                          · {label(locale, "runtime.coordinator.reason")}{" "}
                          <code>{candidate.reason_code}</code>
                        </small>
                      ))
                    )}
                    {emergencyLeader ? (
                      <small
                        data-testid={`runtime-emergency-${service.network_name}`}
                      >
                        <strong>{emergencyLabel}</strong> ·{" "}
                        {label(locale, "runtime.emergency.leader")}{" "}
                        <code>{emergencyLeader.leader}</code> ·{" "}
                        {label(locale, "runtime.emergency.epoch")}{" "}
                        <code>{emergencyLeader.emergency_epoch}</code> ·{" "}
                        {label(
                          locale,
                          "runtime.emergency.candidate_revision",
                        )}{" "}
                        <code>{emergencyLeader.candidate_config_revision}</code>
                      </small>
                    ) : null}
                    {emergencyLeader ? (
                      <small>
                        {label(locale, "runtime.emergency.remaining")}{" "}
                        {diagnosticDuration(
                          locale,
                          emergencyLeader.remaining_ms,
                        )}{" "}
                        · {label(locale, "runtime.emergency.hard_deadline")}{" "}
                        <time
                          dateTime={new Date(
                            emergencyLeader.hard_expires_at_unix_ms,
                          ).toISOString()}
                        >
                          {formatTimestamp(
                            locale,
                            emergencyLeader.hard_expires_at_unix_ms,
                          )}
                        </time>{" "}
                        ·{" "}
                        {emergencyLeader.governance_writable
                          ? label(
                              locale,
                              "runtime.control_plane.governance_writable",
                            )
                          : label(
                              locale,
                              "runtime.emergency.governance_frozen",
                            )}
                        {emergencyActive
                          ? ` · ${label(
                              locale,
                              "runtime.emergency.handoff_on_recovery",
                            )}`
                          : null}
                      </small>
                    ) : null}
                  </span>
                  <span
                    className={`status-pill ${writable ? "good" : "warn"}`}
                  >
                    {stateLabel}
                  </span>
                </div>
              );
            })}
      </section>
    </div>
  );
}

function discoveryStateMessage(
  locale: Locale,
  projection: DiscoveryProjection,
): string {
  return label(locale, `discovery.state.${projection.state}`);
}

function discoveryJoinLabel(
  locale: Locale,
  mode: DiscoveryResult["joinMode"],
): string {
  switch (mode) {
    case "open":
      return label(locale, "discovery.result.open_join");
    case "approval_required":
      return label(locale, "discovery.result.request_join");
    case "invite_only":
      return label(locale, "discovery.result.use_invite");
  }
}

function DiscoveryResultCard({
  result,
  locale,
  onRequestAction,
}: {
  result: DiscoveryResult;
  locale: Locale;
  onRequestAction(actionId: string, initialValues?: ActionValues): void;
}) {
  return (
    <article
      className={`discovery-result-card${result.stale ? " stale" : ""}`}
      data-testid="discovery-result"
      data-discovery-network-id={result.networkId}
    >
      <div className="discovery-result-heading">
        <div className="discovery-result-title">
          <div className="network-icon">
            <Network size={18} />
          </div>
          <div>
            <strong>{result.title}</strong>
            <small>{result.purpose}</small>
          </div>
        </div>
        <div className="discovery-badges">
          {result.stale ? (
            <span className="status-pill warn">
              {label(locale, "discovery.result.stale")}
            </span>
          ) : null}
          <span className="status-pill neutral">
            {label(locale, `choice.visibility.${result.visibility}`)}
          </span>
          <span className="status-pill neutral">
            {label(locale, `choice.join_mode.${result.joinMode}`)}
          </span>
        </div>
      </div>
      <div className="discovery-result-meta">
        <span>
          {tr(locale, "discovery.result.last_verified", {
            time: formatTimestamp(locale, result.verifiedAtUnixMs),
          })}
        </span>
        {result.stale ? (
          <span>{label(locale, "discovery.result.stale_detail")}</span>
        ) : null}
      </div>
      <details className="discovery-result-details">
        <summary>{label(locale, "discovery.result.details")}</summary>
        <dl>
          <div>
            <dt>{label(locale, "discovery.result.network_id")}</dt>
            <dd>
              <code>{result.networkId}</code>
            </dd>
          </div>
          <div>
            <dt>{label(locale, "discovery.filter.language")}</dt>
            <dd>{result.language}</dd>
          </div>
          <div>
            <dt>{label(locale, "discovery.filter.region")}</dt>
            <dd>{result.region}</dd>
          </div>
          <div>
            <dt>{label(locale, "discovery.result.capabilities")}</dt>
            <dd>
              {result.capabilities.length > 0
                ? result.capabilities
                    .map((capability) =>
                      label(locale, `capability.${capability}`),
                    )
                    .join(" · ")
                : label(locale, "common.none")}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "discovery.result.tags")}</dt>
            <dd>
              {result.tags.length > 0
                ? result.tags.join(" · ")
                : label(locale, "common.none")}
            </dd>
          </div>
        </dl>
        <p>{label(locale, "discovery.result.privacy_summary")}</p>
      </details>
      <div className="discovery-result-actions">
        <button
          className="primary-button"
          type="button"
          onClick={() =>
            onRequestAction("preview_join_network", {
              network_id: result.networkId,
            })
          }
        >
          {discoveryJoinLabel(locale, result.joinMode)}
        </button>
      </div>
    </article>
  );
}

function Networks({
  snapshot,
  locale,
  onSelectNetwork,
  onNavigate,
  onRequestAction,
  onRunAction,
}: Omit<PageContentProps, "page" | "selectedNetwork">) {
  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [filters, setFilters] = useState<DiscoveryFilters>({
    ...EMPTY_DISCOVERY_FILTERS,
  });

  useEffect(() => {
    const timer = window.setTimeout(() => setSearchQuery(searchInput), 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const projection = useMemo(
    () => projectDiscovery(snapshot, searchQuery, filters),
    [filters, searchQuery, snapshot],
  );
  const facets = useMemo(() => discoveryFacets(snapshot), [snapshot]);
  const staleResults = discoveryHasStaleResults(projection);
  const discoveryActionPending = projection.state === "pending";

  function updateFilter<Key extends keyof DiscoveryFilters>(
    key: Key,
    value: DiscoveryFilters[Key],
  ): void {
    setFilters((current) => ({ ...current, [key]: value }));
  }

  return (
    <div className="network-page-stack">
      <section
        className="surface-card discovery-section"
        data-testid="joined-networks-section"
      >
        <div className="card-heading">
          <div>
            <h3>{label(locale, "discovery.section.joined")}</h3>
            <p>{label(locale, "discovery.section.joined_detail")}</p>
          </div>
          <span>{snapshot.networks.length}</span>
        </div>
        {snapshot.networks.length === 0 ? (
          <div className="empty-state">
            {label(locale, "discovery.empty.joined")}
          </div>
        ) : (
          <div className="network-grid">
            {snapshot.networks.map((network) => (
              <NetworkContextMenu
                key={network.name}
                network={network}
                networkId={resolveNetworkMembershipId(
                  snapshot.memberships,
                  network.name,
                )}
                locale={locale}
                onSelectNetwork={onSelectNetwork}
                onNavigate={onNavigate}
                onRequestAction={onRequestAction}
              />
            ))}
          </div>
        )}
      </section>

      {(snapshot.memberships?.length ?? 0) > 0 ? (
        <section
          className="surface-card membership-policy-section"
          data-testid="membership-policy-section"
        >
          <div className="card-heading">
            <div>
              <h3>{label(locale, "membership.policy.title")}</h3>
              <p>{label(locale, "membership.policy.local_exit_separate")}</p>
            </div>
            <span>{snapshot.memberships?.length}</span>
          </div>
          <div className="membership-policy-grid">
            {(snapshot.memberships ?? []).map((membership) => (
              <MembershipPolicyNotice
                key={membership.network_id}
                membership={membership}
                snapshot={snapshot}
                locale={locale}
                onRequestAction={onRequestAction}
              />
            ))}
          </div>
        </section>
      ) : null}

      <section
        className="surface-card discovery-section"
        data-testid="discovery-results-section"
      >
        <div className="card-heading discovery-section-heading">
          <div>
            <h3>{label(locale, "discovery.section.results")}</h3>
            <p>{label(locale, "discovery.section.results_detail")}</p>
          </div>
          <span>{projection.results.length}</span>
        </div>

        <div className="discovery-toolbar">
          <div className="discovery-search">
            <label htmlFor="discovery-query-input">
              {label(locale, "discovery.search.label")}
            </label>
            <span className="discovery-search-control">
              <Search size={15} aria-hidden="true" />
              <input
                id="discovery-query-input"
                type="search"
                value={searchInput}
                placeholder={label(locale, "discovery.search.placeholder")}
                aria-describedby="discovery-search-private-note"
                autoComplete="off"
                spellCheck={false}
                onChange={(event) => setSearchInput(event.target.value)}
              />
            </span>
            <small id="discovery-search-private-note">
              {label(locale, "discovery.search.private_note")}
            </small>
          </div>

          <div
            className="discovery-filters"
            role="group"
            aria-label={label(locale, "discovery.section.results")}
          >
            <label>
              <span>{label(locale, "discovery.filter.visibility")}</span>
              <select
                value={filters.visibility}
                onChange={(event) =>
                  updateFilter(
                    "visibility",
                    event.target.value as DiscoveryFilters["visibility"],
                  )
                }
              >
                <option value="all">
                  {label(locale, "discovery.filter.all")}
                </option>
                <option value="public">
                  {label(locale, "discovery.filter.public")}
                </option>
                <option value="private">
                  {label(locale, "discovery.filter.private")}
                </option>
              </select>
            </label>
            <label>
              <span>{label(locale, "discovery.filter.join_mode")}</span>
              <select
                value={filters.join_mode}
                onChange={(event) =>
                  updateFilter(
                    "join_mode",
                    event.target.value as DiscoveryFilters["join_mode"],
                  )
                }
              >
                <option value="all">
                  {label(locale, "discovery.filter.all")}
                </option>
                <option value="open">
                  {label(locale, "choice.join_mode.open")}
                </option>
                <option value="approval_required">
                  {label(locale, "choice.join_mode.approval_required")}
                </option>
                <option value="invite_only">
                  {label(locale, "choice.join_mode.invite_only")}
                </option>
              </select>
            </label>
            <label>
              <span>{label(locale, "discovery.filter.language")}</span>
              <select
                value={filters.language}
                onChange={(event) =>
                  updateFilter("language", event.target.value)
                }
              >
                <option value="all">
                  {label(locale, "discovery.filter.all")}
                </option>
                {facets.languages.map((language) => (
                  <option key={language} value={language}>
                    {language}
                  </option>
                ))}
              </select>
            </label>
            <label>
              <span>{label(locale, "discovery.filter.region")}</span>
              <select
                value={filters.region}
                onChange={(event) => updateFilter("region", event.target.value)}
              >
                <option value="all">
                  {label(locale, "discovery.filter.all")}
                </option>
                {facets.regions.map((region) => (
                  <option key={region} value={region}>
                    {region}
                  </option>
                ))}
              </select>
            </label>
          </div>
        </div>

        <div className="discovery-status-row">
          <div className="discovery-state-stack" aria-live="polite">
            {projection.state !== "ready" ? (
              <div
                className={`discovery-state-notice ${projection.state}`}
                role={projection.state === "failed" ? "alert" : "status"}
                data-testid="discovery-state"
              >
                <span>{discoveryStateMessage(locale, projection)}</span>
                {projection.errorCategory ? (
                  <small>
                    {tr(locale, "discovery.error.detail", {
                      message: label(
                        locale,
                        `discovery.error.${projection.errorCategory}`,
                      ),
                    })}
                  </small>
                ) : null}
                {projection.state === "pending" ? (
                  <small>
                    {label(locale, "discovery.pending.cancel_hint")}
                  </small>
                ) : null}
              </div>
            ) : null}
            {projection.partial ? (
              <span
                className="status-pill warn"
                data-testid="discovery-partial"
              >
                {projection.rejectedRecordCount > 0
                  ? tr(locale, "discovery.state.rejected", {
                      count: String(projection.rejectedRecordCount),
                    })
                  : label(locale, "discovery.state.degraded")}
              </span>
            ) : null}
            {staleResults ? (
              <span className="status-pill warn" data-testid="discovery-stale">
                {label(locale, "discovery.state.stale")}
              </span>
            ) : null}
            {projection.lastSuccessUnixMs != null ? (
              <small className="discovery-last-success">
                {tr(locale, "discovery.last_success", {
                  time: formatTimestamp(locale, projection.lastSuccessUnixMs),
                })}
              </small>
            ) : null}
            {projection.lastAttemptUnixMs != null ? (
              <small data-testid="discovery-last-attempt">
                {tr(locale, "discovery.last_attempt", {
                  time: formatTimestamp(locale, projection.lastAttemptUnixMs),
                })}
              </small>
            ) : null}
            <small data-testid="discovery-source">
              {tr(locale, "discovery.source.detail", {
                source: label(locale, `discovery.source.${projection.source}`),
              })}
            </small>
            {projection.metrics.request_attempts > 0 ? (
              <small data-testid="discovery-metrics">
                {tr(locale, "discovery.metrics.summary", {
                  attempts: String(projection.metrics.request_attempts),
                  succeeded: String(projection.metrics.requests_succeeded),
                  failed: String(projection.metrics.requests_failed),
                  retries: String(projection.metrics.retries_scheduled),
                  cancellations: String(projection.metrics.cancellations),
                })}
              </small>
            ) : null}
          </div>
          <div className="discovery-actions">
            <button
              className="secondary-button"
              type="button"
              disabled={discoveryActionPending}
              onClick={() => onRequestAction("refresh_discovery_index")}
            >
              <RefreshCw
                size={15}
                className={discoveryActionPending ? "spin" : undefined}
              />
              {label(locale, "discovery.action.refresh")}
            </button>
            {projection.state === "failed" ||
            projection.state === "degraded" ? (
              <button
                className="secondary-button"
                type="button"
                disabled={discoveryActionPending}
                onClick={() => void onRunAction("retry_discovery_index")}
              >
                {label(locale, "discovery.action.retry")}
              </button>
            ) : null}
          </div>
        </div>

        {projection.results.length > 0 ? (
          <div className="discovery-result-list">
            {projection.results.map((result) => (
              <DiscoveryResultCard
                key={result.networkId}
                result={result}
                locale={locale}
                onRequestAction={onRequestAction}
              />
            ))}
          </div>
        ) : null}
        {projection.noMoreResults ? (
          <p className="discovery-complete">
            <CheckCircle2 size={15} />
            {label(locale, "discovery.result.no_more_results")}
          </p>
        ) : null}
      </section>
    </div>
  );
}

function Peers({
  snapshot,
  locale,
}: Omit<
  PageContentProps,
  "page" | "selectedNetwork" | "onSelectNetwork" | "onNavigate"
>) {
  const columns = useMemo<ColumnDef<NodePeerSnapshot>[]>(
    () => [
      {
        header: label(locale, "field.peer_target"),
        accessorKey: "peer_id",
        cell: (cell) => <code>{String(cell.getValue())}</code>,
      },
      {
        header: label(locale, "field.network_name"),
        accessorKey: "network_name",
      },
      {
        header: "IPv6",
        accessorKey: "virtual_ipv6",
        cell: (cell) => <code>{String(cell.getValue())}</code>,
      },
      {
        header: label(locale, "common.runtime_status"),
        accessorKey: "online",
        cell: (cell) => (
          <span
            className={`status-pill ${cell.getValue() ? "good" : "neutral"}`}
          >
            {cell.getValue() ? <Wifi size={13} /> : <WifiOff size={13} />}
            {t(
              locale,
              cell.getValue() ? "status.peer.online" : "status.peer.offline",
            )}
          </span>
        ),
      },
      {
        header: "RTT",
        accessorKey: "rtt_us",
        cell: (cell) =>
          cell.getValue() == null
            ? "—"
            : `${(Number(cell.getValue()) / 1000).toFixed(1)} ms`,
      },
      {
        header: "P2P",
        accessorKey: "p2p_active",
        cell: (cell) => (cell.getValue() ? "P2P" : "Relay"),
      },
    ],
    [locale],
  );
  // TanStack Table intentionally exposes non-memoizable callbacks. The table is
  // scoped to this component instance and does not cross a memo boundary.
  // eslint-disable-next-line react-hooks/incompatible-library
  const table = useReactTable({
    data: snapshot.peers ?? [],
    columns,
    getCoreRowModel: getCoreRowModel(),
  });
  if ((snapshot.peers ?? []).length === 0)
    return empty(label(locale, "common.no_data"));
  return (
    <div className="table-shell">
      <table>
        <thead>
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id}>
              {group.headers.map((header) => (
                <th key={header.id}>
                  {flexRender(
                    header.column.columnDef.header,
                    header.getContext(),
                  )}
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          {table.getRowModel().rows.map((row) => (
            <tr key={row.id}>
              {row.getVisibleCells().map((cell) => (
                <td key={cell.id}>
                  {flexRender(cell.column.columnDef.cell, cell.getContext())}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function activityLocalizedValue(
  locale: Locale,
  key: string,
  fallback: string,
): string {
  const text = label(locale, key);
  return text === key ? fallback : text;
}

function activityActionLabel(entry: ActivityEntry, locale: Locale): string {
  return activityLocalizedValue(
    locale,
    `activity.action.${entry.action}`,
    entry.action,
  );
}

function activityObjectKindLabel(kind: string, locale: Locale): string {
  return activityLocalizedValue(locale, `activity.object_kind.${kind}`, kind);
}

function activityActorRoleLabel(role: string, locale: Locale): string {
  return activityLocalizedValue(locale, `activity.role.${role}`, role);
}

function activityReasonLabel(reason: string, locale: Locale): string {
  return activityLocalizedValue(locale, `activity.reason.${reason}`, reason);
}

function activityNetworkName(
  snapshot: NodeSnapshot,
  networkId: string,
): string {
  return (
    snapshot.memberships?.find(
      (membership) => membership.network_id === networkId,
    )?.network_name ??
    snapshot.network_profiles?.find(
      (profile) => profile.network_id === networkId,
    )?.name ??
    snapshot.networks.find((network) => network.name === networkId)?.name ??
    networkId
  );
}

function ActivityPage({
  snapshot,
  locale,
  onSelectNetwork,
  onNavigate,
  activitySignals,
}: Pick<
  PageContentProps,
  "snapshot" | "locale" | "onSelectNetwork" | "onNavigate" | "activitySignals"
>) {
  const [filters, setFilters] = useState<ActivityFilters>({
    ...EMPTY_ACTIVITY_FILTERS,
  });
  const [fromValue, setFromValue] = useState("");
  const [toValue, setToValue] = useState("");
  const timelineRef = useRef<HTMLDivElement>(null);
  const scrollTopRef = useRef(0);
  const entries = useMemo(
    () => orderedActivityEntries(snapshot.recent_activity),
    [snapshot.recent_activity],
  );
  const options = useMemo(() => activityFilterOptions(entries), [entries]);
  const filteredEntries = useMemo(
    () =>
      filterActivityEntries(entries, {
        ...filters,
        fromUnixMs: activityTimeBound(fromValue),
        toUnixMs: activityTimeBound(toValue),
      }),
    [entries, filters, fromValue, toValue],
  );
  const counts = useMemo(
    () => ({
      security: entries.filter(
        (entry) => activityCategory(entry) === "security_event",
      ).length,
      failures: entries.filter(
        (entry) => activityCategory(entry) === "operation_failure",
      ).length,
      system: entries.filter(
        (entry) => activityCategory(entry) === "system_event",
      ).length,
    }),
    [entries],
  );
  const signals = activitySignals ?? {};
  const hasFilters =
    Boolean(filters.networkId) ||
    Boolean(filters.objectKind) ||
    Boolean(filters.objectId) ||
    Boolean(filters.actorRole) ||
    Boolean(filters.category) ||
    Boolean(filters.severity) ||
    Boolean(filters.outcome) ||
    Boolean(fromValue) ||
    Boolean(toValue);
  const notices: Array<{
    kind: "permission_denied" | "offline" | "stale" | "refreshing" | "error";
    tone: "danger" | "warn" | "info";
    title: string;
    detail: string;
  }> = [];
  if (signals.permissionDenied) {
    notices.push({
      kind: "permission_denied",
      tone: "danger",
      title: label(locale, "activity.sync.permission_denied.title"),
      detail: label(locale, "activity.sync.permission_denied.detail"),
    });
  }
  if (signals.offline) {
    notices.push({
      kind: "offline",
      tone: "danger",
      title: label(locale, "activity.sync.offline.title"),
      detail: label(locale, "activity.sync.offline.detail"),
    });
  }
  if (signals.stale) {
    notices.push({
      kind: "stale",
      tone: "warn",
      title: label(locale, "activity.sync.stale.title"),
      detail: label(locale, "activity.sync.stale.detail"),
    });
  }
  if (signals.refreshing) {
    notices.push({
      kind: "refreshing",
      tone: "info",
      title: label(locale, "activity.sync.refreshing.title"),
      detail: label(locale, "activity.sync.refreshing.detail"),
    });
  }
  if (signals.error) {
    notices.push({
      kind: "error",
      tone: "danger",
      title: label(locale, "activity.sync.error.title"),
      detail: tr(locale, "activity.sync.error.detail", {
        error: signals.error,
      }),
    });
  }

  useLayoutEffect(() => {
    const timeline = timelineRef.current;
    if (timeline) timeline.scrollTop = scrollTopRef.current;
  }, [snapshot.revision]);

  const clearFilters = () => {
    setFilters({ ...EMPTY_ACTIVITY_FILTERS });
    setFromValue("");
    setToValue("");
  };

  return (
    <div className="page-stack activity-page" data-testid="activity-page">
      <section
        className="activity-intro"
        aria-label={label(locale, "activity.filters")}
      >
        <div>
          <h2>{label(locale, "activity.filters")}</h2>
          <p>{label(locale, "activity.description")}</p>
        </div>
        <button
          className="secondary-button"
          type="button"
          disabled={!hasFilters}
          onClick={clearFilters}
        >
          {label(locale, "activity.filter.clear")}
        </button>
      </section>

      <div className="metric-grid activity-metrics">
        <div className="metric-card">
          <Activity size={20} />
          <span>{label(locale, "gpui.metric.activity_total")}</span>
          <strong>{formatInteger(locale, entries.length)}</strong>
        </div>
        <div className="metric-card">
          <ShieldCheck size={20} />
          <span>{label(locale, "gpui.metric.activity_security")}</span>
          <strong>{formatInteger(locale, counts.security)}</strong>
        </div>
        <div className="metric-card">
          <AlertTriangle size={20} />
          <span>{label(locale, "gpui.metric.activity_failures")}</span>
          <strong>{formatInteger(locale, counts.failures)}</strong>
        </div>
        <div className="metric-card">
          <Server size={20} />
          <span>{label(locale, "gpui.metric.activity_system")}</span>
          <strong>{formatInteger(locale, counts.system)}</strong>
        </div>
      </div>

      <section className="surface-card activity-filter-card">
        <div className="activity-filter-grid">
          <label>
            <span>{label(locale, "activity.filter.network")}</span>
            <select
              aria-label={label(locale, "activity.filter.network")}
              value={filters.networkId}
              onChange={(event) =>
                setFilters((current) => ({
                  ...current,
                  networkId: event.target.value,
                }))
              }
            >
              <option value="">{label(locale, "activity.filter.all")}</option>
              {options.networks.map((networkId) => (
                <option key={networkId} value={networkId}>
                  {activityNetworkName(snapshot, networkId)}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.object_kind")}</span>
            <select
              aria-label={label(locale, "activity.filter.object_kind")}
              value={filters.objectKind}
              onChange={(event) =>
                setFilters((current) => ({
                  ...current,
                  objectKind: event.target.value,
                }))
              }
            >
              <option value="">{label(locale, "activity.filter.all")}</option>
              {options.objectKinds.map((kind) => (
                <option key={kind} value={kind}>
                  {activityObjectKindLabel(kind, locale)}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.object_id")}</span>
            <select
              aria-label={label(locale, "activity.filter.object_id")}
              value={filters.objectId}
              onChange={(event) =>
                setFilters((current) => ({
                  ...current,
                  objectId: event.target.value,
                }))
              }
            >
              <option value="">{label(locale, "activity.filter.all")}</option>
              {options.objectIds.map((objectId) => (
                <option key={objectId} value={objectId}>
                  {objectId}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.actor_role")}</span>
            <select
              aria-label={label(locale, "activity.filter.actor_role")}
              value={filters.actorRole}
              onChange={(event) =>
                setFilters((current) => ({
                  ...current,
                  actorRole: event.target.value,
                }))
              }
            >
              <option value="">{label(locale, "activity.filter.all")}</option>
              {options.actorRoles.map((role) => (
                <option key={role} value={role}>
                  {activityActorRoleLabel(role, locale)}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.category")}</span>
            <select
              aria-label={label(locale, "activity.filter.category")}
              value={filters.category}
              onChange={(event) =>
                setFilters((current) => ({
                  ...current,
                  category: event.target.value as ActivityFilters["category"],
                }))
              }
            >
              <option value="">{label(locale, "activity.filter.all")}</option>
              {(
                [
                  "user_activity",
                  "system_event",
                  "security_event",
                  "operation_failure",
                ] as const
              ).map((category) => (
                <option key={category} value={category}>
                  {label(locale, `activity.category.${category}`)}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.severity")}</span>
            <select
              aria-label={label(locale, "activity.filter.severity")}
              value={filters.severity}
              onChange={(event) =>
                setFilters((current) => ({
                  ...current,
                  severity: event.target.value as ActivityFilters["severity"],
                }))
              }
            >
              <option value="">{label(locale, "activity.filter.all")}</option>
              {(["info", "notice", "warning", "critical"] as const).map(
                (severity) => (
                  <option key={severity} value={severity}>
                    {label(locale, `activity.severity.${severity}`)}
                  </option>
                ),
              )}
            </select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.outcome")}</span>
            <select
              aria-label={label(locale, "activity.filter.outcome")}
              value={filters.outcome}
              onChange={(event) =>
                setFilters((current) => ({
                  ...current,
                  outcome: event.target.value as ActivityFilters["outcome"],
                }))
              }
            >
              <option value="">{label(locale, "activity.filter.all")}</option>
              {(["succeeded", "failed", "denied"] as const).map((outcome) => (
                <option key={outcome} value={outcome}>
                  {label(locale, `activity.outcome.${outcome}`)}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.from")}</span>
            <input
              aria-label={label(locale, "activity.filter.from")}
              type="datetime-local"
              value={fromValue}
              onChange={(event) => setFromValue(event.target.value)}
            />
          </label>
          <label>
            <span>{label(locale, "activity.filter.to")}</span>
            <input
              aria-label={label(locale, "activity.filter.to")}
              type="datetime-local"
              value={toValue}
              onChange={(event) => setToValue(event.target.value)}
            />
          </label>
        </div>
      </section>

      {notices.map((notice) => (
        <div
          className={`activity-sync-notice ${notice.tone}`}
          data-testid={`activity-sync-${notice.kind}`}
          key={notice.kind}
          role={notice.tone === "danger" ? "alert" : "status"}
        >
          <strong>{notice.title}</strong>
          <span>{notice.detail}</span>
        </div>
      ))}

      <section className="surface-card activity-timeline-card">
        <div className="card-heading">
          <div>
            <h3>{label(locale, "gpui.section.activity_timeline")}</h3>
            <span>
              {tr(locale, "activity.result_count", {
                filtered: formatInteger(locale, filteredEntries.length),
                total: formatInteger(locale, entries.length),
              })}
            </span>
          </div>
          <Activity size={18} />
        </div>
        <div
          className="activity-timeline"
          data-testid="activity-timeline"
          ref={timelineRef}
          onScroll={(event) => {
            scrollTopRef.current = event.currentTarget.scrollTop;
          }}
        >
          {entries.length === 0 ? (
            <div className="empty-state" data-testid="activity-empty">
              {label(locale, "gpui.empty.activity")}
            </div>
          ) : filteredEntries.length === 0 ? (
            <div className="empty-state" data-testid="activity-no-matches">
              {label(locale, "activity.empty.no_matches")}
            </div>
          ) : (
            filteredEntries.map((entry) => {
              const category = activityCategory(entry);
              const severity = activitySeverity(entry);
              const objectKind = activityObjectKindLabel(
                entry.object_kind ?? "",
                locale,
              );
              const object = entry.object_id
                ? tr(locale, "activity.object_value", {
                    kind: objectKind,
                    id: entry.object_id,
                  })
                : objectKind || label(locale, "common.none");
              const target = activityObjectTarget(snapshot, entry);
              return (
                <article
                  className={`activity-entry severity-${severity}`}
                  data-audit-id={entry.audit_id}
                  data-testid={`activity-entry-${entry.audit_id}`}
                  key={entry.audit_id}
                >
                  <div className="activity-entry-heading">
                    <div>
                      <strong>{activityActionLabel(entry, locale)}</strong>
                      <span>
                        {entry.actor}
                        {entry.actor_role
                          ? ` · ${activityActorRoleLabel(entry.actor_role, locale)}`
                          : ""}
                      </span>
                    </div>
                    <div className="activity-entry-badges">
                      <span className={`status-pill category-${category}`}>
                        {label(locale, `activity.category.${category}`)}
                      </span>
                      <span className={`status-pill severity-${severity}`}>
                        {label(locale, `activity.severity.${severity}`)}
                      </span>
                    </div>
                  </div>
                  <p className="activity-entry-summary">{entry.summary}</p>
                  <dl className="activity-entry-fields">
                    <div>
                      <dt>{label(locale, "activity.field.object")}</dt>
                      <dd>{object}</dd>
                    </div>
                    <div>
                      <dt>{label(locale, "activity.filter.outcome")}</dt>
                      <dd>
                        {label(locale, `activity.outcome.${entry.outcome}`)}
                      </dd>
                    </div>
                    <div>
                      <dt>{label(locale, "activity.field.reason")}</dt>
                      <dd>
                        {entry.reason
                          ? activityReasonLabel(entry.reason, locale)
                          : label(locale, "common.none")}
                      </dd>
                    </div>
                    <div>
                      <dt>{label(locale, "activity.field.time")}</dt>
                      <dd>
                        <time
                          dateTime={new Date(
                            entry.occurred_at_unix_ms,
                          ).toISOString()}
                        >
                          {formatTimestamp(locale, entry.occurred_at_unix_ms)}
                        </time>
                      </dd>
                    </div>
                    <div>
                      <dt>{label(locale, "activity.field.audit_id")}</dt>
                      <dd>
                        <code>{entry.audit_id}</code>
                      </dd>
                    </div>
                  </dl>
                  {target ? (
                    <button
                      className="activity-object-link secondary-button"
                      type="button"
                      data-testid={`activity-object-link-${entry.audit_id}`}
                      aria-label={`${label(locale, "activity.link.open_object")}: ${object}`}
                      onClick={() => {
                        if (target.networkName) {
                          onSelectNetwork(target.networkName);
                        }
                        onNavigate(target.pageId);
                      }}
                    >
                      {label(locale, "activity.link.open_object")}
                    </button>
                  ) : null}
                </article>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
}

function Traffic({
  snapshot,
  locale,
}: Omit<
  PageContentProps,
  "page" | "selectedNetwork" | "onSelectNetwork" | "onNavigate"
>) {
  const total = snapshot.networks.reduce(
    (sum, network) => ({
      rx: sum.rx + network.traffic.tun_rx_bytes,
      tx: sum.tx + network.traffic.tun_tx_bytes,
      errors: sum.errors + network.traffic.error_count,
    }),
    { rx: 0, tx: 0, errors: 0 },
  );
  return (
    <div className="page-stack">
      <div className="metric-grid">
        <div className="metric-card">
          <ArrowDownToLine size={20} />
          <span>{label(locale, "traffic.row.tun_rx")}</span>
          <strong>{formatBytes(locale, total.rx)}</strong>
        </div>
        <div className="metric-card">
          <ArrowUpFromLine size={20} />
          <span>{label(locale, "traffic.row.tun_tx")}</span>
          <strong>{formatBytes(locale, total.tx)}</strong>
        </div>
        <div className="metric-card">
          <AlertTriangle size={20} />
          <span>{label(locale, "traffic.row.errors")}</span>
          <strong>{formatInteger(locale, total.errors)}</strong>
        </div>
      </div>
      <div className="table-shell">
        <table>
          <thead>
            <tr>
              <th>{label(locale, "field.network_name")}</th>
              <th>RX</th>
              <th>TX</th>
              <th>P2P RX</th>
              <th>P2P TX</th>
            </tr>
          </thead>
          <tbody>
            {snapshot.networks.map((network) => (
              <tr key={network.name}>
                <td>{network.name}</td>
                <td>{formatBytes(locale, network.traffic.tun_rx_bytes)}</td>
                <td>{formatBytes(locale, network.traffic.tun_tx_bytes)}</td>
                <td>{formatBytes(locale, network.traffic.p2p_rx_bytes)}</td>
                <td>{formatBytes(locale, network.traffic.p2p_tx_bytes)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Routing({
  snapshot,
  locale,
}: Omit<
  PageContentProps,
  "page" | "selectedNetwork" | "onSelectNetwork" | "onNavigate"
>) {
  const configs = snapshot.configuration?.networks ?? [];
  if (configs.length === 0) return empty(label(locale, "common.no_data"));
  return (
    <div className="settings-grid">
      {configs.map((config) => (
        <section className="surface-card route-card" key={config.network_name}>
          <div className="card-heading">
            <h3>{config.network_name}</h3>
            <span className="status-pill neutral">{config.routing_mode}</span>
          </div>
          <dl className="detail-list">
            <div>
              <dt>{label(locale, "field.exit_node")}</dt>
              <dd>{config.exit_node || "—"}</dd>
            </div>
            <div>
              <dt>MTU</dt>
              <dd>{config.mtu}</dd>
            </div>
            <div>
              <dt>ACL</dt>
              <dd>
                {config.acl_enabled
                  ? `${config.acl_rule_count} rules`
                  : "disabled"}
              </dd>
            </div>
            <div>
              <dt>Direct CIDR</dt>
              <dd>{config.direct_cidrs.length}</dd>
            </div>
          </dl>
        </section>
      ))}
    </div>
  );
}

function ExitGovernanceCard({
  snapshot,
  locale,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
}) {
  const selections = snapshot.exit_selections ?? [];
  return (
    <section
      className="surface-card"
      data-testid="exit-governance"
      aria-labelledby="exit-governance-title"
    >
      <div className="card-heading">
        <h3 id="exit-governance-title">
          {label(locale, "exit_governance.title")}
        </h3>
        <span className="status-pill neutral">{selections.length}</span>
      </div>
      <p className="muted-copy">{label(locale, "exit_governance.hint")}</p>
      {selections.length === 0 ? (
        <p className="empty-copy">{label(locale, "exit_governance.empty")}</p>
      ) : (
        <div className="exit-governance-networks">
          {selections.map((selection) => {
            const resolution = selection.resolution;
            const effective = resolution?.selectable_exits ?? [];
            const tone = !resolution
              ? "bad"
              : effective.length > 0
                ? "good"
                : "warn";
            const mode = resolution?.mode.mode;
            return (
              <article
                className="exit-governance-network"
                data-testid={`exit-governance-${selection.network_id}`}
                key={selection.network_id}
              >
                <div className="card-heading">
                  <h4>{selection.network_id}</h4>
                  <span className={`status-pill ${tone}`}>
                    {label(
                      locale,
                      resolution
                        ? "exit_governance.effective"
                        : "exit_governance.unavailable",
                    )}
                  </span>
                </div>
                <dl className="detail-list">
                  <div>
                    <dt>{label(locale, "exit_governance.policy_revision")}</dt>
                    <dd>{selection.policy_revision}</dd>
                  </div>
                  <div>
                    <dt>{label(locale, "exit_governance.mode")}</dt>
                    <dd>
                      {mode
                        ? label(locale, `exit_governance.mode.${mode}`)
                        : label(locale, "common.not_available")}
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "exit_governance.default_exit")}</dt>
                    <dd>
                      <code>
                        {resolution?.default_exit ??
                          label(locale, "common.none")}
                      </code>
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "exit_governance.fixed_exit")}</dt>
                    <dd>
                      <code>
                        {resolution?.fixed_exit ?? label(locale, "common.none")}
                      </code>
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "exit_governance.effective_set")}</dt>
                    <dd className="exit-governance-effective">
                      {effective.length > 0 ? (
                        effective.map((exit) => <code key={exit}>{exit}</code>)
                      ) : (
                        <span>
                          {label(locale, "exit_governance.no_effective")}
                        </span>
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "exit_governance.selected_default")}</dt>
                    <dd>
                      <code>
                        {resolution?.selected_default ??
                          label(locale, "common.none")}
                      </code>
                    </dd>
                  </div>
                  <div>
                    <dt>
                      {label(locale, "exit_governance.directory_generated")}
                    </dt>
                    <dd>
                      {selection.directory_generated_at_unix_ms
                        ? formatTimestamp(
                            locale,
                            selection.directory_generated_at_unix_ms,
                          )
                        : label(locale, "common.not_available")}
                    </dd>
                  </div>
                  <div>
                    <dt>
                      {label(locale, "exit_governance.directory_received")}
                    </dt>
                    <dd>
                      {selection.directory_received_at_unix_ms
                        ? formatTimestamp(
                            locale,
                            selection.directory_received_at_unix_ms,
                          )
                        : label(locale, "common.not_available")}
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "exit_governance.evaluated_at")}</dt>
                    <dd>
                      {formatTimestamp(locale, selection.evaluated_at_unix_ms)}
                    </dd>
                  </div>
                </dl>
                {selection.reason_code ? (
                  <div
                    className="state-notice warn"
                    data-testid="exit-governance-reason"
                    role="status"
                  >
                    <AlertTriangle size={17} aria-hidden="true" />
                    <div>
                      <strong>
                        {label(locale, "exit_governance.top_reason")}
                      </strong>
                      <p>
                        {exitSelectionReasonLabel(
                          locale,
                          selection.reason_code,
                        )}
                      </p>
                      <small>
                        <code>{selection.reason_code}</code>
                      </small>
                    </div>
                  </div>
                ) : null}
                {resolution ? (
                  <div className="exit-governance-candidates">
                    <h5>{label(locale, "exit_governance.candidates")}</h5>
                    {resolution.candidates.length === 0 ? (
                      <p className="empty-copy">
                        {label(locale, "exit_governance.no_candidates")}
                      </p>
                    ) : (
                      resolution.candidates.map((candidate) => {
                        const availabilityReason =
                          candidate.availability.reason_code;
                        return (
                          <div
                            className={`exit-governance-candidate ${
                              candidate.selectable ? "good" : "bad"
                            }`}
                            data-testid={`exit-candidate-${selection.network_id}-${candidate.exit}`}
                            key={candidate.exit}
                          >
                            <div className="exit-governance-candidate-heading">
                              <code>{candidate.exit}</code>
                              <span
                                className={`status-pill ${
                                  candidate.selectable ? "good" : "bad"
                                }`}
                              >
                                {label(
                                  locale,
                                  candidate.selectable
                                    ? "exit_governance.selectable"
                                    : "exit_governance.blocked",
                                )}
                              </span>
                            </div>
                            <dl className="detail-list">
                              <div>
                                <dt>
                                  {label(locale, "exit_governance.source")}
                                </dt>
                                <dd>
                                  {exitSelectionSourceLabel(
                                    locale,
                                    candidate.source,
                                  )}
                                </dd>
                              </div>
                              <div>
                                <dt>
                                  {label(locale, "exit_governance.reason")}
                                </dt>
                                <dd>
                                  {exitSelectionReasonLabel(
                                    locale,
                                    candidate.reason_code,
                                  )}{" "}
                                  <code>{candidate.reason_code}</code>
                                </dd>
                              </div>
                              <div>
                                <dt>
                                  {label(
                                    locale,
                                    "exit_governance.availability",
                                  )}
                                </dt>
                                <dd>
                                  {label(
                                    locale,
                                    `member_directory.exit.state.${candidate.availability.state}`,
                                  )}
                                  {" · "}
                                  {label(
                                    locale,
                                    `member_directory.exit.source.${candidate.availability.source}`,
                                  )}
                                </dd>
                              </div>
                              {availabilityReason ? (
                                <div>
                                  <dt>
                                    {label(
                                      locale,
                                      "exit_governance.availability_reason",
                                    )}
                                  </dt>
                                  <dd>
                                    {exitSelectionReasonLabel(
                                      locale,
                                      availabilityReason,
                                    )}{" "}
                                    <code>{availabilityReason}</code>
                                  </dd>
                                </div>
                              ) : null}
                            </dl>
                          </div>
                        );
                      })
                    )}
                  </div>
                ) : null}
                {resolution && !selection.policy ? (
                  <p className="empty-copy">
                    {label(locale, "exit_governance.policy_hidden")}
                  </p>
                ) : null}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}

function exitSelectionForNetwork(
  snapshot: NodeSnapshot,
  networkName: string,
): NodeExitSelectionSnapshot | undefined {
  const networkId = snapshot.memberships?.find(
    (membership) => membership.network_name === networkName,
  )?.network_id;
  return (snapshot.exit_selections ?? []).find(
    (selection) => selection.network_id === networkId,
  );
}

function evidenceFreshnessLabel(
  locale: Locale,
  observedAt: number | null | undefined,
  maxAgeMs: number | null | undefined,
  now = Date.now(),
): string {
  if (!observedAt) return label(locale, "exit_quality.evidence_not_observed");
  if (maxAgeMs == null || maxAgeMs <= 0)
    return label(locale, "exit_quality.evidence_stale");
  return label(
    locale,
    now - observedAt <= maxAgeMs
      ? "exit_quality.evidence_fresh"
      : "exit_quality.evidence_stale",
  );
}

function ExitConnectionSummary({
  snapshot,
  locale,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
}) {
  const traffic = trafficProtectionStatus(snapshot, locale);
  const configs = snapshot.configuration?.networks ?? [];
  return (
    <section
      className="surface-card"
      data-testid="exit-connection-summary"
      aria-labelledby="exit-connection-summary-title"
    >
      <div className="card-heading">
        <h3 id="exit-connection-summary-title">
          {label(locale, "exit_summary.title")}
        </h3>
        <span className={`status-pill ${traffic.tone}`}>{traffic.label}</span>
      </div>
      <p className="muted-copy">{label(locale, "exit_summary.hint")}</p>
      <dl
        className="detail-list"
        data-testid="exit-global-traffic-session"
        data-traffic-state={traffic.id}
      >
        <div>
          <dt>{label(locale, "exit_summary.protection")}</dt>
          <dd data-protected={traffic.id === "protected"}>
            {traffic.label}
            {" · "}
            {traffic.detail}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "traffic.session.changed_at")}</dt>
          <dd>
            {snapshot.traffic_session?.changed_at_unix_ms
              ? formatTimestamp(
                  locale,
                  snapshot.traffic_session.changed_at_unix_ms,
                )
              : label(locale, "traffic.session.not_observed")}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "traffic.session.reason")}</dt>
          <dd>
            {snapshot.traffic_session?.reason_code ??
              label(locale, "traffic.session.no_reason")}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "traffic.session.failure")}</dt>
          <dd>
            {snapshot.traffic_session?.failure
              ? trafficFailureLabel(locale, snapshot.traffic_session.failure)
              : label(locale, "common.none")}
          </dd>
        </div>
      </dl>
      <h4 className="exit-connection-subheading">
        {label(locale, "exit_summary.network_selections")}
      </h4>
      {configs.length === 0 ? (
        <p className="empty-copy">{label(locale, "exit_summary.no_network")}</p>
      ) : (
        <div className="exit-governance-networks">
          {configs.map((config) => {
            const selection = exitSelectionForNetwork(
              snapshot,
              config.network_name,
            );
            const resolution = selection?.resolution;
            const selectedExit =
              resolution?.selected_default ?? config.exit_node;
            const selectedCandidate = resolution?.candidates.find(
              (candidate) => candidate.exit === selectedExit,
            );
            return (
              <article
                className="exit-governance-network"
                data-testid={`exit-connection-${config.network_name}`}
                key={config.network_name}
              >
                <div className="card-heading">
                  <h4>{config.network_name}</h4>
                </div>
                <dl className="detail-list">
                  <div>
                    <dt>{label(locale, "exit_summary.configured_exit")}</dt>
                    <dd>
                      <code>
                        {selectedExit || label(locale, "common.none")}
                      </code>
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "exit_governance.mode")}</dt>
                    <dd>
                      {resolution
                        ? label(
                            locale,
                            `exit_governance.mode.${resolution.mode.mode}`,
                          )
                        : label(locale, "common.not_available")}
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "exit_governance.default_exit")}</dt>
                    <dd>
                      <code>
                        {resolution?.default_exit ??
                          label(locale, "common.none")}
                      </code>
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "exit_governance.fixed_exit")}</dt>
                    <dd>
                      <code>
                        {resolution?.fixed_exit ?? label(locale, "common.none")}
                      </code>
                    </dd>
                  </div>
                  <div>
                    <dt>{label(locale, "exit_summary.selection_source")}</dt>
                    <dd>
                      {selectedCandidate
                        ? exitSelectionSourceLabel(
                            locale,
                            selectedCandidate.source,
                          )
                        : label(locale, "common.not_available")}
                    </dd>
                  </div>
                </dl>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}

function ExitQualityCard({
  snapshot,
  locale,
  diagnostics,
  onRequestAction,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
  diagnostics: NodeDiagnosticsSnapshot | null;
  onRequestAction(actionId: string): void;
}) {
  const peers = (snapshot.exit_selections ?? []).flatMap((selection) => {
    const networkName = snapshot.memberships?.find(
      (membership) => membership.network_id === selection.network_id,
    )?.network_name;
    const selectableExitIds = new Set(
      selection.resolution?.selectable_exits ?? [],
    );
    const candidates =
      selection.resolution?.candidates.filter(
        (candidate) =>
          networkName != null &&
          candidate.selectable &&
          selectableExitIds.has(candidate.exit),
      ) ?? [];
    return candidates.flatMap((candidate) => {
      const peer = (snapshot.peers ?? []).find(
        (item) =>
          item.network_name === networkName && item.peer_id === candidate.exit,
      );
      return peer ? [{ candidate, peer }] : [];
    });
  });
  const health = diagnostics?.exit_health;
  const healthAssessment = diagnostics?.exit_health_assessment;
  const leakAssessment = diagnostics?.leak_detection_assessment;
  const leak = diagnostics?.leak_detection;
  return (
    <section
      className="surface-card"
      data-testid="exit-quality"
      aria-labelledby="exit-quality-title"
    >
      <div className="card-heading">
        <h3 id="exit-quality-title">{label(locale, "exit_quality.title")}</h3>
        <button
          className="secondary-button"
          type="button"
          onClick={() => onRequestAction("get_node_diagnostics")}
        >
          {label(locale, diagnostics ? "diagnostic.run" : "exit_quality.run")}
        </button>
      </div>
      {!diagnostics ? (
        <div className="empty-state" data-testid="exit-quality-not-run">
          <strong>{label(locale, "exit_quality.not_run")}</strong>
          <span>{label(locale, "exit_quality.not_run_detail")}</span>
        </div>
      ) : (
        <dl className="detail-list" data-testid="exit-quality-diagnostics">
          <div>
            <dt>{label(locale, "exit_quality.completed_at")}</dt>
            <dd>{formatTimestamp(locale, diagnostics.completed_at_unix_ms)}</dd>
          </div>
          <div>
            <dt>{label(locale, "exit_quality.health")}</dt>
            <dd>
              {label(
                locale,
                `diagnostic.exit_health.state.${healthAssessment?.state ?? "unknown"}`,
              )}
              {" · "}
              {evidenceFreshnessLabel(
                locale,
                healthAssessment?.observed_at_unix_ms,
                health?.max_age_ms,
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "exit_quality.leak")}</dt>
            <dd>
              {label(
                locale,
                `diagnostic.leak_detection.state.${leakAssessment?.state ?? "insufficient_evidence"}`,
              )}
              {" · "}
              {evidenceFreshnessLabel(
                locale,
                leak?.generated_at_unix_ms,
                leak?.max_age_ms,
              )}
            </dd>
          </div>
        </dl>
      )}
      <div className="exit-governance-candidates">
        <h5>{label(locale, "exit_quality.peers")}</h5>
        {peers.length === 0 ? (
          <p className="empty-copy">{label(locale, "exit_quality.no_peers")}</p>
        ) : (
          peers.map(({ candidate, peer }) => (
            <div
              className={`exit-governance-candidate ${
                peer.online && peer.p2p_healthy ? "good" : "bad"
              }`}
              data-testid={`exit-quality-peer-${peer.peer_id}`}
              key={`${peer.network_name}:${peer.peer_id}`}
            >
              <div className="exit-governance-candidate-heading">
                <code>
                  {peer.network_name} / {peer.peer_id}
                </code>
                <span className={`status-pill ${peer.online ? "good" : "bad"}`}>
                  {label(
                    locale,
                    peer.online ? "status.peer.online" : "status.peer.offline",
                  )}
                </span>
              </div>
              <dl className="detail-list">
                <div>
                  <dt>{label(locale, "exit_quality.availability")}</dt>
                  <dd>
                    {label(
                      locale,
                      `member_directory.exit.state.${candidate.availability.state}`,
                    )}
                    {" · "}
                    {evidenceFreshnessLabel(
                      locale,
                      candidate.availability.observed_at_unix_ms,
                      90_000,
                    )}
                  </dd>
                </div>
                <div>
                  <dt>{label(locale, "exit_quality.p2p_health")}</dt>
                  <dd>
                    {label(
                      locale,
                      peer.p2p_healthy
                        ? "peer.health.healthy"
                        : "peer.health.unhealthy",
                    )}
                    {" · "}
                    {label(
                      locale,
                      peer.p2p_active
                        ? "peer.transport.p2p"
                        : "peer.transport.relay",
                    )}
                  </dd>
                </div>
                <div>
                  <dt>{label(locale, "exit_quality.latency")}</dt>
                  <dd data-rtt-us={peer.rtt_us ?? ""}>
                    {peer.rtt_us == null
                      ? label(locale, "common.not_available")
                      : tr(locale, "peer.rtt", {
                          value: (peer.rtt_us / 1000).toFixed(1),
                        })}
                  </dd>
                </div>
                <div>
                  <dt>{label(locale, "exit_quality.loss")}</dt>
                  <dd data-loss-rate={peer.loss_rate}>
                    {tr(locale, "peer.loss", {
                      value: (peer.loss_rate * 100).toFixed(1),
                    })}
                  </dd>
                </div>
              </dl>
            </div>
          ))
        )}
        <p className="empty-copy">
          {label(locale, "exit_quality.throughput_unavailable")}
        </p>
      </div>
    </section>
  );
}

function ExitActivityTimeline({
  snapshot,
  locale,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
}) {
  const sessionEvents = (snapshot.traffic_session?.events ?? []).map(
    (event) => ({
      id: `traffic-${event.occurred_at_unix_ms}-${event.kind}`,
      occurredAt: event.occurred_at_unix_ms,
      title: label(locale, `traffic.session.event.${event.kind}`),
      detail: [
        label(locale, `traffic.session.state.${event.state}`),
        event.reason_code,
        event.failure ? trafficFailureLabel(locale, event.failure) : null,
      ]
        .filter(Boolean)
        .join(" · "),
    }),
  );
  const exitActivityActions = new Set([
    "network.role.set",
    "node.local_exit.set",
    "routing.update",
    "membership.change",
    "policy.apply",
    "policy.rollback",
  ]);
  const auditEvents = orderedActivityEntries(snapshot.recent_activity ?? [])
    .filter((entry) => exitActivityActions.has(entry.action))
    .map((entry) => ({
      id: entry.audit_id,
      occurredAt: entry.occurred_at_unix_ms,
      title: activityTitle(entry, locale),
      detail: tr(locale, "overview.activity.detail", {
        outcome: label(locale, `activity.outcome.${entry.outcome}`),
        resource: entry.resource,
      }),
    }));
  const events = [...sessionEvents, ...auditEvents]
    .sort((left, right) => right.occurredAt - left.occurredAt)
    .slice(0, 12);
  return (
    <section
      className="surface-card"
      data-testid="exit-activity"
      aria-labelledby="exit-activity-title"
    >
      <div className="card-heading">
        <h3 id="exit-activity-title">{label(locale, "exit_activity.title")}</h3>
        <Activity size={17} />
      </div>
      {events.length === 0 ? (
        <p className="empty-copy">{label(locale, "exit_activity.empty")}</p>
      ) : (
        <div className="diagnostic-list">
          {events.map((event) => (
            <article className="diagnostic-row" key={event.id}>
              <div>
                <strong>{event.title}</strong>
                <p>{event.detail}</p>
              </div>
              <time>{formatTimestamp(locale, event.occurredAt)}</time>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

function relayHealthTone(status: RelayHealthStatus): string {
  if (status === "healthy") return "good";
  if (status === "degraded" || status === "quota_exhausted") return "warn";
  if (status === "unavailable") return "bad";
  return "neutral";
}

function relayMeasurementLabel(
  locale: Locale,
  state: RelayMeasurementState,
  value: number | null | undefined,
  suffix: string,
): string {
  const measurement = label(locale, `relay.measurement.${state}`);
  return value == null
    ? measurement
    : `${measurement}: ${formatInteger(locale, value)}${suffix}`;
}

function relayLimitValue(
  locale: Locale,
  value: number | null | undefined,
  unit: string,
): string {
  return value == null
    ? label(locale, "relay.limit.none")
    : `${formatInteger(locale, value)}${unit}`;
}

function relayLimitSourceLabel(
  locale: Locale,
  source: RelayLimitSource,
): string {
  return label(locale, `relay.limit_source.${source}`);
}

function relayIssueLabel(locale: Locale, issue: RelayHealthIssue): string {
  const key = `relay.issue.${issue}`;
  const localized = label(locale, key);
  return localized === key ? issue : localized;
}

function RelayLimits({
  locale,
  limits,
  sources,
}: {
  locale: Locale;
  limits: RelayLimitPolicy;
  sources: RelayLimitSource[];
}) {
  const values: Array<[string, string]> = [
    ["max_connections", relayLimitValue(locale, limits.max_connections, "")],
    [
      "max_concurrent_streams",
      relayLimitValue(locale, limits.max_concurrent_streams, ""),
    ],
    [
      "max_bandwidth_kbps",
      relayLimitValue(locale, limits.max_bandwidth_kbps, " kbps"),
    ],
    ["max_bytes", relayLimitValue(locale, limits.max_bytes, " B")],
    ["max_cpu_percent", relayLimitValue(locale, limits.max_cpu_percent, "%")],
    [
      "max_memory_bytes",
      relayLimitValue(locale, limits.max_memory_bytes, " B"),
    ],
    [
      "max_session_duration_secs",
      relayLimitValue(locale, limits.max_session_duration_secs, " s"),
    ],
    [
      "quota_reset_at_unix_ms",
      limits.quota_reset_at_unix_ms
        ? formatTimestamp(locale, limits.quota_reset_at_unix_ms)
        : label(locale, "relay.limit.none"),
    ],
  ];
  return (
    <section className="surface-card">
      <div className="card-heading">
        <h4>{label(locale, "gpui.section.relay_limits")}</h4>
      </div>
      <dl className="detail-list">
        {values.map(([field, value]) => (
          <div key={field}>
            <dt>{label(locale, `relay.limits.${field}`)}</dt>
            <dd>{value}</dd>
          </div>
        ))}
        <div>
          <dt>{label(locale, "relay.limits.sources")}</dt>
          <dd className="chip-list">
            {sources.length === 0
              ? label(locale, "relay.limit.none")
              : sources.map((source) => (
                  <span className="chip" key={source}>
                    {relayLimitSourceLabel(locale, source)}
                  </span>
                ))}
          </dd>
        </div>
      </dl>
    </section>
  );
}

function RelayHealthDetails({
  locale,
  networkName,
  health,
}: {
  locale: Locale;
  networkName: string;
  health: RelayHealthSnapshot;
}) {
  const usage = health.usage;
  return (
    <>
      <section
        className="surface-card"
        data-testid="relay-health"
        data-network={networkName}
        data-relay-health={health.status}
      >
        <div className="card-heading">
          <h3>{label(locale, "gpui.section.relay_health")}</h3>
          <span className={`status-pill ${relayHealthTone(health.status)}`}>
            {label(locale, `relay.health.${health.status}`)}
          </span>
        </div>
        <p className="muted-copy">{networkName}</p>
        <dl className="detail-list">
          <div>
            <dt>{label(locale, "relay.lifecycle")}</dt>
            <dd data-relay-lifecycle={health.lifecycle}>
              {label(locale, `relay.lifecycle.${health.lifecycle}`)}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.listener")}</dt>
            <dd data-listener-bound={health.listener_bound}>
              {label(
                locale,
                health.listener_bound
                  ? "relay.listener.bound"
                  : "relay.listener.unbound",
              )}
              {health.listen_addr ? ` · ${health.listen_addr}` : ""}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.reachability")}</dt>
            <dd data-network-reachability={health.network_reachability}>
              {label(
                locale,
                `relay.reachability.${health.network_reachability}`,
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.forwarding")}</dt>
            <dd data-forwarding-observed={health.forwarding_observed}>
              {label(
                locale,
                health.forwarding_observed
                  ? "relay.forwarding.observed"
                  : "relay.forwarding.not_observed",
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.authorization")}</dt>
            <dd data-authorization-valid={health.authorization_valid}>
              {label(
                locale,
                health.authorization_valid
                  ? "relay.authorization.valid"
                  : "relay.authorization.invalid",
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.quota")}</dt>
            <dd data-quota-limited={health.quota_limited}>
              {label(
                locale,
                health.quota_limited
                  ? "relay.quota.limited"
                  : "relay.quota.available",
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.observed_at")}</dt>
            <dd>{formatTimestamp(locale, health.observed_at_unix_ms)}</dd>
          </div>
          {health.reason_code ? (
            <div>
              <dt>{label(locale, "relay.reason_code_label")}</dt>
              <dd>
                <code>{health.reason_code}</code>
              </dd>
            </div>
          ) : null}
        </dl>
        {health.issues.length > 0 ? (
          <div className="state-notice warn" data-testid="relay-issues">
            <AlertTriangle size={17} aria-hidden="true" />
            <div>
              <strong>{label(locale, "gpui.section.relay_issues")}</strong>
              <ul className="chip-list">
                {health.issues.map((issue) => (
                  <li key={issue}>{relayIssueLabel(locale, issue)}</li>
                ))}
              </ul>
            </div>
          </div>
        ) : null}
      </section>
      <RelayLimits
        locale={locale}
        limits={health.limits}
        sources={health.limit_sources ?? []}
      />
      <section
        className="surface-card"
        data-testid="relay-usage"
        data-network={networkName}
      >
        <div className="card-heading">
          <h4>{label(locale, "gpui.section.relay_usage")}</h4>
        </div>
        <dl className="detail-list">
          <div>
            <dt>{label(locale, "relay.usage.active_connections")}</dt>
            <dd>{formatInteger(locale, usage.active_connections)}</dd>
          </div>
          <div>
            <dt>{label(locale, "relay.usage.active_streams")}</dt>
            <dd>{formatInteger(locale, usage.active_streams)}</dd>
          </div>
          <div>
            <dt>{label(locale, "relay.usage.active_sessions")}</dt>
            <dd>{formatInteger(locale, usage.active_sessions)}</dd>
          </div>
          <div>
            <dt>{label(locale, "relay.usage.forwarded")}</dt>
            <dd>
              {formatInteger(locale, usage.forwarded_packets)}
              {" · "}
              {formatBytes(locale, usage.forwarded_bytes)}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.usage.rejected")}</dt>
            <dd>
              {formatInteger(locale, usage.rejected_packets)}
              {" · "}
              {formatInteger(locale, usage.rejected_connections)}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.usage.cpu")}</dt>
            <dd data-cpu-measurement={usage.cpu_measurement}>
              {relayMeasurementLabel(
                locale,
                usage.cpu_measurement ?? "not_measured",
                usage.observed_cpu_percent,
                "%",
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.usage.memory")}</dt>
            <dd data-memory-measurement={usage.memory_measurement}>
              {relayMeasurementLabel(
                locale,
                usage.memory_measurement ?? "not_measured",
                usage.observed_memory_bytes,
                " B",
              )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.usage.last_forwarded")}</dt>
            <dd>
              {usage.last_forwarded_at_unix_ms
                ? formatTimestamp(locale, usage.last_forwarded_at_unix_ms)
                : label(locale, "common.not_available")}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.usage.last_failure")}</dt>
            <dd>
              {usage.last_forwarding_failure_at_unix_ms
                ? formatTimestamp(
                    locale,
                    usage.last_forwarding_failure_at_unix_ms,
                  )
                : label(locale, "common.not_available")}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "relay.usage.quota_window")}</dt>
            <dd>
              {usage.quota_started_at_unix_ms
                ? formatTimestamp(locale, usage.quota_started_at_unix_ms)
                : label(locale, "common.not_available")}
              {" – "}
              {usage.quota_reset_at_unix_ms
                ? formatTimestamp(locale, usage.quota_reset_at_unix_ms)
                : label(locale, "common.not_available")}
            </dd>
          </div>
        </dl>
      </section>
    </>
  );
}

function relayAuthorizationReasonLabel(
  locale: Locale,
  reason: EffectiveAccessReason,
): string {
  const key = `relay.authorization.reason.${reason}`;
  const localized = label(locale, key);
  return localized === key ? reason : localized;
}

function relayAuthorizationLayerLabel(
  locale: Locale,
  layer: EffectivePolicyLayer | null | undefined,
): string {
  if (!layer) return label(locale, "relay.authorization.layer.none");
  const key = `relay.authorization.layer.${layer}`;
  const localized = label(locale, key);
  return localized === key ? layer : localized;
}

function relayExistingSessionLabel(
  locale: Locale,
  policy: RelayExistingSessionPolicy,
): string {
  const key = `relay.authorization.existing.${policy}`;
  const localized = label(locale, key);
  return localized === key ? policy : localized;
}

function relayAuthorizationSourceDetail(
  locale: Locale,
  source: RelayAuthorizationSourceDiagnostic,
): string {
  return tr(locale, "relay.authorization.source_detail", {
    result: label(
      locale,
      source.allowed
        ? "relay.authorization.allowed"
        : "relay.authorization.denied",
    ),
    reason: relayAuthorizationReasonLabel(locale, source.reason),
    layer: relayAuthorizationLayerLabel(locale, source.layer),
    acl_revision: formatInteger(locale, source.network_acl_revision),
    local_revision: formatInteger(locale, source.local_policy_revision),
    reauth: label(
      locale,
      source.reauthentication_satisfied
        ? "relay.authorization.reauth.satisfied"
        : "relay.authorization.reauth.required",
    ),
  });
}

function RelayAuthorizationDecision({
  locale,
  decision,
}: {
  locale: Locale;
  decision: RelayAuthorizationDiagnostic;
}) {
  return (
    <li
      className="relay-authorization-decision"
      data-allowed={decision.allowed}
      data-consumer-allowed={decision.consumer?.allowed ?? "missing"}
      data-consumer-layer={decision.consumer?.layer ?? "none"}
      data-consumer-reauth={
        decision.consumer?.reauthentication_satisfied ?? "missing"
      }
      data-consumer-reason={decision.consumer?.reason ?? "missing"}
      data-node-id={decision.node_id}
      data-provider-allowed={decision.provider.allowed}
      data-provider-layer={decision.provider.layer ?? "none"}
      data-provider-reauth={decision.provider.reauthentication_satisfied}
      data-provider-reason={decision.provider.reason}
      data-testid="relay-authorization-decision"
    >
      <div className="relay-governance-event-heading">
        <strong>{decision.node_id}</strong>
        <span
          className={`status-pill ${decision.allowed ? "success" : "danger"}`}
        >
          {label(
            locale,
            decision.allowed
              ? "relay.authorization.allowed"
              : "relay.authorization.denied",
          )}
        </span>
      </div>
      <p>
        {tr(locale, "relay.authorization.decision_detail", {
          result: label(
            locale,
            decision.allowed
              ? "relay.authorization.allowed"
              : "relay.authorization.denied",
          ),
          final_reason: decision.final_reason
            ? relayAuthorizationReasonLabel(locale, decision.final_reason)
            : label(locale, "relay.authorization.reason.allowed"),
          provider: relayAuthorizationSourceDetail(locale, decision.provider),
          consumer: decision.consumer
            ? relayAuthorizationSourceDetail(locale, decision.consumer)
            : label(locale, "relay.authorization.consumer_missing"),
        })}
      </p>
    </li>
  );
}

function RelayAuthorizationDetails({
  locale,
  networkName,
  audit,
}: {
  locale: Locale;
  networkName: string;
  audit: RelayAuthorizationAuditSnapshot;
}) {
  return (
    <section
      className="surface-card"
      data-network={networkName}
      data-testid="relay-authorization"
    >
      <div className="card-heading">
        <h3>{label(locale, "gpui.section.relay_authorization")}</h3>
        <span className="status-pill neutral">
          {formatInteger(locale, audit.policy_revision)}
        </span>
      </div>
      <p className="muted-copy">
        {tr(locale, "relay.authorization.snapshot_detail", {
          network: audit.network_id,
          provider: audit.provider_node_id,
          revision: formatInteger(locale, audit.policy_revision),
          updated_at: formatTimestamp(locale, audit.policy_updated_at_unix_ms),
          existing_sessions: relayExistingSessionLabel(
            locale,
            audit.existing_session_policy,
          ),
        })}
      </p>
      {audit.truncated ? (
        <p
          className="state-notice warn"
          data-testid="relay-authorization-truncated"
        >
          {label(locale, "relay.authorization.truncated")}
        </p>
      ) : null}
      {audit.decisions.length === 0 ? (
        <p className="empty-copy">
          {label(locale, "gpui.empty.relay_authorization")}
        </p>
      ) : (
        <ol className="relay-governance-events">
          {audit.decisions.map((decision) => (
            <RelayAuthorizationDecision
              key={decision.node_id}
              locale={locale}
              decision={decision}
            />
          ))}
        </ol>
      )}
    </section>
  );
}

const RELAY_GOVERNANCE_RENDER_LIMIT = 50;

function relayGovernanceActionLabel(
  locale: Locale,
  action: RelayGovernanceAction,
): string {
  const key = `relay.governance.action.${action}`;
  const localized = label(locale, key);
  return localized === key ? action : localized;
}

function relayGovernanceEventDetail(
  locale: Locale,
  event: RelayGovernanceEvent,
): string {
  const fields = [
    event.node_id
      ? tr(locale, "relay.governance.event.node", { node_id: event.node_id })
      : null,
    tr(locale, "relay.governance.event.reason", {
      reason_code: event.reason_code,
    }),
    event.observed != null
      ? tr(locale, "relay.governance.event.observed", {
          observed: formatInteger(locale, event.observed),
        })
      : null,
    event.limit != null
      ? tr(locale, "relay.governance.event.limit", {
          limit: formatInteger(locale, event.limit),
        })
      : null,
    event.reset_at_unix_ms != null
      ? tr(locale, "relay.governance.event.reset", {
          reset_at: formatTimestamp(locale, event.reset_at_unix_ms),
        })
      : null,
    event.policy_revision != null
      ? tr(locale, "relay.governance.event.policy_revision", {
          previous:
            event.previous_policy_revision != null
              ? formatInteger(locale, event.previous_policy_revision)
              : label(locale, "common.not_available"),
          revision: formatInteger(locale, event.policy_revision),
        })
      : null,
  ].filter((field): field is string => field != null);
  return fields.join(" · ");
}

function RelayGovernanceDetails({
  locale,
  networkName,
  audit,
}: {
  locale: Locale;
  networkName: string;
  audit: RelayGovernanceAuditSnapshot;
}) {
  const [nodeFilter, setNodeFilter] = useState("");
  const normalizedNodeFilter = nodeFilter.trim();
  const filteredEvents = normalizedNodeFilter
    ? audit.events.filter((event) => event.node_id === normalizedNodeFilter)
    : audit.events;
  const visibleEvents = filteredEvents.slice(-RELAY_GOVERNANCE_RENDER_LIMIT);
  return (
    <section
      className="surface-card"
      data-testid="relay-governance"
      data-network={networkName}
    >
      <div className="card-heading">
        <h3>{label(locale, "gpui.section.relay_governance")}</h3>
        <span
          className="status-pill neutral"
          data-testid="relay-governance-count"
        >
          {formatInteger(locale, filteredEvents.length)}
        </span>
      </div>
      <p className="muted-copy">{label(locale, "relay.governance.hint")}</p>
      <div className="relay-governance-filter">
        <label>
          <span>{label(locale, "relay.governance.node_filter.label")}</span>
          <input
            type="search"
            value={nodeFilter}
            placeholder={label(
              locale,
              "relay.governance.node_filter.placeholder",
            )}
            onChange={(event) => setNodeFilter(event.currentTarget.value)}
            data-testid="relay-governance-node-filter"
          />
        </label>
        <button
          type="button"
          className="secondary-button"
          onClick={() => setNodeFilter("")}
          disabled={nodeFilter.length === 0}
          data-testid="relay-governance-clear-node-filter"
        >
          {label(locale, "relay.governance.node_filter.clear")}
        </button>
      </div>
      {normalizedNodeFilter ? (
        <p className="muted-copy" data-testid="relay-governance-filter-count">
          {tr(locale, "relay.governance.node_filter.matches", {
            node_id: normalizedNodeFilter,
            matched: formatInteger(locale, filteredEvents.length),
          })}
        </p>
      ) : null}
      {audit.dropped_events > 0 ? (
        <p className="state-notice warn" data-testid="relay-governance-dropped">
          {tr(locale, "relay.governance.dropped", {
            dropped: formatInteger(locale, audit.dropped_events),
          })}
        </p>
      ) : null}
      {filteredEvents.length > visibleEvents.length ? (
        <p className="muted-copy" data-testid="relay-governance-bounded">
          {tr(locale, "relay.governance.bounded", {
            shown: formatInteger(locale, visibleEvents.length),
            total: formatInteger(locale, filteredEvents.length),
          })}
        </p>
      ) : null}
      {visibleEvents.length === 0 ? (
        <p className="empty-copy" data-testid="relay-governance-filter-empty">
          {normalizedNodeFilter
            ? tr(locale, "relay.governance.node_filter.empty", {
                node_id: normalizedNodeFilter,
              })
            : label(locale, "relay.governance.empty")}
        </p>
      ) : (
        <ol className="relay-governance-events">
          {visibleEvents.map((event, index) => (
            <li
              className="relay-governance-event"
              data-action={event.action}
              data-node-id={event.node_id ?? ""}
              data-occurred-at={event.occurred_at_unix_ms}
              data-testid="relay-governance-event"
              key={`${event.occurred_at_unix_ms}-${event.action}-${index}`}
            >
              <div className="relay-governance-event-heading">
                <strong>
                  {relayGovernanceActionLabel(locale, event.action)}
                </strong>
                <time>
                  {formatTimestamp(locale, event.occurred_at_unix_ms)}
                </time>
              </div>
              <p>{relayGovernanceEventDetail(locale, event)}</p>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function optionalUnixMs(value: string): number | undefined {
  if (!value) return undefined;
  const parsed = new Date(value).getTime();
  return Number.isFinite(parsed) ? parsed : undefined;
}

function RelayDurableAuditDetails({
  locale,
  networkName,
  networkId,
  onExport,
}: {
  locale: Locale;
  networkName: string;
  networkId: string | null;
  onExport?: (
    request: RelayAuditExportRequest,
  ) => Promise<RelayAuditExportReceipt>;
}) {
  const [fromValue, setFromValue] = useState("");
  const [toValue, setToValue] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [pending, setPending] = useState(false);
  const [validationFailure, setValidationFailure] = useState("");
  const [exportFailure, setExportFailure] = useState("");
  const [receipt, setReceipt] = useState<RelayAuditExportReceipt | null>(null);
  const unavailableReason = !networkId
    ? label(locale, "relay.durable_audit.network_unresolved")
    : !onExport
      ? label(locale, "relay.durable_audit.unavailable")
      : "";

  function clearFeedback(): void {
    setValidationFailure("");
    setExportFailure("");
    setReceipt(null);
  }

  async function submitExport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!networkId || !onExport || !confirmed || pending) return;
    const fromUnixMs = optionalUnixMs(fromValue);
    const toUnixMs = optionalUnixMs(toValue);
    if ((fromValue && fromUnixMs == null) || (toValue && toUnixMs == null)) {
      setValidationFailure(label(locale, "relay.durable_audit.invalid_time"));
      return;
    }
    if (fromUnixMs != null && toUnixMs != null && fromUnixMs > toUnixMs) {
      setValidationFailure(label(locale, "relay.durable_audit.invalid_range"));
      return;
    }

    setPending(true);
    setValidationFailure("");
    setExportFailure("");
    setReceipt(null);
    try {
      const result = await onExport({
        network_id: networkId,
        ...(fromUnixMs != null ? { from_unix_ms: fromUnixMs } : {}),
        ...(toUnixMs != null ? { to_unix_ms: toUnixMs } : {}),
      });
      setReceipt(result);
      setConfirmed(false);
    } catch {
      setExportFailure(label(locale, "relay.durable_audit.failed"));
    } finally {
      setPending(false);
    }
  }

  return (
    <section
      className="surface-card"
      data-testid="relay-durable-audit"
      data-network={networkName}
      aria-busy={pending}
    >
      <div className="card-heading">
        <h3>{label(locale, "gpui.section.relay_durable_audit")}</h3>
        <span className="status-pill neutral">
          {label(locale, "relay.durable_audit.persistent")}
        </span>
      </div>
      <p className="muted-copy">{label(locale, "relay.durable_audit.hint")}</p>
      <p className="muted-copy" data-testid="relay-durable-audit-scope">
        {networkId
          ? tr(locale, "relay.durable_audit.scope", {
              network_id: networkId,
            })
          : unavailableReason}
      </p>
      <form onSubmit={(event) => void submitExport(event)}>
        <div className="form-grid cols-2">
          <label className="form-field">
            <span>{label(locale, "relay.durable_audit.from")}</span>
            <input
              type="datetime-local"
              value={fromValue}
              disabled={!networkId || !onExport || pending}
              onChange={(event) => {
                setFromValue(event.currentTarget.value);
                clearFeedback();
              }}
            />
          </label>
          <label className="form-field">
            <span>{label(locale, "relay.durable_audit.to")}</span>
            <input
              type="datetime-local"
              value={toValue}
              disabled={!networkId || !onExport || pending}
              onChange={(event) => {
                setToValue(event.currentTarget.value);
                clearFeedback();
              }}
            />
          </label>
        </div>
        <label className="check-field">
          <input
            type="checkbox"
            checked={confirmed}
            disabled={!networkId || !onExport || pending}
            onChange={(event) => {
              setConfirmed(event.currentTarget.checked);
              setValidationFailure("");
              setExportFailure("");
            }}
          />
          <span>{label(locale, "relay.durable_audit.confirm")}</span>
        </label>
        {validationFailure ? (
          <p className="form-error" role="alert">
            {validationFailure}
          </p>
        ) : null}
        {exportFailure ? (
          <p
            className="form-error"
            role="alert"
            data-testid="relay-durable-audit-error"
          >
            {exportFailure}
          </p>
        ) : null}
        <button
          className="primary-button"
          type="submit"
          disabled={!networkId || !onExport || !confirmed || pending}
          data-testid="relay-durable-audit-export"
        >
          {pending
            ? label(locale, "relay.durable_audit.exporting")
            : label(locale, "relay.durable_audit.export")}
        </button>
        {!networkId || !onExport ? (
          <p
            className="state-notice warn"
            data-testid="relay-durable-audit-unavailable"
          >
            {unavailableReason}
          </p>
        ) : null}
        {receipt ? (
          <div
            className="form-success"
            role="status"
            data-testid="relay-durable-audit-success"
          >
            {receipt.record_count === 0 ? (
              <p>{label(locale, "relay.durable_audit.empty_success")}</p>
            ) : (
              <p>
                {tr(locale, "relay.durable_audit.success", {
                  records: formatInteger(locale, receipt.record_count),
                })}
              </p>
            )}
            <code data-testid="relay-durable-audit-filename">
              {receipt.filename}
            </code>
          </div>
        ) : null}
      </form>
    </section>
  );
}

function RelayCapabilityDetails({
  snapshot,
  locale,
  onExportRelayAudit,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
  onExportRelayAudit?: (
    request: RelayAuditExportRequest,
  ) => Promise<RelayAuditExportReceipt>;
}) {
  const services = snapshot.embedded_services ?? [];
  if (services.length === 0) {
    return (
      <section className="surface-card" data-testid="relay-no-services">
        <p className="empty-copy">
          {label(locale, "gpui.empty.embedded_services")}
        </p>
      </section>
    );
  }
  return (
    <>
      {services.map((service) => (
        <div className="relay-service-stack" key={service.network_name}>
          {service.relay_health ? (
            <RelayHealthDetails
              locale={locale}
              networkName={service.network_name}
              health={service.relay_health}
            />
          ) : (
            <section
              className="surface-card"
              data-testid="relay-health-missing"
              data-network={service.network_name}
            >
              <div className="card-heading">
                <h3>{label(locale, "gpui.section.relay_health")}</h3>
                <span className="status-pill neutral">
                  {label(locale, "relay.health.unknown")}
                </span>
              </div>
              <p className="muted-copy">{service.network_name}</p>
              <p className="empty-copy">
                {label(locale, "relay.status.no_health")}
              </p>
            </section>
          )}
          {service.relay_authorization ? (
            <RelayAuthorizationDetails
              locale={locale}
              networkName={service.network_name}
              audit={service.relay_authorization}
            />
          ) : null}
          {service.relay_governance ? (
            <RelayDurableAuditDetails
              locale={locale}
              networkName={service.network_name}
              networkId={resolveNetworkMembershipId(
                snapshot.memberships,
                service.network_name,
              )}
              onExport={onExportRelayAudit}
            />
          ) : null}
          {service.relay_governance ? (
            <RelayGovernanceDetails
              locale={locale}
              networkName={service.network_name}
              audit={service.relay_governance}
            />
          ) : null}
        </div>
      ))}
    </>
  );
}

function CapabilityPage({
  snapshot,
  locale,
  kind,
  recentDiagnostics,
  onRequestAction,
  onExportRelayAudit,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
  kind: "exit" | "relay";
  recentDiagnostics: NodeDiagnosticsSnapshot | null;
  onRequestAction(actionId: string): void;
  onExportRelayAudit?: (
    request: RelayAuditExportRequest,
  ) => Promise<RelayAuditExportReceipt>;
}) {
  const capability = snapshot.capabilities?.capabilities.find(
    (item) => item.kind === kind,
  );
  const localExit = kind === "exit" ? snapshot.local_exit : undefined;
  const localExitStage = localExit?.stage ?? "disabled";
  const activeClients = localExit?.active_clients ?? 0;
  const totalClients = localExit?.total_clients ?? 0;
  return (
    <div className="page-stack">
      <section className="surface-card capability-feature">
        <div
          className={`feature-icon ${statusTone(capability?.state ?? "unknown")}`}
        >
          {kind === "exit" ? <DoorOpen size={26} /> : <RadioTower size={26} />}
        </div>
        <div>
          <span>{label(locale, `capability.${kind}`)}</span>
          <h2>{capability?.state ?? "unknown"}</h2>
        </div>
      </section>
      {kind === "exit" && localExit ? (
        <section
          className="surface-card"
          data-testid="local-exit-status"
          aria-labelledby="local-exit-status-title"
        >
          <div className="card-heading">
            <h3 id="local-exit-status-title">
              {label(locale, "gpui.section.local_exit_status")}
            </h3>
            <span className={`status-pill ${localExitTone(localExitStage)}`}>
              {label(locale, `gpui.local_exit.stage.${localExitStage}`)}
            </span>
          </div>
          <dl className="detail-list">
            <div>
              <dt>{label(locale, "gpui.local_exit.owner_intent")}</dt>
              <dd>
                {label(
                  locale,
                  localExit.owner_exit_enabled
                    ? "common.enabled"
                    : "common.disabled",
                )}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "gpui.local_exit.stage")}</dt>
              <dd>
                {label(locale, `gpui.local_exit.stage.${localExitStage}`)}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "gpui.local_exit.network_authorization")}</dt>
              <dd>
                {label(
                  locale,
                  localExit.network_allowed
                    ? "common.enabled"
                    : "common.disabled",
                )}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "gpui.local_exit.health")}</dt>
              <dd>
                {label(
                  locale,
                  localExit.healthy
                    ? "gpui.local_exit.healthy"
                    : "gpui.local_exit.unhealthy",
                )}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "gpui.local_exit.clients")}</dt>
              <dd
                data-active-clients={activeClients}
                data-total-clients={totalClients}
              >
                {tr(locale, "gpui.local_exit.clients_detail", {
                  active_clients: String(activeClients),
                  total_clients: String(totalClients),
                })}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "gpui.local_exit.last_transition")}</dt>
              <dd>
                {localExit.last_transition_at_unix_ms
                  ? formatTimestamp(
                      locale,
                      localExit.last_transition_at_unix_ms,
                    )
                  : label(locale, "common.not_available")}
              </dd>
            </div>
          </dl>
          {localExit.problem ? (
            <div
              className="state-notice danger"
              data-testid="local-exit-problem"
              role="alert"
            >
              <AlertTriangle size={17} aria-hidden="true" />
              <div>
                <strong>{label(locale, "gpui.local_exit.problem")}</strong>
                <p>{localExit.problem.message}</p>
                <small>
                  <code>{localExit.problem.code}</code>
                  {" · "}
                  <code>{localExit.problem.message_key}</code>
                  {" · "}
                  {label(
                    locale,
                    localExit.problem.retryable
                      ? "common.enabled"
                      : "common.disabled",
                  )}
                </small>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}
      {kind === "exit" ? (
        <>
          <ExitConnectionSummary snapshot={snapshot} locale={locale} />
          <ExitQualityCard
            snapshot={snapshot}
            locale={locale}
            diagnostics={recentDiagnostics}
            onRequestAction={onRequestAction}
          />
          <ExitGovernanceCard snapshot={snapshot} locale={locale} />
          <ExitActivityTimeline snapshot={snapshot} locale={locale} />
        </>
      ) : null}
      {kind === "exit" && snapshot.exit_node_capabilities ? (
        <section className="surface-card">
          <div className="card-heading">
            <h3>Platform</h3>
            <span>{snapshot.exit_node_capabilities.platform}</span>
          </div>
          <div className="capability-grid">
            {[
              [
                "IPv4 forwarding",
                snapshot.exit_node_capabilities.ipv4_forwarding,
              ],
              [
                "IPv6 forwarding",
                snapshot.exit_node_capabilities.ipv6_forwarding,
              ],
              ["NAT", snapshot.exit_node_capabilities.nat],
              ["Cleanup", snapshot.exit_node_capabilities.cleanup],
            ].map(([name, enabled]) => (
              <div
                className={`capability ${enabled ? "good" : "bad"}`}
                key={String(name)}
              >
                <span className="capability-dot" />
                <div>
                  <strong>{name}</strong>
                  <span>{enabled ? "available" : "unavailable"}</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : null}
      {kind === "relay" ? (
        <section className="surface-card">
          <div className="card-heading">
            <h3>{label(locale, "field.enabled")}</h3>
            <RadioTower size={17} />
          </div>
          <p className="muted-copy">
            {capability?.state === "enabled"
              ? "Relay capability is active."
              : "Relay capability is not active."}
          </p>
        </section>
      ) : null}
      {kind === "relay" ? (
        <RelayCapabilityDetails
          snapshot={snapshot}
          locale={locale}
          onExportRelayAudit={onExportRelayAudit}
        />
      ) : null}
    </div>
  );
}

function Logs({
  snapshot,
  locale,
}: Omit<
  PageContentProps,
  "page" | "selectedNetwork" | "onSelectNetwork" | "onNavigate"
>) {
  const parentRef = useRef<HTMLDivElement>(null);
  // TanStack Virtual uses the same intentional unstable-callback API as Table.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: snapshot.logs.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 44,
    overscan: 10,
  });
  if (snapshot.logs.length === 0) return empty(label(locale, "common.no_data"));
  return (
    <div className="log-viewport" ref={parentRef}>
      <div
        className="log-virtual"
        style={{ height: `${virtualizer.getTotalSize()}px` }}
      >
        {virtualizer.getVirtualItems().map((row) => {
          const entry = snapshot.logs[row.index] as NodeLogEntry;
          return (
            <div
              className="log-row"
              key={row.key}
              style={{ transform: `translateY(${row.start}px)` }}
            >
              <span className={`log-level ${entry.level}`}>{entry.level}</span>
              <time>{formatTimestamp(locale, entry.unix_ms)}</time>
              <code>{entry.target}</code>
              <p>{entry.message}</p>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function Identity({
  snapshot,
  locale,
  onNavigate,
}: Omit<
  PageContentProps,
  "page" | "selectedNetwork" | "onSelectNetwork" | "onNavigate"
> & { onNavigate(pageId: string): void }) {
  const identity = snapshot.identity;
  return (
    <div className="page-content-stack">
      {identity ? (
        <section className="surface-card identity-card">
          <div className="identity-avatar">
            <KeyRound size={28} />
          </div>
          <div className="identity-copy">
            <span>{label(locale, "nav.identity")}</span>
            <h2>{identity.display_name || label(locale, "common.unknown")}</h2>
            <dl className="detail-list">
              <div>
                <dt>{label(locale, "identity.row.node_id")}</dt>
                <dd>
                  <code>{identity.node_id}</code>
                </dd>
              </div>
              <div>
                <dt>{label(locale, "identity.row.fingerprint")}</dt>
                <dd>
                  <code>{identity.public_key_fingerprint}</code>
                </dd>
              </div>
              <div>
                <dt>{label(locale, "identity.row.created_at")}</dt>
                <dd>
                  {identity.created_at_unix_ms != null
                    ? formatTimestamp(locale, identity.created_at_unix_ms)
                    : label(locale, "common.not_available")}
                </dd>
              </div>
            </dl>
          </div>
        </section>
      ) : (
        empty(label(locale, "common.no_data"))
      )}
      <section className="surface-card identity-guidance-card">
        <div className="card-heading">
          <h3>{label(locale, "identity.rotation.title")}</h3>
          <AlertTriangle size={17} />
        </div>
        <p className="muted-copy">
          {label(locale, "identity.rotation.impact")}
        </p>
      </section>
      <section className="surface-card identity-guidance-card">
        <div className="card-heading">
          <h3>{label(locale, "identity.security.title")}</h3>
          <ShieldCheck size={17} />
        </div>
        <p className="muted-copy">
          {label(locale, "identity.security.detail")}
        </p>
        <button
          className="secondary-button"
          type="button"
          onClick={() => onNavigate("settings")}
        >
          {label(locale, "identity.security.settings_button")}
        </button>
      </section>
    </div>
  );
}

function SettingsSection({
  group,
  title,
  icon: Icon,
  children,
}: {
  group: string;
  title: string;
  icon: LucideIcon;
  children: ReactNode;
}) {
  return (
    <section
      className="surface-card settings-section"
      data-settings-group={group}
    >
      <div className="card-heading">
        <h3>{title}</h3>
        <Icon size={17} />
      </div>
      {children}
    </section>
  );
}

function OwnerPasswordSettings({ locale, configured }: { locale: Locale; configured: boolean }) {
  const queryClient = useQueryClient();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [pending, setPending] = useState(false);
  const [feedback, setFeedback] = useState<{ key: string; error: boolean } | null>(null);

  async function changePassword(clear: boolean) {
    if (pending) return;
    if (!clear && next !== confirmation) {
      setFeedback({ key: "owner_auth.password.mismatch", error: true });
      return;
    }
    if (configured && !current) {
      setFeedback({ key: "owner_auth.password.current_required", error: true });
      return;
    }
    setPending(true);
    setFeedback(null);
    try {
      const session = await updateOwnerPassword(current, clear ? "" : next);
      queryClient.setQueryData(SESSION_QUERY_KEY, session);
      setFeedback({ key: clear ? "owner_auth.password.cleared" : "owner_auth.password.saved", error: false });
      setNext("");
      setConfirmation("");
    } catch (error) {
      setFeedback({ key: ownerPasswordErrorKey(error), error: true });
      void queryClient.invalidateQueries({ queryKey: SESSION_QUERY_KEY });
    } finally {
      setCurrent("");
      setPending(false);
    }
  }

  return (
    <form className="owner-password-form" onSubmit={(event) => { event.preventDefault(); void changePassword(false); }}>
      <h4>{label(locale, "owner_auth.password.label")}</h4>
      <p>{label(locale, configured ? "owner_auth.password.configured" : "owner_auth.password.unconfigured")}</p>
      {configured && (
        <label className="form-field">
          <span>{label(locale, "owner_auth.password.current")}</span>
          <input type="password" autoComplete="current-password" value={current} required
            onChange={(event) => setCurrent(event.target.value)} />
        </label>
      )}
      <label className="form-field">
        <span>{label(locale, "owner_auth.password.new")}</span>
        <input type="password" autoComplete="new-password" value={next} required
          onChange={(event) => setNext(event.target.value)} />
      </label>
      <label className="form-field">
        <span>{label(locale, "owner_auth.password.repeat")}</span>
        <input type="password" autoComplete="new-password" value={confirmation} required
          onChange={(event) => setConfirmation(event.target.value)} />
      </label>
      {feedback && (
        <p className={feedback.error ? "form-error" : undefined} role={feedback.error ? "alert" : "status"}>
          {label(locale, feedback.key)}
        </p>
      )}
      <div className="dialog-actions">
        {configured && (
          <button className="secondary-button" type="button" disabled={pending} onClick={() => void changePassword(true)}>
            <KeyRound size={16} /> {label(locale, "owner_auth.password.clear")}
          </button>
        )}
        <button className="primary-button" type="submit" disabled={pending}>
          <Check size={16} /> {label(locale, configured ? "owner_auth.password.change" : "owner_auth.password.set")}
        </button>
      </div>
    </form>
  );
}

function Settings({
  snapshot,
  locale,
  selectedNetwork,
  ownerPasswordConfigured,
  manifestActions = [],
}: Omit<PageContentProps, "page" | "onSelectNetwork" | "onNavigate">) {
  const security = projectSecurityState(
    snapshot,
    locale,
    manifestActions,
    selectedNetwork,
  );
  const capabilities = snapshot.capabilities?.capabilities ?? [];
  const embeddedServices = snapshot.embedded_services ?? [];
  const fileCapability = snapshot.file_capability;
  const fileState =
    fileCapability?.state ??
    capabilities.find((capability) => capability.kind === "file")?.state ??
    "unknown";
  const unsupportedCapabilities = capabilities
    .filter((capability) => capability.state === "unsupported")
    .map((capability) => label(locale, `capability.${capability.kind}`));
  const unsupportedReasons = (
    snapshot.exit_node_capabilities?.unsupported_reasons ?? []
  ).map((reason) => label(locale, `exit_node.unsupported_reason.${reason}`));
  const platformLimitations =
    unsupportedCapabilities.length === 0 && unsupportedReasons.length === 0
      ? label(locale, "settings.platform_limitations.none")
      : [
          tr(locale, "settings.platform_limitations.detail", {
            capabilities:
              unsupportedCapabilities.join(
                label(locale, "common.list_separator"),
              ) || label(locale, "capability.exit"),
          }),
          unsupportedReasons.length
            ? tr(locale, "settings.platform_limitations.reasons", {
                reasons: unsupportedReasons.join(
                  label(locale, "common.list_separator"),
                ),
              })
            : "",
        ]
          .filter(Boolean)
          .join(label(locale, "common.list_separator"));
  const discoveryRoles = snapshot.networks
    .filter((network) => network.roles.includes("discovery"))
    .map(
      (network) =>
        `${network.name} · ${label(locale, `status.network.${network.status}`)}`,
    )
    .join(label(locale, "common.list_separator"));
  const advancedGroups = advancedSettingsGroups(snapshot, locale);
  const advancedIcons: Record<string, LucideIcon> = {
    "network-listeners": Network,
    "dns-privacy": Globe2,
    "transport-limits": Gauge,
    "web-security": ShieldCheck,
    "observability-maintenance": Activity,
  };

  return (
    <div className="settings-content">
      <div className="settings-grid">
        <SettingsSection
          group="owner-security"
          title={label(locale, "settings.section.owner_security")}
          icon={ShieldCheck}
        >
          <dl className="detail-list security-facts">
            {security.facts.map((fact) => (
              <div
                key={fact.id}
                data-security-fact={fact.id}
                data-tone={fact.tone ?? "neutral"}
              >
                <dt>{fact.label}</dt>
                <dd>
                  <span>{fact.value}</span>
                  {fact.detail ? (
                    <small className="security-fact-detail">
                      {fact.detail}
                    </small>
                  ) : null}
                </dd>
              </div>
            ))}
          </dl>
          {ownerPasswordConfigured !== undefined && (
            <OwnerPasswordSettings locale={locale} configured={ownerPasswordConfigured} />
          )}
        </SettingsSection>

        <SettingsSection
          group="remote-access"
          title={label(locale, "settings.section.remote_access")}
          icon={Globe2}
        >
          <dl className="detail-list">
            <div>
              <dt>{label(locale, "settings.row.effective_ui")}</dt>
              <dd>
                {snapshot.ui_mode
                  ? label(
                      locale,
                      `choice.ui_mode.${snapshot.ui_mode.effective}`,
                    )
                  : label(locale, "common.unknown")}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.display_environment")}</dt>
              <dd>
                {snapshot.ui_mode
                  ? label(
                      locale,
                      `choice.display_environment.${snapshot.ui_mode.display}`,
                    )
                  : label(locale, "common.unknown")}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.webui_configuration")}</dt>
              <dd>{label(locale, "settings.value.not_exposed")}</dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.session_security")}</dt>
              <dd>{label(locale, "settings.value.not_exposed")}</dd>
            </div>
          </dl>
        </SettingsSection>

        <SettingsSection
          group="services-updates"
          title={label(locale, "settings.section.services_updates")}
          icon={Server}
        >
          <dl className="detail-list">
            {capabilities.length ? (
              capabilities.map((capability) => (
                <div key={capability.kind}>
                  <dt>{label(locale, `capability.${capability.kind}`)}</dt>
                  <dd>
                    {label(locale, `status.capability.${capability.state}`)}
                  </dd>
                </div>
              ))
            ) : (
              <div>
                <dt>{label(locale, "settings.row.capabilities")}</dt>
                <dd>{label(locale, "common.unknown")}</dd>
              </div>
            )}
            {embeddedServices.length ? (
              embeddedServices.map((service) => (
                <div key={service.network_name}>
                  <dt>{service.network_name}</dt>
                  <dd>
                    {tr(locale, "gpui.embedded_service_detail", {
                      status: label(locale, `status.service.${service.status}`),
                      signal:
                        service.signaling_addr ??
                        label(locale, "common.not_available"),
                      relay:
                        service.relay_addr ??
                        label(locale, "common.not_available"),
                    })}
                  </dd>
                </div>
              ))
            ) : (
              <div>
                <dt>{label(locale, "settings.row.embedded_services")}</dt>
                <dd>{label(locale, "common.none")}</dd>
              </div>
            )}
            <div>
              <dt>{label(locale, "settings.row.update_configuration")}</dt>
              <dd>{label(locale, "settings.updates.detail")}</dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.platform_limitations")}</dt>
              <dd>{platformLimitations}</dd>
            </div>
          </dl>
        </SettingsSection>

        <SettingsSection
          group="file-share"
          title={label(locale, "settings.section.file_share")}
          icon={Boxes}
        >
          <dl className="detail-list" data-testid="file-capability-status">
            <div>
              <dt>{label(locale, "settings.row.file_state")}</dt>
              <dd data-file-state={fileState}>
                {label(locale, `status.capability.${fileState}`)}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.file_network")}</dt>
              <dd data-file-network={fileCapability?.network_id ?? ""}>
                {fileCapability?.network_id ??
                  label(locale, "settings.file.not_configured")}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.file_revision")}</dt>
              <dd
                data-file-share-revision={fileCapability?.share_revision ?? ""}
                data-file-access-epoch={fileCapability?.access_epoch ?? ""}
              >
                {fileCapability?.share_revision !== null &&
                fileCapability?.share_revision !== undefined
                  ? tr(locale, "settings.file.revision_detail", {
                      share: String(fileCapability.share_revision),
                      epoch:
                        fileCapability.access_epoch === null ||
                        fileCapability.access_epoch === undefined
                          ? label(locale, "common.not_available")
                          : String(fileCapability.access_epoch),
                    })
                  : label(locale, "settings.file.not_configured")}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.file_available")}</dt>
              <dd
                data-file-available-bytes={
                  fileCapability?.available_bytes ?? ""
                }
              >
                {fileCapability?.available_bytes !== null &&
                fileCapability?.available_bytes !== undefined
                  ? formatBytes(locale, fileCapability.available_bytes)
                  : label(locale, "common.not_available")}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.file_active_transfers")}</dt>
              <dd
                data-file-active-transfers={
                  fileCapability?.active_transfers ?? ""
                }
              >
                {fileCapability
                  ? formatInteger(locale, fileCapability.active_transfers ?? 0)
                  : label(locale, "common.unknown")}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.file_error")}</dt>
              <dd data-file-root-error={fileCapability?.root_error ?? ""}>
                {fileCapability?.root_error ??
                  label(locale, "settings.file.no_root_error")}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.file_scope")}</dt>
              <dd>{label(locale, "settings.file.owner_only_detail")}</dd>
            </div>
          </dl>
        </SettingsSection>

        <SettingsSection
          group="discovery-index"
          title={label(locale, "settings.section.discovery_index")}
          icon={Wifi}
        >
          <dl className="detail-list">
            <div>
              <dt>{label(locale, "settings.row.discovery_roles")}</dt>
              <dd>
                {discoveryRoles ||
                  label(locale, "settings.discovery_roles.none")}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.discovery_index")}</dt>
              <dd>{label(locale, "settings.discovery_index.detail")}</dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.custom_discovery_index")}</dt>
              <dd>{label(locale, "settings.custom_index.detail")}</dd>
            </div>
          </dl>
        </SettingsSection>

        <SettingsSection
          group="data-recovery"
          title={label(locale, "settings.section.data_recovery")}
          icon={Database}
        >
          <dl className="detail-list">
            <div>
              <dt>{label(locale, "settings.row.snapshot_revision")}</dt>
              <dd>{snapshot.revision}</dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.configured_networks")}</dt>
              <dd>{snapshot.configuration?.networks.length ?? 0}</dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.recent_activity")}</dt>
              <dd>{snapshot.recent_activity?.length ?? 0}</dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.backup_restore")}</dt>
              <dd>{label(locale, "settings.backup.detail")}</dd>
            </div>
            <div>
              <dt>{label(locale, "settings.row.write_mode")}</dt>
              <dd>
                {label(locale, "settings.value.read_only")} ·{" "}
                {label(locale, "settings.read_only.detail")}
              </dd>
            </div>
          </dl>
        </SettingsSection>
      </div>

      <section
        className="advanced-settings"
        aria-labelledby="advanced-settings-title"
      >
        <div className="advanced-settings-heading">
          <div>
            <h2 id="advanced-settings-title">
              {label(locale, "settings.advanced.title")}
            </h2>
            <p>{label(locale, "settings.advanced.description")}</p>
          </div>
          <SlidersHorizontal size={20} />
        </div>
        <div className="settings-grid advanced-settings-grid">
          {advancedGroups.map((group) => {
            const Icon = advancedIcons[group.id] ?? SlidersHorizontal;
            return (
              <SettingsSection
                key={group.id}
                group={group.id}
                title={group.title}
                icon={Icon}
              >
                <dl className="detail-list advanced-detail-list">
                  {group.rows.map((setting) => (
                    <div
                      key={setting.id}
                      data-advanced-setting-id={setting.id}
                      data-search-keywords={setting.keywords}
                    >
                      <dt>{setting.title}</dt>
                      <dd>
                        <span
                          className={`settings-state ${setting.state}`}
                          data-setting-state={setting.state}
                        >
                          {label(
                            locale,
                            `settings.advanced.state.${setting.state}`,
                          )}
                        </span>
                        <span>{setting.detail}</span>
                      </dd>
                    </div>
                  ))}
                </dl>
              </SettingsSection>
            );
          })}
        </div>
      </section>
    </div>
  );
}

const PAGE_ICONS: Record<string, LucideIcon> = {
  overview: Gauge,
  networks: Network,
  peers: Waypoints,
  node_runtime: Server,
  topology: Globe2,
  traffic: Activity,
  activity: Activity,
  routing: Database,
  exit_node: DoorOpen,
  relay: RadioTower,
  logs: Boxes,
  files: FolderOpen,
  identity: KeyRound,
  settings: Cpu,
};

export function PageContent(props: PageContentProps) {
  const { page, snapshot, locale, selectedNetwork } = props;
  let content: JSX.Element;
  switch (page.id) {
    case "overview":
      content = <Overview {...props} />;
      break;
    case "networks":
      content = <Networks {...props} />;
      break;
    case "peers":
      content = <Peers {...props} />;
      break;
    case "node_runtime":
      content = <NodeRuntime {...props} />;
      break;
    case "topology":
      content = (
        <TopologyPage
          topology={snapshot.topology ?? null}
          locale={locale}
          presentationSignals={props.topologySignals}
          preferredNetworkId={resolveNetworkMembershipId(
            snapshot.memberships,
            selectedNetwork,
          )}
          actions={(props.manifestActions ?? []).filter((action) =>
            TOPOLOGY_ACTION_IDS.has(action.id),
          )}
          onSubmitAction={props.onSubmitAction}
          headingActions={props.headingActions}
        />
      );
      break;
    case "traffic":
      content = <Traffic {...props} />;
      break;
    case "activity":
      content = <ActivityPage {...props} />;
      break;
    case "routing":
      content = <Routing {...props} />;
      break;
    case "exit_node":
      content = (
        <CapabilityPage
          snapshot={snapshot}
          locale={locale}
          kind="exit"
          recentDiagnostics={props.recentDiagnostics}
          onRequestAction={props.onRequestAction}
        />
      );
      break;
    case "relay":
      content = (
        <CapabilityPage
          snapshot={snapshot}
          locale={locale}
          kind="relay"
          recentDiagnostics={props.recentDiagnostics}
          onRequestAction={props.onRequestAction}
          onExportRelayAudit={props.onExportRelayAudit}
        />
      );
      break;
    case "logs":
      content = <Logs {...props} />;
      break;
    case "files":
      content = (
        <FilesPage
          snapshot={snapshot}
          locale={locale}
          selectedNetwork={selectedNetwork}
        />
      );
      break;
    case "identity":
      content = <Identity {...props} />;
      break;
    case "settings":
      content = <Settings {...props} />;
      break;
    default:
      content = empty(label(locale, "common.unknown_page"));
  }
  const Icon = PAGE_ICONS[page.id] ?? CircleDot;
  if (page.id === "topology") {
    return (
      <section
        className="page-content page-content-topology"
        aria-labelledby="page-title"
      >
        {content}
        {props.footer}
      </section>
    );
  }
  return (
    <section className="page-content" aria-labelledby="page-title">
      <header className="page-heading">
        <div className="page-heading-copy">
          <div className="page-heading-icon">
            <Icon size={20} />
          </div>
          <div>
            <h1 id="page-title">{label(locale, page.title_key)}</h1>
          </div>
        </div>
        {props.headingActions ? (
          <div className="page-heading-actions">{props.headingActions}</div>
        ) : null}
      </header>
      {props.pageStatus}
      {content}
      {props.footer}
    </section>
  );
}

function formatBytes(locale: Locale, value: number): string {
  try {
    return window.FuckIPV6I18n?.formatBytes(locale, value) ?? `${value} B`;
  } catch {
    return `${value} B`;
  }
}

function formatInteger(locale: Locale, value: number): string {
  try {
    return window.FuckIPV6I18n?.formatInteger(locale, value) ?? String(value);
  } catch {
    return String(value);
  }
}

function formatDuration(locale: Locale, seconds: number): string {
  try {
    return (
      window.FuckIPV6I18n?.formatDuration(locale, seconds) ?? `${seconds}s`
    );
  } catch {
    return `${seconds}s`;
  }
}

function formatTimestamp(locale: Locale, unixMs: number): string {
  try {
    return (
      window.FuckIPV6I18n?.formatTimestamp(locale, unixMs) ??
      new Date(unixMs).toISOString()
    );
  } catch {
    return new Date(unixMs).toISOString();
  }
}
