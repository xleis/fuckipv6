import { setAppearance, useAppearance, type Appearance } from "../appearance";
import { Select } from "./select";
import { CountryFlag, regionDisplay } from "./country-flag";
import "../proxy-page.css";
import {
  clearBackground,
  setBackgroundImage,
  updateBackgroundSettings,
  useBackground,
  type BackgroundFit,
} from "../background";
import { setFontScale, useFontScale, type FontScale } from "../appearance";
import { DhcpDnsPage } from "./dhcp-dns-page";
import { NetworkTopologyFlow } from "./network-topology-flow";
import { MessagePage } from "./message-page";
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
  ArrowLeft,
  ArrowUp,
  ArrowUpFromLine,
  Check,
  CheckCircle2,
  CircleDot,
  Compass,
  ChevronRight,
  DoorOpen,
  FileText,
  Folder,
  FolderOpen,
  Globe2,
  HardDrive,
  Home,
  Image as ImageIcon,
  KeyRound,
  Network,
  Pencil,
  Plus,
  Power,
  RadioTower,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Upload,
  Settings as SettingsIcon,
  UserPlus,
  Users,
  Wifi,
  WifiOff,
  Waypoints,
  X,
  type LucideIcon,
} from "lucide-react";
import * as Dialog from "@radix-ui/react-dialog";
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type JSX,
  type ReactNode,
} from "react";
import type {
  ActivityEntry,
  EffectiveAccessReason,
  EffectivePolicyLayer,
  ExitSelectionSource,
  NodeDiagnosticsSnapshot,
  NodeExitSelectionSnapshot,
  NodeLogEntry,
  NodePeerSnapshot,
  LocalExitCapabilityStage,
  NodeRoutingMode,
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
import {
  activityActionFallback,
  activitySummaryLabel,
} from "../activity-localization";
import type {
  RelayAuditExportReceipt,
  RelayAuditExportRequest,
} from "../api/owner-audit";
import {
  ownerPasswordErrorKey,
  SESSION_QUERY_KEY,
  updateOwnerPassword,
  type LanguagePreference,
} from "../api/session";
import {
  blockReasonText,
  coordinatorGovernanceFreezeReason,
  executionBlockReason,
  i18n,
  label,
  outcomeSummary,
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
import {
  networkActionVisible,
  networkContext,
  networkInventory,
} from "../network-workspace";
import { pageStateDefinition, type PageStateKind } from "../state-matrix";
import type { TopologyActionSubmit } from "../topology-actions";
import type { TopologyPresentationSignals } from "../topology-presentation";
import { nodeAvatarEmoji, nodeAvatarImage } from "../node-avatar";
import { AvatarUpload } from "./avatar-upload";
import { apiRequest } from "../api/client";
import { FilesPage } from "./files-page";
import { DateRangeFields } from "./form-options";
import { OverviewMetrics, latencyTone } from "./overview-metrics";
import {
  connectionTotals,
  isMeasuringNetwork,
  observedPaths,
  useOverviewTelemetry,
} from "../overview-telemetry";
import { TrafficGraph } from "./overview-metrics";
import { TrafficAnalyticsPanel } from "./traffic-analytics";

export type PageContentProps = {
  availablePages: ReadonlySet<string>;
  checkingMessages: boolean;
  ownerPasswordConfigured?: boolean;
  languageSettings?: {
    preference: LanguagePreference;
    pending: boolean;
    failed: boolean;
    onChange(preference: LanguagePreference): void;
  };
  onLogout?(): void;
  logoutPending?: boolean;
  logoutFailed?: boolean;
  isActionPending?(action: NodeUiAction, values?: ActionValues): boolean;
  interactionBlocked?: PageStateKind | null;
  page: NodeUiPage;
  snapshot: NodeSnapshot;
  locale: Locale;
  selectedNetwork: string;
  recentDiagnostics: NodeDiagnosticsSnapshot | null;
  headingActions?: ReactNode;
  pageStatus?: ReactNode;
  footer?: ReactNode;
  dnsConfiguration?: ReactNode;
  requestedAction?: {
    requestId?: number;
    actionId: string;
    values?: ActionValues;
  } | null;
  onSelectNetwork(name: string): void;
  onNavigate(pageId: string, networkName?: string): void;
  onRequestAction(actionId: string, initialValues?: ActionValues): void;
  lastSnapshotReceivedAt?: number | null;
  manifestActions?: NodeUiAction[];
  onSubmitAction?: TopologyActionSubmit;
  overviewSampledAt?: number | null;
  overviewUnavailable?: boolean;
  canManageExit?: boolean;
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
  return localized === key
    ? label(locale, "exit_governance.reason_unspecified")
    : localized;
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

function MembershipExitConsent({
  membership,
  snapshot,
  locale,
  manifestActions,
  onSubmitAction,
  isActionPending,
  interactionBlocked,
}: Pick<
  PageContentProps,
  | "snapshot"
  | "locale"
  | "manifestActions"
  | "onSubmitAction"
  | "isActionPending"
  | "interactionBlocked"
> & {
  membership: NonNullable<NodeSnapshot["memberships"]>[number];
}) {
  const [failure, setFailure] = useState("");
  const action = manifestActions?.find(
    ({ id }) => id === "acknowledge_membership_policy",
  );
  const currentHash = membership.current_terms_hash;
  if (
    !membership.policy_confirmation_required ||
    membership.current_terms?.exit_contribution_scope !== "all_members" ||
    !action ||
    !currentHash ||
    !onSubmitAction
  )
    return null;

  const blocked = executionBlockReason(
    action,
    snapshot,
    membership.network_name,
  );
  const pending = isActionPending?.(action, {
    network_id: membership.network_id,
  });
  const disabled = Boolean(blocked || pending || interactionBlocked);
  const submit = onSubmitAction;

  return (
    <article className="membership-policy-card">
      <strong>{membership.network_name}</strong>
      <p>{label(locale, "membership.policy.exit_required")}</p>
      {failure ? (
        <p className="form-error" role="alert">
          {failure}
        </p>
      ) : null}
      <button
        className="primary-button"
        type="button"
        disabled={disabled}
        title={blockReasonText(blocked, locale) || undefined}
        onClick={async () => {
          setFailure("");
          try {
            const result = await submit(
              action,
              {
                network_id: membership.network_id,
                expected_terms_hash: currentHash,
                acknowledged_at_unix_ms: String(Date.now()),
                exit_contribution_acknowledged: "true",
              },
              () => {},
            );
            if (result.outcome?.status === "rejected") {
              setFailure(problemTextWithRecovery(result.outcome.data, locale));
            }
          } catch {
            setFailure(label(locale, "common.operation_failed_generic"));
          }
        }}
      >
        {label(
          locale,
          pending
            ? "common.operation_in_progress"
            : "membership.policy.accept_exit",
        )}
      </button>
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

  if (snapshot.last_error) {
    add("last_error", problemTextWithRecovery(snapshot.last_error, locale));
  }

  for (const network of snapshot.lifecycle.failed_networks) {
    add(
      `network:${network}`,
      tr(locale, "overview.issue.network", {
        network,
        status: label(locale, "status.network.failed"),
      }),
    );
  }

  for (const state of ["failed", "degraded"] as const) {
    for (const network of snapshot.networks) {
      if (network.status !== state) continue;
      add(
        `network:${network.name}`,
        tr(locale, "overview.issue.network", {
          network: network.name,
          status: label(locale, `status.network.${state}`),
        }),
      );
    }
    if (state === "failed") {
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
    }
  }

  return issues.slice(0, 3).map((issue) => issue.text);
}

function activityTitle(entry: ActivityEntry, locale: Locale): string {
  return activityActionLabel(
    OVERVIEW_ACTIVITY_ACTIONS.has(entry.action) || entry.action === "node.command"
      ? entry
      : { ...entry, action: "node.command" },
    locale,
  );
}

const OVERVIEW_SHORTCUTS = [
  ["create_network", "action.create_network", Plus],
  ["network_discovery", "shortcut.discover_networks", Search],
  ["join_network", "action.join_network", UserPlus],
] as const;

// NAT vocabulary is a closed set; keep the catalog keys in one place so a new
// wire value cannot silently render as a raw identifier.
const NAT_TYPE_KEYS: Record<string, string> = {
  open: "nat.type.open",
  full_cone: "nat.type.full_cone",
  restricted: "nat.type.restricted",
  port_restricted: "nat.type.port_restricted",
  symmetric: "nat.type.symmetric",
  unknown: "nat.type.unknown",
};

// Tone for the NAT kind text: open/full cone allow direct inbound paths,
// cone-restricted types still work with punching, symmetric rarely does.
const NAT_TYPE_TONES: Record<string, string> = {
  open: "good",
  full_cone: "good",
  restricted: "warn",
  port_restricted: "warn",
  symmetric: "bad",
  unknown: "neutral",
};

function addressKind(ip: string) {
  if (ip.includes(":")) {
    const lower = ip.toLowerCase();
    if (
      lower.startsWith("fc") ||
      lower.startsWith("fd") ||
      /^fe[89ab]/.test(lower)
    )
      return "lan";
    return /^[23][0-9a-f]{0,3}:/.test(lower) ? "public" : "other";
  }
  const octets = ip.split(".").map(Number);
  if (
    octets.length !== 4 ||
    octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)
  )
    return "other";
  const [a, b] = octets;
  if (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254)
  )
    return "lan";
  if (
    a === 0 ||
    a === 127 ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 198 && (b === 18 || b === 19))
  )
    return "other";
  return "public";
}

function OverviewConnections({
  snapshot,
  locale,
}: Pick<PageContentProps, "snapshot" | "locale">) {
  const connections = [
    ...(snapshot.connections ?? []).map((connection) => ({
      ...connection,
      relay: false as const,
    })),
    ...(snapshot.relay_connections ?? []).map((connection) => ({
      ...connection,
      relay: true as const,
    })),
  ];
  const peak = Math.max(
    1,
    ...connections.map((connection) => connection.bytes),
  );
  const number = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
  const formatBytes = (bytes: number) => {
    const units = ["B", "KB", "MB", "GB", "TB"];
    const scale = Math.min(
      units.length - 1,
      Math.max(0, Math.floor(Math.log10(bytes || 1) / 3)),
    );
    return `${number.format(bytes / 1000 ** scale)} ${units[scale]}`;
  };
  const protocol = (value: number) =>
    ({ 1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6" })[value] ?? String(value);
  const endpointIp = (endpoint: string) =>
    endpoint.startsWith("[")
      ? endpoint.slice(1, endpoint.indexOf("]"))
      : endpoint.slice(0, endpoint.lastIndexOf(":"));
  const addresses = (
    peer: NodePeerSnapshot | undefined,
    kind: "lan" | "public",
  ) => {
    const ips =
      peer?.endpoints
        ?.map(endpointIp)
        .filter((ip) => addressKind(ip) === kind) ?? [];
    return [...new Set(ips)].join(", ") || "—";
  };
  const networksByName = new Map(
    snapshot.networks.map((network) => [network.name, network]),
  );
  const peerKey = (networkName: string, ip: string) => `${networkName}\0${ip}`;
  const peersByAddress = new Map<string, NodePeerSnapshot>();
  for (const peer of snapshot.peers) {
    peersByAddress.set(peerKey(peer.network_name, peer.virtual_ipv6), peer);
    if (peer.virtual_ipv4)
      peersByAddress.set(peerKey(peer.network_name, peer.virtual_ipv4), peer);
  }
  const pairedAddress = (
    networkName: string,
    ip: string,
    peer: NodePeerSnapshot | undefined,
  ) => {
    const local = networksByName.get(networkName);
    if (ip.includes(":")) {
      const ipv4 =
        local?.assigned_ipv6 === ip ? local.assigned_ipv4 : peer?.virtual_ipv4;
      return ipv4 ? <small>IPv4 · {ipv4}</small> : null;
    }
    const ipv6 =
      local?.assigned_ipv4 === ip ? local.assigned_ipv6 : peer?.virtual_ipv6;
    return ipv6 && ipv6 !== "::" ? <small>IPv6 · {ipv6}</small> : null;
  };
  return (
    <section className="overview-activity overview-connections">
      <div className="overview-section-heading">
        <h3>{label(locale, "overview.connections.title")}</h3>
      </div>
      {connections.length ? (
        <div className="connection-table-wrap">
          <table className="connection-table">
            <thead>
              <tr>
                {[
                  "source",
                  "destination",
                  "protocol",
                  "latency",
                  "bytes",
                  "lan_candidates",
                  "public_candidates",
                ].map((key) => (
                  <th key={key}>
                    {label(locale, `overview.connections.${key}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {connections.map((connection) => {
                const sourcePeer = peersByAddress.get(
                  peerKey(connection.network_name, connection.source_ip),
                );
                const destinationPeer = peersByAddress.get(
                  peerKey(connection.network_name, connection.destination_ip),
                );
                const peer = sourcePeer ?? destinationPeer;
                return (
                  <tr
                    key={`${connection.relay ? "relay" : "tun"}-${connection.network_name}-${connection.source_ip}-${connection.destination_ip}-${connection.relay ? "" : connection.protocol}`}
                  >
                    <td>
                      {connection.source_ip}
                      {pairedAddress(
                        connection.network_name,
                        connection.source_ip,
                        sourcePeer,
                      )}
                      <small>
                        {connection.network_name}
                        {connection.relay
                          ? ` · ${label(locale, "overview.connections.relay")}`
                          : ""}
                      </small>
                    </td>
                    <td>
                      {connection.destination_ip}
                      {pairedAddress(
                        connection.network_name,
                        connection.destination_ip,
                        destinationPeer,
                      )}
                    </td>
                    <td>
                      {connection.relay ? "—" : protocol(connection.protocol)}
                    </td>
                    <td>
                      <span
                        className={
                          connection.relay || peer?.rtt_us == null
                            ? undefined
                            : `overview-tone-${latencyTone(peer.rtt_us / 1000)}`
                        }
                      >
                        {connection.relay || peer?.rtt_us == null
                          ? "—"
                          : `${number.format(peer.rtt_us / 1000)} ms`}
                      </span>
                    </td>
                    <td>
                      <span>{formatBytes(connection.bytes)}</span>
                      <div className="connection-bar" aria-hidden="true">
                        <i
                          style={{
                            width: `${(100 * connection.bytes) / peak}%`,
                          }}
                        />
                      </div>
                    </td>
                    <td>{connection.relay ? "—" : addresses(peer, "lan")}</td>
                    <td>
                      {connection.relay ? "—" : addresses(peer, "public")}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="connection-empty">
          {label(locale, "overview.connections.empty")}
        </p>
      )}
    </section>
  );
}

function Overview({
  snapshot,
  locale,
  canManageExit,
  overviewSampledAt = null,
  overviewUnavailable = false,
  onNavigate,
  onRequestAction,
}: Pick<
  PageContentProps,
  | "snapshot"
  | "locale"
  | "overviewSampledAt"
  | "overviewUnavailable"
  | "canManageExit"
  | "onNavigate"
  | "onRequestAction"
>) {
  const status = primaryStatus(snapshot, locale);
  const issues = overviewIssues(snapshot, locale);
  const nodeName =
    snapshot.identity?.display_name?.trim() ||
    label(locale, "overview.node_name_fallback");
  const networks = networkInventory(snapshot);
  const endpointIp = (endpoint: string) => {
    if (endpoint.startsWith("[")) {
      const end = endpoint.indexOf("]");
      return end > 1 ? endpoint.slice(1, end) : null;
    }
    const separator = endpoint.lastIndexOf(":");
    return separator > 0 ? endpoint.slice(0, separator) : null;
  };
  const endpointIps = [
    ...new Set(
      networks
        .flatMap((entry) => entry.network?.p2p_endpoints ?? [])
        .map(endpointIp)
        .filter((address): address is string => address !== null),
    ),
  ];
  // The LAN addresses are the ones assigned to this node inside the joined
  // networks (the overlay IPv4/IPv6), not the host's physical interfaces.
  const onlineNetworks = networks.filter(
    (entry) => entry.network?.status === "online",
  );
  const localIps = [
    ...new Set(
      (onlineNetworks.length > 0 ? onlineNetworks : networks)
        .flatMap((entry) => [
          entry.network?.assigned_ipv4,
          entry.network?.assigned_ipv6,
        ])
        .filter((address): address is string => Boolean(address)),
    ),
  ];
  // Only the mapped address of an open (no-NAT) family is assigned to this
  // machine. Mapped addresses behind any NAT belong to the router or the
  // upstream proxy exit, so they must not be listed as the host's own IPs.
  const natMappedIps = new Set<string>();
  for (const entry of networks) {
    const nat = entry.network?.nat;
    if (!nat) continue;
    const families = [nat.ipv4, nat.ipv6].filter(
      (family): family is NonNullable<typeof family> => Boolean(family),
    );
    const scopes =
      families.length > 0
        ? families.map((family) => ({
            open: family.nat_type === "open",
            mapped: family.mapped_addresses,
          }))
        : [{ open: nat.nat_type === "open", mapped: nat.mapped_addresses }];
    for (const scope of scopes) {
      if (scope.open) continue;
      for (const mapped of scope.mapped) {
        const address = endpointIp(mapped);
        if (address) natMappedIps.add(address);
      }
    }
  }
  const publicIps = endpointIps.filter(
    (address) =>
      addressKind(address) === "public" && !natMappedIps.has(address),
  );
  const paths = observedPaths(snapshot.peers);
  const hasNetworks = networks.length > 0;
  // The NAT behaviour of the local transport explains whether direct
  // connections are possible at all, so surface it in the connection details.
  const natCandidates = networks.filter((entry) => entry.network?.nat);
  const primaryNat =
    natCandidates.find((entry) => entry.status === "online") ??
    natCandidates[0] ??
    null;
  const nat = primaryNat?.network?.nat ?? null;
  const natFamilies = nat
    ? (
        [
          ["IPv4", nat.ipv4],
          ["IPv6", nat.ipv6],
        ] as const
      ).flatMap(([name, family]) =>
        family
          ? [
              {
                family: name,
                kind: label(
                  locale,
                  NAT_TYPE_KEYS[family.nat_type] ?? NAT_TYPE_KEYS.unknown,
                ),
                tone:
                  NAT_TYPE_TONES[family.nat_type] ?? NAT_TYPE_TONES.unknown,
              },
            ]
          : [],
      )
    : [];
  const natValue = nat
    ? natFamilies.length > 0
      ? null
      : label(locale, NAT_TYPE_KEYS[nat.nat_type] ?? NAT_TYPE_KEYS.unknown)
    : null;
  const natDetail = nat
    ? [
        primaryNat?.name,
        ...natFamilies.map(
          ({ family, kind }) => `${family} ${kind}`,
        ),
        label(
          locale,
          nat.filtering_allows_changed_addr
            ? "nat.filtering.open"
            : "nat.filtering.restricted",
        ),
        `${label(locale, "overview.nat_detected")}: ${formatTimestamp(locale, nat.detected_at_unix_ms)}`,
      ]
        .filter(Boolean)
        .join(" · ")
    : undefined;
  const number = useMemo(() => new Intl.NumberFormat(locale), [locale]);
  const shortcutButtons = (
    <div className="overview-shortcuts">
      {OVERVIEW_SHORTCUTS.map(([id, key, Icon]) => (
        <button
          className="overview-shortcut"
          type="button"
          key={id}
          onClick={() =>
            id === "network_discovery" ? onNavigate(id) : onRequestAction(id)
          }
        >
          <Icon size={16} aria-hidden="true" />
          <span>{label(locale, key)}</span>
        </button>
      ))}
    </div>
  );

  return (
    <div className="page-stack overview-stack">
      <header className="overview-header">
        <div>
          <h1 id="page-title">{label(locale, "page.overview")}</h1>
          <p>
            <Server size={15} aria-hidden="true" />
            {nodeName}
            {status.id !== "running" && issues.length === 0
              ? ` · ${status.detail}`
              : null}
          </p>
        </div>
        {(localIps.length > 0 || publicIps.length > 0) && (
          <dl className="overview-node-addresses">
            {localIps.length > 0 && (
              <>
                <dt>{label(locale, "overview.local_ips")}</dt>
                <dd>{localIps.join(", ")}</dd>
              </>
            )}
            {publicIps.length > 0 && (
              <>
                <dt>{label(locale, "overview.public_ips")}</dt>
                <dd>{publicIps.join(", ")}</dd>
              </>
            )}
          </dl>
        )}
      </header>

      {issues.length > 0 ? (
        <section className="overview-issues">
          <div className="overview-section-heading">
            <h3>{label(locale, "overview.need_attention")}</h3>
            <AlertTriangle size={17} aria-hidden="true" />
          </div>
          {issues.map((issue) => (
            <p className="issue-row" key={issue}>
              <span>{issue}</span>
            </p>
          ))}
        </section>
      ) : null}

      <OverviewMetrics
        snapshot={snapshot}
        sampledAt={overviewSampledAt}
        unavailable={overviewUnavailable}
        locale={locale}
        onExitDetails={() =>
          onNavigate(canManageExit ? "exit_node" : "node_runtime")
        }
        formatDuration={(seconds) => formatDuration(locale, seconds)}
        formatTimestamp={(ms) => formatTimestamp(locale, ms)}
        natValue={natValue}
        natFamilies={natFamilies}
        natDetail={natDetail}
      />

      <section className="overview-networks">
        <div className="overview-section-heading">
          <h3>
            {label(locale, "overview.networks_title")}
            {hasNetworks ? (
              <span className="overview-network-count">
                {number.format(networks.length)}
              </span>
            ) : null}
          </h3>
          {shortcutButtons}
        </div>
        {hasNetworks ? (
          <div className="overview-network-shell">
            <table className="overview-network-table">
              <thead>
                <tr>
                  <th scope="col">
                    {label(locale, "overview.columns.network")}
                  </th>
                  <th scope="col" className="overview-col-num">
                    {label(locale, "overview.columns.online")}
                  </th>
                  <th scope="col" className="overview-col-num">
                    {label(locale, "overview.columns.total")}
                  </th>
                  <th scope="col" className="overview-col-num">
                    {label(locale, "overview.columns.direct")}
                  </th>
                  <th scope="col" className="overview-col-num">
                    {label(locale, "overview.columns.relay")}
                  </th>
                  <th scope="col">
                    {label(locale, "overview.columns.status")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {networks.map(({ name, network, status }) => {
                  const deviceCounts = network?.devices;
                  const seen =
                    network && isMeasuringNetwork(network.status)
                      ? paths.get(name)
                      : null;
                  const measured = seen ? seen.direct + seen.relay : 0;
                  // A positive count is evidence; zero only means none when every local peer has a path observation.
                  const hasCoverage =
                    measured > 0 &&
                    measured === network?.peer_count &&
                    measured === seen?.observed;
                  const displayPath = (count = 0) =>
                    count > 0 || hasCoverage ? number.format(count) : "—";
                  const online =
                    deviceCounts &&
                    (deviceCounts.online > 0 || deviceCounts.unknown === 0)
                      ? `${deviceCounts.unknown ? "≥" : ""}${number.format(deviceCounts.online)}`
                      : "—";
                  return (
                    <tr
                      className="overview-network-row"
                      key={name}
                      onClick={() => onNavigate("networks", name)}
                    >
                      <th scope="row" className="overview-network-cell-name">
                        <span className="overview-network-label">
                          <Network size={16} aria-hidden="true" />
                          <button
                            type="button"
                            className="overview-network-name"
                            title={name}
                            onClick={(event) => {
                              event.stopPropagation();
                              onNavigate("networks", name);
                            }}
                          >
                            {name}
                          </button>
                        </span>
                      </th>
                      <td
                        className="overview-network-value"
                        title={
                          deviceCounts?.unknown
                            ? tr(locale, "overview.devices.unknown", {
                                count: number.format(deviceCounts.unknown),
                              })
                            : undefined
                        }
                      >
                        {online}
                      </td>
                      <td className="overview-network-value">
                        {deviceCounts ? number.format(deviceCounts.total) : "—"}
                      </td>
                      <td
                        className={`overview-network-value ${
                          (seen?.direct ?? 0) > 0 ? "overview-tone-good" : ""
                        }`}
                        title={label(locale, "overview.columns.direct")}
                      >
                        {displayPath(seen?.direct)}
                      </td>
                      <td
                        className={`overview-network-value ${
                          (seen?.relay ?? 0) > 0 ? "overview-tone-warn" : ""
                        }`}
                        title={label(locale, "overview.columns.relay")}
                      >
                        {displayPath(seen?.relay)}
                      </td>
                      <td className="overview-network-status">
                        <span
                          className={`status-pill ${statusTone(status ?? "unknown")}`}
                        >
                          {label(
                            locale,
                            status
                              ? `status.network.${status}`
                              : "common.unknown",
                          )}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="overview-list-row overview-onboarding">
            <span className="overview-list-label">
              <Network size={16} aria-hidden="true" />
              {label(locale, "overview.onboarding.title")}
            </span>
          </p>
        )}
      </section>

      <OverviewConnections snapshot={snapshot} locale={locale} />
    </div>
  );
}

type OwnerDirectoryRoot = {
  kind: string;
  label: string;
  path: string;
};

type OwnerDirectoryListing = {
  path: string;
  parent: string | null;
  separator: string;
  roots: OwnerDirectoryRoot[];
  entries: { name: string; path: string }[];
  truncated: boolean;
};

function OwnerDirectoryPickerDialog(props: {
  locale: Locale;
  open: boolean;
  listing: OwnerDirectoryListing | null;
  loading: boolean;
  error: string | null;
  onOpenChange: (open: boolean) => void;
  onNavigate: (path?: string) => void;
  onRetry: () => void;
  onSelect: (path: string) => void;
}) {
  const { locale, open, listing, loading, error, onOpenChange, onNavigate, onRetry, onSelect } =
    props;
  const roots = listing?.roots ?? [];
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      {open ? (
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content className="dialog-content owner-directory-dialog">
            <div className="dialog-heading">
              <div className="dialog-icon">
                <FolderOpen size={20} aria-hidden="true" />
              </div>
              <div>
                <Dialog.Title>
                  {label(locale, "node.functions.file_picker_title")}
                </Dialog.Title>
                <Dialog.Description>
                  {label(locale, "node.functions.file_picker_description")}
                </Dialog.Description>
              </div>
            </div>
            <div className="owner-directory-roots">
              {roots.map((root) => (
                <button
                  key={`${root.kind}:${root.path}`}
                  type="button"
                  className="owner-directory-root"
                  disabled={loading}
                  onClick={() => onNavigate(root.path)}
                >
                  {root.kind === "home" ? (
                    <Home size={15} aria-hidden="true" />
                  ) : root.kind === "drive" ? (
                    <HardDrive size={15} aria-hidden="true" />
                  ) : (
                    <Folder size={15} aria-hidden="true" />
                  )}
                  <span>{root.label}</span>
                </button>
              ))}
            </div>
            <div className="owner-directory-location">
              <button
                type="button"
                className="owner-directory-up"
                disabled={loading || !listing?.parent}
                onClick={() => {
                  if (listing?.parent) onNavigate(listing.parent);
                }}
              >
                <ArrowUp size={15} aria-hidden="true" />
                <span>{label(locale, "node.functions.file_picker_up")}</span>
              </button>
              <span className="owner-directory-current-path" title={listing?.path}>
                <span>{label(locale, "node.functions.file_picker_current")}</span>
                <code>{listing?.path ?? "…"}</code>
              </span>
            </div>
            <div className="owner-directory-list" aria-busy={loading}>
              {loading ? (
                <div className="owner-directory-state">
                  <RefreshCw size={16} className="spin" aria-hidden="true" />
                  <span>{label(locale, "node.functions.file_picker_loading")}</span>
                </div>
              ) : error ? (
                <div className="owner-directory-error" role="alert">
                  <strong>{label(locale, "node.functions.file_picker_error")}</strong>
                  <span>{error}</span>
                  <div className="owner-directory-error-actions">
                    <button type="button" className="secondary-button" onClick={onRetry}>
                      {label(locale, "node.functions.file_picker_retry")}
                    </button>
                    <button type="button" className="text-button" onClick={() => onNavigate()}>
                      {label(locale, "node.functions.file_picker_default")}
                    </button>
                  </div>
                </div>
              ) : listing && listing.entries.length === 0 ? (
                <div className="owner-directory-state">
                  <Folder size={16} aria-hidden="true" />
                  <span>{label(locale, "node.functions.file_picker_empty")}</span>
                </div>
              ) : (
                listing?.entries.map((entry) => (
                  <div className="owner-directory-row" key={entry.path}>
                    <button
                      type="button"
                      className="owner-directory-entry"
                      title={entry.path}
                      onClick={() => onNavigate(entry.path)}
                    >
                      <Folder size={16} aria-hidden="true" />
                      <span>{entry.name}</span>
                    </button>
                    <button
                      type="button"
                      className="owner-directory-select"
                      title={`${label(locale, "node.functions.file_picker_select")}: ${entry.name}`}
                      aria-label={`${label(locale, "node.functions.file_picker_select")}: ${entry.name}`}
                      onClick={() => onSelect(entry.path)}
                    >
                      <Check size={15} aria-hidden="true" />
                    </button>
                  </div>
                ))
              )}
            </div>
            {listing?.truncated && !loading && !error ? (
              <p className="owner-directory-truncated">
                {tr(locale, "node.functions.file_picker_truncated", {
                  count: listing.entries.length,
                })}
              </p>
            ) : null}
            <div className="dialog-actions">
              <Dialog.Close asChild>
                <button type="button" className="secondary-button">
                  {label(locale, "node.functions.file_picker_close")}
                </button>
              </Dialog.Close>
              <button
                type="button"
                className="primary-button"
                disabled={loading || !listing}
                onClick={() => {
                  if (listing) onSelect(listing.path);
                }}
              >
                <Check size={15} aria-hidden="true" />
                {label(locale, "node.functions.file_picker_select")}
              </button>
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      ) : null}
    </Dialog.Root>
  );
}

function NodeRuntime(props: PageContentProps) {
  const {
    snapshot,
    locale,
    availablePages,
    onNavigate,
    onRequestAction,
    onSubmitAction,
    manifestActions,
  } = props;
  const queryClient = useQueryClient();
  const [editingProfile, setEditingProfile] = useState(false);
  const [profileName, setProfileName] = useState("");
  const [profileAvatar, setProfileAvatar] = useState("");
  const [profileError, setProfileError] = useState("");
  const [profileSaving, setProfileSaving] = useState(false);
  const [featurePending, setFeaturePending] = useState<string | null>(null);
  const [featureFeedback, setFeatureFeedback] = useState<{
    text: string;
    error: boolean;
  } | null>(null);
  const [fileRoot, setFileRoot] = useState("");
  const [fileNetwork, setFileNetwork] = useState("");
  const [fileDisplayName, setFileDisplayName] = useState("共享文件");
  const [filePending, setFilePending] = useState(false);
  const [fileFeedback, setFileFeedback] = useState<{
    text: string;
    error: boolean;
  } | null>(null);
  const [filePickerOpen, setFilePickerOpen] = useState(false);
  const [filePickerListing, setFilePickerListing] =
    useState<OwnerDirectoryListing | null>(null);
  const [filePickerLoading, setFilePickerLoading] = useState(false);
  const [filePickerError, setFilePickerError] = useState<string | null>(null);
  const [filePickerTarget, setFilePickerTarget] = useState<string | undefined>(undefined);
  const filePickerRequest = useRef(0);
  const status = primaryStatus(snapshot, locale);
  const identity = snapshot.identity;
  const localExit = snapshot.local_exit;
  const exitSupported = snapshot.exit_node_capabilities?.supported === true;
  const exitEnabled =
    localExit?.owner_exit_enabled ??
    snapshot.networks.some((network) => network.roles.includes("exit_node"));
  const exitUnsupportedHint = (
    snapshot.exit_node_capabilities?.unsupported_reasons ?? []
  )
    .map((reason) => label(locale, `exit_node.unsupported_reason.${reason}`))
    .join(label(locale, "common.list_separator"));
  const fileCapability = snapshot.file_capability;
  const fileEnabled = fileCapability?.state === "enabled";
  const fileMemberships = (snapshot.memberships ?? []).filter(
    (membership) => membership.network_name && membership.network_id,
  );
  const fileNetworkName =
    fileMemberships.some((membership) => membership.network_name === fileNetwork)
      ? fileNetwork
      : (fileMemberships[0]?.network_name ?? "");
  const fileMembership = fileMemberships.find(
    (membership) => membership.network_name === fileNetworkName,
  );
  const logsAvailable = availablePages.has("logs");
  const embeddedServices = snapshot.embedded_services ?? [];
  const relayNetworks = snapshot.networks.filter((network) =>
    embeddedServices.some((service) => service.network_name === network.name),
  );

  function beginProfileEdit(): void {
    setProfileName(identity?.display_name ?? "");
    setProfileAvatar(identity?.avatar ?? "");
    setProfileError("");
    setEditingProfile(true);
  }

  async function saveProfile(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const action = (manifestActions ?? props.page.actions).find(
      (candidate) => candidate.id === "set_node_display_name",
    );
    if (!action || !onSubmitAction || profileSaving) return;
    const displayName = profileName.trim();
    if (!displayName) {
      setProfileError(label(locale, "validation.display_name_required"));
      return;
    }
    setProfileSaving(true);
    setProfileError("");
    try {
      const submission = await onSubmitAction(
        action,
        { display_name: displayName, avatar: profileAvatar },
        () => {},
      );
      if (submission.outcome?.status === "rejected") {
        setProfileError(outcomeSummary(submission.outcome, locale));
        return;
      }
      if (!submission.outcome) {
        setProfileError(label(locale, "common.operation_failed_generic"));
        return;
      }
      setEditingProfile(false);
    } catch {
      setProfileError(label(locale, "common.operation_failed_generic"));
    } finally {
      setProfileSaving(false);
    }
  }

  async function runFeature(
    actionId: string,
    values: ActionValues,
    successKey: string,
  ): Promise<void> {
    if (featurePending) return;
    const action = (manifestActions ?? props.page.actions).find(
      (candidate) => candidate.id === actionId,
    );
    if (!action || !onSubmitAction) return;
    setFeaturePending(actionId);
    setFeatureFeedback(null);
    try {
      const submission = await onSubmitAction(action, values, () => {});
      if (submission.outcome?.status === "rejected") {
        setFeatureFeedback({
          text: outcomeSummary(submission.outcome, locale),
          error: true,
        });
        return;
      }
      if (!submission.outcome) {
        setFeatureFeedback({
          text: label(locale, "common.operation_failed_generic"),
          error: true,
        });
        return;
      }
      if (
        submission.operation &&
        submission.operation.state !== "succeeded"
      ) {
        setFeatureFeedback({
          text: label(
            locale,
            submission.operation.error?.message_key ??
              "common.operation_failed_generic",
          ),
          error: true,
        });
        return;
      }
      setFeatureFeedback({
        text: label(locale, successKey),
        error: false,
      });
      await queryClient.invalidateQueries({ queryKey: ["node-snapshot"] });
    } catch (error) {
      setFeatureFeedback({
        text:
          error instanceof Error
            ? error.message
            : label(locale, "common.operation_failed_generic"),
        error: true,
      });
    } finally {
      setFeaturePending(null);
    }
  }

  async function setFileSharing(enabled: boolean): Promise<void> {
    if (filePending) return;
    if (enabled) {
      if (!fileRoot.trim()) {
        setFileFeedback({
          text: label(locale, "node.functions.file_root_required"),
          error: true,
        });
        return;
      }
      if (!fileMembership) {
        setFileFeedback({
          text: label(locale, "node.functions.file_network_required"),
          error: true,
        });
        return;
      }
    }
    setFilePending(true);
    setFileFeedback(null);
    try {
      await apiRequest("/api/v1/file/owner", {
        method: "POST",
        body: JSON.stringify(
          enabled
            ? {
                enabled: true,
                root_reference: fileRoot.trim(),
                network_id: fileMembership?.network_id,
                display_name: fileDisplayName.trim() || "共享文件",
              }
            : { enabled: false },
        ),
      });
      setFileFeedback({
        text: label(
          locale,
          enabled
            ? "node.functions.file_enabled_feedback"
            : "node.functions.file_disabled_feedback",
        ),
        error: false,
      });
      if (enabled) setFileRoot("");
      await queryClient.invalidateQueries({ queryKey: ["node-snapshot"] });
    } catch (error) {
      setFileFeedback({
        text:
          error instanceof Error
            ? error.message
            : label(locale, "node.functions.file_failed"),
        error: true,
      });
    } finally {
      setFilePending(false);
    }
  }

  async function loadFilePickerDirectory(path?: string): Promise<void> {
    const request = filePickerRequest.current + 1;
    filePickerRequest.current = request;
    setFilePickerTarget(path);
    setFilePickerLoading(true);
    setFilePickerError(null);
    try {
      const query = path ? `?path=${encodeURIComponent(path)}` : "";
      const listing = await apiRequest<OwnerDirectoryListing>(
        `/api/v1/file/owner/directories${query}`,
      );
      if (request !== filePickerRequest.current) return;
      setFilePickerListing(listing);
    } catch (error) {
      if (request !== filePickerRequest.current) return;
      setFilePickerListing(null);
      setFilePickerError(
        error instanceof Error && error.message
          ? error.message
          : label(locale, "node.functions.file_picker_error"),
      );
    } finally {
      if (request === filePickerRequest.current) setFilePickerLoading(false);
    }
  }

  function openFilePicker(): void {
    setFilePickerOpen(true);
    setFilePickerListing(null);
    setFilePickerError(null);
    void loadFilePickerDirectory(fileRoot.trim() || undefined);
  }

  function closeFilePicker(open: boolean): void {
    setFilePickerOpen(open);
    if (!open) {
      filePickerRequest.current += 1;
      setFilePickerLoading(false);
    }
  }

  function selectFilePickerFolder(path: string): void {
    setFileRoot(path);
    setFileFeedback(null);
    setFilePickerOpen(false);
    filePickerRequest.current += 1;
    setFilePickerLoading(false);
  }

  const exitStatus =
    exitEnabled && localExit?.network_allowed === false
      ? label(locale, "surface.local_exit.stage.waiting_for_network_authorization")
      : label(locale, exitEnabled ? "common.enabled" : "common.disabled");

  return (
    <div className="page-stack runtime-stack node-page">
      <section
        className="surface-card node-profile-card"
        aria-labelledby="node-identity-title"
      >
        <div className="node-profile-avatar identity-avatar">
          {nodeAvatarImage(identity?.avatar) ? (
            <img src={nodeAvatarImage(identity?.avatar) ?? ""} alt="" />
          ) : identity ? (
            nodeAvatarEmoji(identity.avatar) ?? <KeyRound size={28} />
          ) : (
            <KeyRound size={28} />
          )}
        </div>
        <div className="node-profile-main">
          <span className="node-profile-eyebrow">
            {label(locale, "node.identity.title")}
          </span>
          <h2 id="node-identity-title">
            {identity?.display_name?.trim() || label(locale, "common.unknown")}
          </h2>
          <div className={`node-profile-status ${statusTone(status.id)}`}>
            <CircleDot size={15} aria-hidden="true" />
            <strong>{status.label}</strong>
            <span>{status.detail}</span>
          </div>
          <div className="node-profile-stats">
            <span>
              <strong>{snapshot.lifecycle.active_networks}</strong>{" "}
              {label(locale, "node.profile.active_networks")}
            </span>
            <span>
              <strong>{snapshot.lifecycle.configured_networks}</strong>{" "}
              {label(locale, "node.profile.configured_networks")}
            </span>
          </div>
          {identity ? (
            <p className="node-profile-id">
              <span>{label(locale, "identity.row.node_id")}</span>
              <code>{identity.node_id}</code>
            </p>
          ) : null}
          <div className="node-identity-actions">
            {!editingProfile ? (
              <button
                type="button"
                className="primary-button"
                onClick={beginProfileEdit}
              >
                <Pencil size={15} aria-hidden="true" />
                {label(locale, "node.identity.edit")}
              </button>
            ) : null}
            <button
              type="button"
              className="secondary-button"
              disabled={!identity}
              onClick={() =>
                onRequestAction("rotate_node_identity", {
                  expected_fingerprint: identity?.public_key_fingerprint ?? "",
                })
              }
            >
              <RefreshCw size={15} aria-hidden="true" />
              {label(locale, "node.identity.rotate")}
            </button>
            {logsAvailable ? (
              <button
                type="button"
                className="text-button"
                onClick={() => onNavigate("logs")}
              >
                <FileText size={15} aria-hidden="true" />
                {label(locale, "node.identity.view_logs")}
              </button>
            ) : null}
          </div>
          {editingProfile ? (
            <form className="node-profile-editor" onSubmit={(event) => void saveProfile(event)}>
              <label className="form-field">
                <span>{label(locale, "field.display_name")}</span>
                <input
                  type="text"
                  value={profileName}
                  maxLength={80}
                  autoComplete="off"
                  disabled={profileSaving}
                  onChange={(event) => setProfileName(event.currentTarget.value)}
                />
              </label>
              <div className="form-field">
                <span>{label(locale, "field.avatar")}</span>
                <AvatarUpload
                  value={profileAvatar}
                  onChange={setProfileAvatar}
                  locale={locale}
                  disabled={profileSaving}
                />
              </div>
              {profileError ? (
                <p className="form-error" role="alert">{profileError}</p>
              ) : null}
              <div className="node-profile-editor-actions">
                <button className="primary-button" type="submit" disabled={profileSaving}>
                  {label(locale, "avatar.save")}
                </button>
                <button
                  className="secondary-button"
                  type="button"
                  disabled={profileSaving}
                  onClick={() => {
                    setEditingProfile(false);
                    setProfileError("");
                  }}
                >
                  {label(locale, "avatar.cancel")}
                </button>
              </div>
            </form>
          ) : null}
        </div>
      </section>

      <section
        className="surface-card node-functions"
        aria-labelledby="node-functions-title"
      >
        <div className="card-heading">
          <h3 id="node-functions-title">
            {label(locale, "node.functions.title")}
          </h3>
          <span>{label(locale, "node.functions.subtitle")}</span>
        </div>

        <div className="node-function-row node-feature-row">
          <div className="node-feature-copy">
            <div className="node-feature-title">
              <DoorOpen size={16} className="tone-good" aria-hidden="true" />
              <strong>{label(locale, "node.functions.shared_internet")}</strong>
              <span className={`network-status-inline ${exitEnabled ? "good" : "muted"}`}>
                <span className={`status-dot ${exitEnabled ? "good" : "muted"}`} aria-hidden="true" />
                {exitStatus}
              </span>
            </div>
            <p className="muted-copy">
              {label(locale, "node.functions.shared_internet_hint")}
            </p>
            {!exitSupported && exitUnsupportedHint ? (
              <p className="contribution-footnote">{exitUnsupportedHint}</p>
            ) : null}
            {localExit?.problem ? (
              <div className="state-notice danger" role="alert">
                <AlertTriangle size={17} aria-hidden="true" />
                <p>{problemText(localExit.problem, locale)}</p>
              </div>
            ) : null}
          </div>
          <button
            type="button"
            className={exitEnabled ? "secondary-button" : "primary-button"}
            disabled={!exitSupported || featurePending !== null}
            title={
              !exitSupported && exitUnsupportedHint
                ? exitUnsupportedHint
                : undefined
            }
            onClick={() =>
              void runFeature(
                "set_local_exit_capability",
                { enabled: !exitEnabled },
                exitEnabled
                  ? "node.functions.shared_off_feedback"
                  : "node.functions.shared_on_feedback",
              )
            }
          >
            <Power size={15} aria-hidden="true" />
            {label(
              locale,
              exitEnabled
                ? "runtime.contribution.turn_off"
                : "runtime.contribution.turn_on",
            )}
          </button>
        </div>

        <div className="node-function-row" aria-labelledby="node-file-title">
          <div className="card-heading">
            <h4 id="node-file-title" className="node-feature-title">
              <FileText size={16} className="tone-warn" aria-hidden="true" />
              <span>{label(locale, "node.functions.file_share")}</span>
            </h4>
            <span
              className={`network-status-inline ${fileEnabled ? "good" : "muted"}`}
            >
              <span
                className={`status-dot ${fileEnabled ? "good" : "muted"}`}
                aria-hidden="true"
              />
              {label(
                locale,
                `status.capability.${fileCapability?.state ?? "unknown"}`,
              )}
            </span>
          </div>
          <p className="muted-copy">
            {label(locale, "node.functions.file_hint")}
          </p>
          {fileEnabled ? (
            <div className="contribution-row contribution-row--plain">
              <div>
                <strong>{label(locale, "file.page.local_state.title")}</strong>
                <small>{label(locale, "common.enabled")}</small>
              </div>
              <button
                type="button"
                className="secondary-button"
                disabled={filePending}
                onClick={() => void setFileSharing(false)}
              >
                {filePending
                  ? label(locale, "node.functions.file_pending")
                  : label(locale, "node.functions.file_disable")}
              </button>
            </div>
          ) : (
            <form
              className="node-file-form"
              onSubmit={(event) => {
                event.preventDefault();
                void setFileSharing(true);
              }}
            >
              <div className="form-field">
                <span>{label(locale, "node.functions.file_root")}</span>
                <button
                  type="button"
                  className={`node-file-root-picker${fileRoot ? "" : " is-empty"}`}
                  title={fileRoot || undefined}
                  aria-haspopup="dialog"
                  disabled={filePending}
                  onClick={openFilePicker}
                >
                  <Folder size={16} aria-hidden="true" />
                  <span className="node-file-root-value">
                    {fileRoot || label(locale, "node.functions.file_root_empty")}
                  </span>
                  <span className="node-file-root-action">
                    {label(
                      locale,
                      fileRoot
                        ? "node.functions.file_root_change"
                        : "node.functions.file_root_choose",
                    )}
                  </span>
                </button>
                <small className="field-help">
                  {label(locale, "node.functions.file_root_placeholder")}
                </small>
              </div>
              <div className="node-file-form-row">
                <label className="form-field">
                  <span>{label(locale, "common.choose_network")}</span>
                  <Select
                    value={fileNetworkName}
                    onChange={(event) => setFileNetwork(event.target.value)}
                    disabled={fileMemberships.length === 0}
                  >
                    {fileMemberships.length === 0 ? (
                      <option value="">
                        {label(locale, "common.not_available")}
                      </option>
                    ) : (
                      fileMemberships.map((membership) => (
                        <option
                          key={membership.network_id}
                          value={membership.network_name}
                        >
                          {membership.network_name}
                        </option>
                      ))
                    )}
                  </Select>
                </label>
                <label className="form-field">
                  <span>{label(locale, "node.functions.file_name")}</span>
                  <input
                    type="text"
                    value={fileDisplayName}
                    onChange={(event) =>
                      setFileDisplayName(event.target.value)
                    }
                  />
                </label>
              </div>
              <div className="node-file-form-actions">
                <button
                  type="submit"
                  className="primary-button"
                  disabled={filePending || !fileRoot.trim() || !fileMembership}
                >
                  {filePending
                    ? label(locale, "node.functions.file_pending")
                    : label(locale, "node.functions.file_enable")}
                </button>
              </div>
            </form>
          )}
          {fileCapability?.root_error ? (
            <p className="contribution-footnote">
              {label(locale, "file.page.local_state.root_error")}:{" "}
              {fileCapability.root_error}
            </p>
          ) : null}
          {fileFeedback ? (
            <div
              className={`state-notice ${fileFeedback.error ? "danger" : ""}`}
              role="status"
            >
              {fileFeedback.text}
            </div>
          ) : null}
        </div>

        <div className="node-function-row">
          <div className="card-heading">
            <h4 className="node-feature-title">
              <Waypoints size={16} className="tone-info" aria-hidden="true" />
              <span>{label(locale, "runtime.relay_identity.title")}</span>
            </h4>
          </div>
          <p className="muted-copy">
            {label(locale, "node.functions.relay_hint")}
          </p>
          {relayNetworks.length ? (
            <div className="node-network-list">
              {relayNetworks.map((network) => {
                const service = embeddedServices.find(
                  (entry) => entry.network_name === network.name,
                );
                const relayEnabled =
                  network.roles.includes("relay") ||
                  service?.relay_status === "running";
                return (
                  <div className="node-network-row" key={network.name}>
                    <div>
                      <strong>{network.name}</strong>
                      <small className={relayEnabled ? "tone-good" : "tone-muted"}>
                        {label(
                          locale,
                          relayEnabled
                            ? "runtime.relay_identity.on"
                            : "runtime.relay_identity.off",
                        )}
                      </small>
                    </div>
                    <button
                      type="button"
                      className={relayEnabled ? "secondary-button" : "primary-button"}
                      disabled={featurePending !== null}
                      onClick={() =>
                        void runFeature(
                          "set_relay_role",
                          {
                            network_name: network.name,
                            role: "relay",
                            enabled: !relayEnabled,
                          },
                          relayEnabled
                            ? "node.functions.relay_off_feedback"
                            : "node.functions.relay_on_feedback",
                        )
                      }
                    >
                      {label(
                        locale,
                        relayEnabled
                          ? "runtime.relay_identity.disable"
                          : "runtime.relay_identity.enable",
                      )}
                    </button>
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="muted-copy">
              {locale.startsWith("zh")
                ? "中继转发当前仅支持在创建并托管网络的协调节点上开启；本机作为成员加入的网络会自动使用协调节点提供的中继。"
                : "Relay hosting is currently available on the network's Coordinator host node; member nodes automatically use the Coordinator's relay when needed."}
            </p>
          )}
        </div>

        {embeddedServices.length ? (
          <div className="node-function-row">
            <div className="card-heading">
              <h4 className="node-feature-title">
                <RadioTower size={16} className="tone-info" aria-hidden="true" />
                <span>{label(locale, "capability.coordinator")}</span>
              </h4>
            </div>
            <div className="node-network-list">
              {embeddedServices.map((service) => {
                const running = service.status === "running";
                return (
                  <div className="node-network-row" key={service.network_name}>
                    <div>
                      <strong>{service.network_name}</strong>
                    </div>
                    <span className={`network-status-inline ${running ? "good" : "muted"}`}>
                      <span
                        className={`status-dot ${running ? "good" : "muted"}`}
                        aria-hidden="true"
                      />
                      {label(
                        locale,
                        running ? "status.service.running" : "status.service.stopped",
                      )}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        ) : null}

        {featureFeedback ? (
          <div
            className={`state-notice ${featureFeedback.error ? "danger" : ""}`}
            role="status"
          >
            {featureFeedback.text}
          </div>
        ) : null}
      </section>
      <OwnerDirectoryPickerDialog
        locale={locale}
        open={filePickerOpen}
        listing={filePickerListing}
        loading={filePickerLoading}
        error={filePickerError}
        onOpenChange={closeFilePicker}
        onNavigate={(path) => void loadFilePickerDirectory(path)}
        onRetry={() => void loadFilePickerDirectory(filePickerTarget)}
        onSelect={selectFilePickerFolder}
      />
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
        <dl>
          <div>
            <dt>{label(locale, "network.discovery.members")}</dt>
            <dd>
              {result.memberCount == null
                ? "—"
                : formatInteger(locale, result.memberCount)}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "network.discovery.exit_policy")}</dt>
            <dd>
              {result.exitMode
                ? label(
                    locale,
                    `choice.exit_contribution_mode.${result.exitMode}`,
                  )
                : result.exitObligation
                  ? label(
                      locale,
                      `choice.exit_contribution.${result.exitObligation}`,
                    )
                  : "—"}
            </dd>
          </div>
        </dl>
        <p>{label(locale, "discovery.result.privacy_summary")}</p>
        {result.privacyChanges.length ? (
          <ul>
            {result.privacyChanges.map((change, index) => (
              <li key={`${index}:${change}`}>{change}</li>
            ))}
          </ul>
        ) : null}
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

function NetworkDiscovery({
  snapshot,
  locale,
  onRequestAction,
}: PageContentProps) {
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
      <section className="surface-card discovery-section">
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
              <Select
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
              </Select>
            </label>
            <label>
              <span>{label(locale, "discovery.filter.join_mode")}</span>
              <Select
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
              </Select>
            </label>
            <label>
              <span>{label(locale, "discovery.filter.language")}</span>
              <Select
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
              </Select>
            </label>
            <label>
              <span>{label(locale, "discovery.filter.region")}</span>
              <Select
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
              </Select>
            </label>
          </div>
        </div>

        <div className="discovery-status-row">
          <div className="discovery-state-stack" aria-live="polite">
            {projection.state !== "ready" ? (
              <div
                className={`discovery-state-notice ${projection.state}`}
                role={projection.state === "failed" ? "alert" : "status"}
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
              <span className="status-pill warn">
                {projection.rejectedRecordCount > 0
                  ? tr(locale, "discovery.state.rejected", {
                      count: String(projection.rejectedRecordCount),
                    })
                  : label(locale, "discovery.state.degraded")}
              </span>
            ) : null}
            {staleResults ? (
              <span className="status-pill warn">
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
              <small>
                {tr(locale, "discovery.last_attempt", {
                  time: formatTimestamp(locale, projection.lastAttemptUnixMs),
                })}
              </small>
            ) : null}
            <small>
              {tr(locale, "discovery.source.detail", {
                source: label(locale, `discovery.source.${projection.source}`),
              })}
            </small>
            {projection.metrics.request_attempts > 0 ? (
              <small>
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
                onClick={() => onRequestAction("retry_discovery_index")}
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
  showPath = true,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
  showPath?: boolean;
}) {
  const columns = useMemo<ColumnDef<NodePeerSnapshot>[]>(
    () => [
      {
        header: label(locale, "field.node_name"),
        accessorKey: "peer_id",
        cell: ({ row }) => (
          <span className="peer-name">
            {resolveNodeDisplayName(snapshot, row.original.peer_id) ??
              label(locale, "common.unknown")}
          </span>
        ),
      },
      {
        header: "IPv4",
        accessorKey: "virtual_ipv4",
        cell: (cell) => <code>{String(cell.getValue() ?? "—")}</code>,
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
      ...(showPath
        ? [
            {
              header: label(locale, "network.peer.path"),
              accessorKey: "last_tx_path",
              cell: ({ row }) => {
                const path = peerConnectionPath(snapshot, row.original);
                if (!path) return "—";
                return label(locale, `network.peer.path.${path}`);
              },
            } as ColumnDef<NodePeerSnapshot>,
          ]
        : []),
    ],
    [locale, showPath, snapshot],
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

// label() 对缺失键返回“暂不可用”，会盖掉原始动作/对象名；这里直接查共享目录，
// 缺键时退回后端原值，保证活动表能读懂。
// 中文界面统一写成「2026年12月15日 10:47:17」；其它语言交给 Intl 输出本地格式。
// 日期与时刻分开返回，表格里分行排列，窄列也不会把整串时间挤成一团。
const activityDateFormatters = new Map<Locale, Intl.DateTimeFormat>();
const activityClockFormatters = new Map<Locale, Intl.DateTimeFormat>();

function pair(value: number): string {
  return String(value).padStart(2, "0");
}

function activityTimeParts(
  locale: Locale,
  unixMs: number,
): { date: string; clock: string } {
  const moment = new Date(unixMs);
  if (locale === "zh-CN") {
    return {
      date: `${moment.getFullYear()}年${pair(moment.getMonth() + 1)}月${pair(moment.getDate())}日`,
      clock: `${pair(moment.getHours())}:${pair(moment.getMinutes())}:${pair(moment.getSeconds())}`,
    };
  }
  let dateFormatter = activityDateFormatters.get(locale);
  if (!dateFormatter) {
    dateFormatter = new Intl.DateTimeFormat(locale, {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    });
    activityDateFormatters.set(locale, dateFormatter);
  }
  let clockFormatter = activityClockFormatters.get(locale);
  if (!clockFormatter) {
    clockFormatter = new Intl.DateTimeFormat(locale, {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    });
    activityClockFormatters.set(locale, clockFormatter);
  }
  return {
    date: dateFormatter.format(moment),
    clock: clockFormatter.format(moment),
  };
}

function formatActivityTime(locale: Locale, unixMs: number): string {
  const parts = activityTimeParts(locale, unixMs);
  return `${parts.date} ${parts.clock}`;
}

function activityLocalizedValue(
  locale: Locale,
  keys: string[],
  fallback: string,
): string {
  for (const key of keys) {
    const text = i18n().t(locale, key);
    if (text && text !== key) return text;
  }
  return fallback;
}

function activityActionLabel(entry: ActivityEntry, locale: Locale): string {
  const translated = activityLocalizedValue(
    locale,
    [
      `activity.action.${entry.action}`,
      `action.${entry.action.replace(/\./g, "_")}`,
    ],
    "",
  );
  if (translated) return translated;
  return activityActionFallback(entry.action, locale);
}

function activityObjectKindLabel(kind: string, locale: Locale): string {
  return activityLocalizedValue(locale, [`activity.object_kind.${kind}`], kind);
}

function activityActorRoleLabel(role: string, locale: Locale): string {
  return activityLocalizedValue(locale, [`activity.role.${role}`], role);
}

function activityReasonLabel(reason: string, locale: Locale): string {
  return activityLocalizedValue(locale, [`activity.reason.${reason}`], reason);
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

const ACTIVITY_CATEGORY_TONE: Record<string, string> = {
  user_activity: "neutral",
  system_event: "neutral",
  security_event: "warn",
  operation_failure: "bad",
};

const ACTIVITY_SEVERITY_TONE: Record<string, string> = {
  info: "neutral",
  notice: "neutral",
  warning: "warn",
  critical: "bad",
};

const ACTIVITY_OUTCOME_TONE: Record<string, string> = {
  succeeded: "good",
  failed: "bad",
  denied: "warn",
};

/// 节点 ID 是内部技术细节：界面优先显示节点名称（本机显示名 → 拓扑显示名 →
/// 对端地址），全部缺失时才退回原始标识。
const ACTIVITY_RANGE_PRESETS = ["", "today", "7d", "30d", "custom"] as const;

function activityDateInputValue(unixMs: number): string {
  const date = new Date(unixMs);
  const month = `${date.getMonth() + 1}`.padStart(2, "0");
  const day = `${date.getDate()}`.padStart(2, "0");
  return `${date.getFullYear()}-${month}-${day}`;
}

function resolveNodeDisplayName(
  snapshot: NodeSnapshot,
  reference: string | null | undefined,
): string | null {
  const raw = reference?.trim();
  if (!raw) return null;
  const bare = raw.startsWith("node_") ? raw.slice(5) : raw;
  const identity = snapshot.identity;
  if (
    identity?.node_id &&
    [identity.node_id, `node_${identity.node_id}`].includes(raw)
  ) {
    return identity.display_name?.trim() || null;
  }
  const node = (snapshot.topology?.nodes ?? []).find(
    (item) =>
      item.node_id === raw ||
      item.node_id === bare ||
      `node_${item.node_id}` === raw,
  );
  if (node?.display_name?.trim()) return node.display_name.trim();
  const peer = (snapshot.peers ?? []).find(
    (item) =>
      item.peer_id === raw ||
      item.peer_id === bare ||
      `node_${item.peer_id}` === raw,
  );
  // 节点上报的显示名优先；只有确实拿不到名字时才退回地址，
  // 避免"节点名称"位置出现一串 IP。
  if (peer?.display_name?.trim()) return peer.display_name.trim();
  const membership = (snapshot.memberships ?? []).find(
    (item) =>
      item.node_id === raw ||
      item.node_id === bare ||
      `node_${item.node_id}` === raw,
  );
  if (membership?.display_name?.trim()) {
    return membership.display_name.trim();
  }
  if (peer) return peer.virtual_ipv4 || peer.virtual_ipv6 || null;
  return null;
}

function peerConnectionPath(
  snapshot: NodeSnapshot,
  peer: NodePeerSnapshot,
): "direct" | "relay" | null {
  if (!peer.online) return null;
  if (peer.last_tx_path) return peer.last_tx_path;
  if (peer.p2p_active) return "direct";
  const network = (snapshot.networks ?? []).find(
    (item) => item.name === peer.network_name,
  );
  const localAddresses = [network?.assigned_ipv4, network?.assigned_ipv6].filter(
    (address): address is string => Boolean(address),
  );
  const peerAddresses = [peer.virtual_ipv4, peer.virtual_ipv6].filter(
    (address): address is string => Boolean(address),
  );
  const now = snapshot.topology?.generated_at_unix_ms ?? Date.now();
  const relayed = (snapshot.relay_connections ?? []).some(
    (connection) =>
      connection.network_name === peer.network_name &&
      now - connection.last_seen_unix_ms <= 120_000 &&
      ((localAddresses.includes(connection.source_ip) &&
        peerAddresses.includes(connection.destination_ip)) ||
        (localAddresses.includes(connection.destination_ip) &&
          peerAddresses.includes(connection.source_ip))),
  );
  if (relayed) return "relay";
  return "relay";
}

function isLocalActivityActor(
  snapshot: NodeSnapshot,
  actor: string | null | undefined,
): boolean {
  const raw = actor?.trim();
  const local = snapshot.identity?.node_id?.trim();
  if (!raw || !local) return false;
  return raw === local || raw === `node_${local}`;
}

function activityActorName(
  snapshot: NodeSnapshot,
  actor: string | null | undefined,
  locale: Locale,
  reportedName?: string | null,
): string {
  const reported = reportedName?.trim();
  if (reported) return reported;
  const raw = actor?.trim();
  if (!raw) return label(locale, "common.unknown");
  // 解析不出名字时留空由调用方显示"未知"，不把裸 node_id 铺进表格。
  return resolveNodeDisplayName(snapshot, raw) ?? label(locale, "common.unknown");
}

function ActivityPage({
  snapshot,
  locale,
  onNavigate,
  activitySignals,
}: Pick<
  PageContentProps,
  "snapshot" | "locale" | "onNavigate" | "activitySignals"
>) {
  const [filters, setFilters] = useState<ActivityFilters>({
    ...EMPTY_ACTIVITY_FILTERS,
  });
  const [rangePreset, setRangePreset] = useState("");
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
    Boolean(rangePreset) ||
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
    setRangePreset("");
  };

  const applyRangePreset = (preset: string) => {
    setRangePreset(preset);
    if (!preset || preset === "custom") return;
    const dayMs = 86_400_000;
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    const span = preset === "7d" ? 6 : 29;
    setFromValue(activityDateInputValue(today.getTime() - span * dayMs));
    setToValue("");
  };

  return (
    <div className="page-stack activity-page">
      <div className="metric-grid activity-metrics">
        <div className="metric-card">
          <Activity size={20} />
          <span>{label(locale, "surface.metric.activity_total")}</span>
          <strong>{formatInteger(locale, entries.length)}</strong>
        </div>
        <div className="metric-card">
          <ShieldCheck size={20} />
          <span>{label(locale, "surface.metric.activity_security")}</span>
          <strong>{formatInteger(locale, counts.security)}</strong>
        </div>
        <div className="metric-card">
          <AlertTriangle size={20} />
          <span>{label(locale, "surface.metric.activity_failures")}</span>
          <strong>{formatInteger(locale, counts.failures)}</strong>
        </div>
        <div className="metric-card">
          <Server size={20} />
          <span>{label(locale, "surface.metric.activity_system")}</span>
          <strong>{formatInteger(locale, counts.system)}</strong>
        </div>
      </div>

      <section className="surface-card activity-filter-card">
        <div className="activity-filter-grid">
          <label>
            <span>{label(locale, "activity.filter.network")}</span>
            <Select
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
            </Select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.actor_role")}</span>
            <Select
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
            </Select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.category")}</span>
            <Select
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
            </Select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.severity")}</span>
            <Select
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
            </Select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.outcome")}</span>
            <Select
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
            </Select>
          </label>
          <label>
            <span>{label(locale, "activity.filter.range")}</span>
            <Select
              aria-label={label(locale, "activity.filter.range")}
              value={rangePreset}
              onChange={(event) => applyRangePreset(event.target.value)}
            >
              {ACTIVITY_RANGE_PRESETS.map((preset) => (
                <option key={preset || "all"} value={preset}>
                  {label(locale, `activity.range.${preset || "all"}`)}
                </option>
              ))}
            </Select>
          </label>
          <button
            className="secondary-button activity-filter-clear"
            type="button"
            disabled={!hasFilters}
            onClick={clearFilters}
          >
            {label(locale, "activity.filter.clear")}
          </button>
        </div>
        {rangePreset === "custom" ? (
          <div className="activity-range-fields">
            <DateRangeFields
              locale={locale}
              from={fromValue}
              to={toValue}
              fromLabel={label(locale, "activity.filter.from")}
              toLabel={label(locale, "activity.filter.to")}
              onChange={(from, to) => {
                setFromValue(from);
                setToValue(to);
              }}
            />
          </div>
        ) : null}
      </section>

      {notices.map((notice) => (
        <div
          className={`activity-sync-notice ${notice.tone}`}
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
            <h3>{label(locale, "surface.section.activity_timeline")}</h3>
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
          className="table-shell activity-timeline"
          ref={timelineRef}
          onScroll={(event) => {
            scrollTopRef.current = event.currentTarget.scrollTop;
          }}
        >
          {entries.length === 0 ? (
            <div className="empty-state">
              {label(locale, "surface.empty.activity")}
            </div>
          ) : filteredEntries.length === 0 ? (
            <div className="empty-state">
              {label(locale, "activity.empty.no_matches")}
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th scope="col">{label(locale, "activity.field.time")}</th>
                  <th scope="col">{label(locale, "activity.field.action")}</th>
                  <th scope="col">
                    {label(locale, "activity.filter.category")}
                  </th>
                  <th scope="col">{label(locale, "activity.field.object")}</th>
                  <th scope="col">{label(locale, "activity.field.actor")}</th>
                  <th scope="col">
                    {label(locale, "activity.filter.outcome")}
                  </th>
                  <th scope="col" className="activity-cell-link">
                    {label(locale, "activity.link.open_object")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {filteredEntries.map((entry) => {
                  const category = activityCategory(entry);
                  const timeParts = activityTimeParts(
                    locale,
                    entry.occurred_at_unix_ms,
                  );
                  const severity = activitySeverity(entry);
                  const objectKind = activityObjectKindLabel(
                    entry.object_kind ?? "",
                    locale,
                  );
                  const objectName = entry.object_id
                    ? resolveNodeDisplayName(snapshot, entry.object_id)
                    : null;
                  // 对象 ID 属于内部技术细节：单元格只显示可读名称，原始 id 留在 title 里。
                  const object = objectName
                    ? objectKind
                      ? `${objectKind} · ${objectName}`
                      : objectName
                    : objectKind || label(locale, "common.none");
                  const target = activityObjectTarget(snapshot, entry);
                  const actionLabel = activityActionLabel(entry, locale);
                  const summaryLabel = activitySummaryLabel(entry, locale);
                  return (
                    <tr
                      className="activity-row"
                      data-audit-id={entry.audit_id}
                      data-severity={severity}
                      title={entry.audit_id}
                      key={entry.audit_id}
                    >
                      <td
                        className="activity-cell-time"
                        data-label={label(locale, "activity.field.time")}
                      >
                        <time
                          className="activity-time"
                          dateTime={new Date(
                            entry.occurred_at_unix_ms,
                          ).toISOString()}
                          title={`${timeParts.date} ${timeParts.clock}`}
                        >
                          <span className="activity-time-date">
                            {timeParts.date}
                          </span>
                          <span className="activity-time-clock">
                            {timeParts.clock}
                          </span>
                        </time>
                      </td>
                      <td data-label={label(locale, "activity.field.action")}>
                        <strong>{actionLabel}</strong>
                        {summaryLabel && summaryLabel !== actionLabel ? (
                          <small className="activity-cell-detail">
                            {summaryLabel}
                          </small>
                        ) : null}
                        {entry.reason && entry.outcome !== "succeeded" ? (
                          <small className="activity-cell-detail">
                            {label(locale, "activity.field.reason")}：
                            {activityReasonLabel(entry.reason, locale)}
                          </small>
                        ) : null}
                      </td>
                      <td
                        className="activity-cell-category"
                        data-label={label(locale, "activity.filter.category")}
                      >
                        <span
                          className={`status-pill ${ACTIVITY_CATEGORY_TONE[category] ?? "neutral"}`}
                        >
                          {label(locale, `activity.category.${category}`)}
                        </span>
                        {severity === "warning" || severity === "critical" ? (
                          <span
                            className={`status-pill ${ACTIVITY_SEVERITY_TONE[severity] ?? "neutral"}`}
                          >
                            {label(locale, `activity.severity.${severity}`)}
                          </span>
                        ) : null}
                      </td>
                      <td
                        className="activity-cell-object"
                        data-label={label(locale, "activity.field.object")}
                        title={entry.object_id ?? ""}
                      >
                        {object}
                      </td>
                      <td data-label={label(locale, "activity.field.actor")}>
                        <span className="activity-cell-actor">
                          {activityActorName(snapshot, entry.actor, locale, entry.actor_display_name)}
                          <small
                            className={`activity-origin ${
                              isLocalActivityActor(snapshot, entry.actor)
                                ? "is-local"
                                : "is-network"
                            }`}
                          >
                            {label(
                              locale,
                              isLocalActivityActor(snapshot, entry.actor)
                                ? "activity.origin.local"
                                : "activity.origin.network",
                            )}
                          </small>
                        </span>
                        {entry.actor_role ? (
                          <small className="activity-cell-detail">
                            {activityActorRoleLabel(entry.actor_role, locale)}
                          </small>
                        ) : null}
                      </td>
                      <td data-label={label(locale, "activity.filter.outcome")}>
                        <span
                          className={`status-pill ${ACTIVITY_OUTCOME_TONE[entry.outcome] ?? "neutral"}`}
                        >
                          {label(locale, `activity.outcome.${entry.outcome}`)}
                        </span>
                      </td>
                      <td className="activity-cell-link">
                        {target ? (
                          <button
                            className="icon-button"
                            type="button"
                            aria-label={`${label(locale, "activity.link.open_object")}: ${object}`}
                            title={label(locale, "activity.link.open_object")}
                            onClick={() => {
                              onNavigate(target.pageId, target.networkName);
                            }}
                          >
                            <ChevronRight size={16} aria-hidden="true" />
                          </button>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}

const TRAFFIC_RATE_UNITS = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];

function formatRate(number: Intl.NumberFormat, bitsPerSecond: number | null) {
  if (bitsPerSecond === null) return "—";
  const scale = Math.min(
    TRAFFIC_RATE_UNITS.length - 1,
    Math.max(0, Math.floor(Math.log10(bitsPerSecond || 1) / 3)),
  );
  return `${number.format(bitsPerSecond / 1000 ** scale)} ${TRAFFIC_RATE_UNITS[scale]}`;
}

const TRAFFIC_PROTOCOL_LABELS: Record<number, string> = {
  1: "ICMP",
  6: "TCP",
  17: "UDP",
};

function Traffic({
  snapshot,
  locale,
  overviewSampledAt: sampledAt = null,
  overviewUnavailable: unavailable = false,
}: Omit<
  PageContentProps,
  "page" | "selectedNetwork" | "onSelectNetwork" | "onNavigate"
>) {
  const telemetry = useOverviewTelemetry(snapshot, sampledAt);
  const points = telemetry.points;
  const latest = points.at(-1);
  const peak = Math.max(
    0,
    ...points.map((point) => Math.max(point.download ?? 0, point.upload ?? 0)),
  );
  const measured = points.some(
    (point) => point.download !== null || point.upload !== null,
  );
  const graphState = peak > 0 ? "history" : measured ? "idle" : "unmeasured";
  const trafficNumber = useMemo(
    () => new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }),
    [locale],
  );
  const totals = sampledAt === null ? null : connectionTotals(snapshot.networks);
  const connections = [...(snapshot.connections ?? [])].sort(
    (a, b) => b.last_seen_unix_ms - a.last_seen_unix_ms,
  );
  const timeNumber = useMemo(
    () =>
      new Intl.DateTimeFormat(locale, {
        hour: "numeric",
        minute: "2-digit",
        second: "2-digit",
      }),
    [locale],
  );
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
      <TrafficAnalyticsPanel
        snapshot={snapshot}
        locale={locale}
        rateHistory={telemetry.rateHistory}
      />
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
      <section className="surface-card traffic-chart-card">
        <div className="overview-section-heading">
          <h3>{label(locale, "traffic.chart.title")}</h3>
          <span className="overview-window">
            {label(locale, "overview.graph.window")}
          </span>
        </div>
        <dl className="overview-series-legend">
          <div className="overview-series-download">
            <dt>
              <ArrowDownToLine size={15} aria-hidden="true" />
              {label(locale, "overview.metric.download")}
            </dt>
            <dd>
              {unavailable
                ? "—"
                : formatRate(trafficNumber, latest?.download ?? null)}
            </dd>
          </div>
          <div className="overview-series-upload">
            <dt>
              <ArrowUpFromLine size={15} aria-hidden="true" />
              {label(locale, "overview.metric.upload")}
            </dt>
            <dd>
              {unavailable
                ? "—"
                : formatRate(trafficNumber, latest?.upload ?? null)}
            </dd>
          </div>
        </dl>
        <div className="overview-plot-area" data-state={graphState}>
          <TrafficGraph
            points={points}
            peak={peak}
            measured={measured}
            number={trafficNumber}
            locale={locale}
          />
        </div>
        <div className="overview-volume">
          <span>{label(locale, "overview.metric.session_total")}</span>
          <div>
            <span>
              <ArrowDownToLine
                className="overview-series-download"
                size={13}
                aria-hidden="true"
              />
              <strong>{formatBytes(locale, totals?.download ?? 0)}</strong>
            </span>
            <span>
              <ArrowUpFromLine
                className="overview-series-upload"
                size={13}
                aria-hidden="true"
              />
              <strong>{formatBytes(locale, totals?.upload ?? 0)}</strong>
            </span>
          </div>
        </div>
      </section>
      <section className="surface-card">
        <div className="table-heading">
          <h3>{label(locale, "traffic.table.networks")}</h3>
          <span>{formatInteger(locale, snapshot.networks.length)}</span>
        </div>
        <div className="table-shell workspace-table">
          <table>
            <thead>
              <tr>
                <th>{label(locale, "field.network_name")}</th>
                <th>{label(locale, "traffic.row.tun_rx")}</th>
                <th>{label(locale, "traffic.row.tun_tx")}</th>
                <th>{label(locale, "traffic.row.p2p_rx")}</th>
                <th>{label(locale, "traffic.row.p2p_tx")}</th>
                <th>{label(locale, "traffic.row.connections")}</th>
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
                  <td>
                    {formatInteger(
                      locale,
                      connections.filter(
                        (entry) => entry.network_name === network.name,
                      ).length,
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <section className="surface-card">
        <div className="table-heading">
          <h3>{label(locale, "traffic.table.connections")}</h3>
          <span>{formatInteger(locale, connections.length)}</span>
        </div>
        <div className="table-shell workspace-table">
          <table>
            <thead>
              <tr>
                <th>{label(locale, "field.network_name")}</th>
                <th>{label(locale, "traffic.conn.source")}</th>
                <th>{label(locale, "traffic.conn.destination")}</th>
                <th>{label(locale, "traffic.conn.protocol")}</th>
                <th>{label(locale, "traffic.conn.bytes")}</th>
                <th>{label(locale, "traffic.conn.last_seen")}</th>
              </tr>
            </thead>
            <tbody>
              {connections.length === 0 ? (
                <tr>
                  <td className="traffic-conn-empty" colSpan={6}>
                    {label(locale, "traffic.conn.empty")}
                  </td>
                </tr>
              ) : (
                connections.map((entry, index) => (
                  <tr key={`${entry.network_name}-${entry.source_ip}-${entry.destination_ip}-${entry.last_seen_unix_ms}-${index}`}>
                    <td>{entry.network_name}</td>
                    <td>{entry.source_ip}</td>
                    <td>{entry.destination_ip}</td>
                    <td>
                      {TRAFFIC_PROTOCOL_LABELS[entry.protocol] ??
                        `IP ${entry.protocol}`}
                    </td>
                    <td>{formatBytes(locale, entry.bytes)}</td>
                    <td>{timeNumber.format(entry.last_seen_unix_ms)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function isValidIpOrCidr(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  const parts = trimmed.split("/");
  if (parts.length > 2) return false;
  const [ipPart, prefixPart] = parts;
  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ipPart) &&
    ipPart.split(".").every((octet) => {
      const n = Number(octet);
      return Number.isInteger(n) && n >= 0 && n <= 255;
    });
  const isIpv6 = !isIpv4 && ipPart.includes(":") && /^[0-9a-fA-F:]+$/.test(ipPart);
  if (!isIpv4 && !isIpv6) return false;
  if (prefixPart === undefined) return true;
  if (!/^\d+$/.test(prefixPart)) return false;
  const prefix = Number(prefixPart);
  return isIpv4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128;
}

function formatRateBps(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return "0 B/s";
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

function InternetExit({
  page,
  snapshot,
  selectedNetwork,
  locale,
  interactionBlocked,
  isActionPending,
  onSubmitAction,
}: PageContentProps) {
  const configs = snapshot.configuration?.networks ?? [];
  const action = page.actions.find((entry) => entry.id === "update_routing");
  const isZh = locale === "zh-CN";

  const allOptions = useMemo(() => {
    const items: Array<{
      networkName: string;
      networkId: string;
      peer: NodeSnapshot["peers"][number];
      name: string;
      avatar?: string;
      region?: string;
    }> = [];
    for (const cfg of configs) {
      const netName = cfg.network_name;
      const netId = networkContext(snapshot, netName).id;
      const res = snapshot.exit_selections?.find(
        (item) => item.network_id === netId,
      )?.resolution;
      const selectable = res?.selectable_exits ?? [];
      selectable.forEach((id, index) => {
        const peer = snapshot.peers.find(
          (item) =>
            item.network_name === netName &&
            item.online &&
            (item.peer_id === id || `node_${item.peer_id}` === id),
        );
        if (!peer) return;
        const topoNode = snapshot.topology?.nodes.find(
          (node) =>
            node.node_id === id || node.node_id === `node_${peer.peer_id}`,
        );
        const region = (snapshot.exit_node_regions ?? []).find(
          (entry) =>
            entry.network_id === netId &&
            (entry.node_id === peer.peer_id ||
              entry.node_id === `node_${peer.peer_id}`),
        )?.region;
        items.push({
          networkName: netName,
          networkId: netId ?? "",
          peer,
          name:
            topoNode?.display_name ||
            `${label(locale, "network.exit.node_fallback")} ${index + 1}`,
          avatar: topoNode?.avatar || undefined,
          region,
        });
      });
    }
    return items;
  }, [configs, locale, snapshot]);

  const activeConfig =
    configs.find((item) => item.routing_mode !== "mesh_only") ??
    configs.find((item) => item.network_name === selectedNetwork) ??
    configs[0];
  const activeNetworkName = activeConfig?.network_name ?? selectedNetwork;

  const currentExit = activeConfig?.exit_node
    ? allOptions.find(
        ({ peer, networkName }) =>
          networkName === activeNetworkName &&
          [
            peer.peer_id,
            `node_${peer.peer_id}`,
            peer.virtual_ipv4,
            peer.virtual_ipv6,
          ].includes(activeConfig.exit_node ?? ""),
      )
    : undefined;

  const [modeDraft, setModeDraft] = useState<NodeRoutingMode | null>(null);
  const [targetDraft, setTargetDraft] = useState<string | null>(null);
  const [directDraft, setDirectDraft] = useState<string[] | null>(null);
  const [proxyDraft, setProxyDraft] = useState<string[] | null>(null);
  const [directInput, setDirectInput] = useState("");
  const [proxyInput, setProxyInput] = useState("");
  const [cidrOpen, setCidrOpen] = useState(false);
  const [cidrError, setCidrError] = useState("");
  const [failure, setFailure] = useState("");
  const [applying, setApplying] = useState(false);
  const lastModeRef = useRef<NodeRoutingMode>("bypass_mainland");
  const [rateSeries, setRateSeries] = useState<Array<{ rx: number; tx: number }>>([]);
  const lastTrafficSampleRef = useRef<{
    peerId: string;
    ts: number;
    rx: number;
    tx: number;
  } | null>(null);

  useEffect(() => {
    if (applying || modeDraft === null) return;
    const modeMatched = activeConfig?.routing_mode === modeDraft;
    const targetMatched =
      modeDraft === "mesh_only" ||
      !targetDraft ||
      currentExit?.peer.peer_id === targetDraft;
    if (modeMatched && targetMatched) {
      setModeDraft(null);
      setTargetDraft(null);
      return;
    }
    const timer = window.setTimeout(() => {
      setModeDraft(null);
      setTargetDraft(null);
    }, 6000);
    return () => window.clearTimeout(timer);
  }, [
    applying,
    activeConfig?.routing_mode,
    currentExit?.peer.peer_id,
    modeDraft,
    targetDraft,
  ]);

  const activePeerId =
    targetDraft ??
    currentExit?.peer.peer_id ??
    allOptions[0]?.peer.peer_id ??
    "";
  const selectedOption =
    allOptions.find(({ peer }) => peer.peer_id === activePeerId) ??
    allOptions[0];
  const activePeer = selectedOption?.peer;
  const targetNetworkName = selectedOption?.networkName ?? activeNetworkName;
  const targetConfig =
    configs.find((item) => item.network_name === targetNetworkName) ??
    activeConfig;

  const activeRxBytes =
    (activePeer?.traffic.p2p_rx_bytes ?? 0) +
    (activePeer?.traffic.tun_rx_bytes ?? 0);
  const activeTxBytes =
    (activePeer?.traffic.p2p_tx_bytes ?? 0) +
    (activePeer?.traffic.tun_tx_bytes ?? 0);

  useEffect(() => {
    if (!activePeer) {
      lastTrafficSampleRef.current = null;
      setRateSeries([]);
      return;
    }
    const now = Date.now();
    const prev = lastTrafficSampleRef.current;
    if (!prev || prev.peerId !== activePeer.peer_id) {
      lastTrafficSampleRef.current = {
        peerId: activePeer.peer_id,
        ts: now,
        rx: activeRxBytes,
        tx: activeTxBytes,
      };
      return;
    }
    const elapsedSec = (now - prev.ts) / 1000;
    if (elapsedSec < 0.4) return;
    const rxRate = Math.max(0, (activeRxBytes - prev.rx) / elapsedSec);
    const txRate = Math.max(0, (activeTxBytes - prev.tx) / elapsedSec);
    lastTrafficSampleRef.current = {
      peerId: activePeer.peer_id,
      ts: now,
      rx: activeRxBytes,
      tx: activeTxBytes,
    };
    setRateSeries((items) => [...items.slice(-23), { rx: rxRate, tx: txRate }]);
  }, [activePeer?.peer_id, activeRxBytes, activeTxBytes]);

  if (!targetConfig || !action || !onSubmitAction) return null;
  const pending = isActionPending?.(action, {
    network_name: targetNetworkName,
  });
  const busy = Boolean(pending || applying);
  const submit = onSubmitAction;
  const mode = modeDraft ?? targetConfig.routing_mode;
  const configuredMode = targetConfig.routing_mode;
  const enabled = mode !== "mesh_only";
  const blocked = interactionBlocked
    ? label(locale, pageStateDefinition(interactionBlocked).titleKey)
    : blockReasonText(
        executionBlockReason(action, snapshot, targetNetworkName),
        locale,
      );
  const disabled = Boolean(blocked || busy);

  const directList = directDraft ?? targetConfig.direct_cidrs ?? [];
  const proxyList = proxyDraft ?? targetConfig.proxy_cidrs ?? [];
  const cidrDirty = directDraft !== null || proxyDraft !== null;
  const customRuleCount = directList.length + proxyList.length;

  const sessionState = snapshot.traffic_session?.state ?? "idle";
  const powerState: "off" | "connecting" | "on" | "blocked" = !enabled
    ? "off"
    : busy || sessionState === "connecting" || sessionState === "migrating"
      ? "connecting"
      : sessionState === "protected"
        ? "on"
        : sessionState === "fail_closed"
          ? "blocked"
          : "connecting";

  const statusText =
    powerState === "on"
      ? isZh
        ? "已连接"
        : "Connected"
      : powerState === "connecting"
        ? isZh
          ? "连接中"
          : "Connecting"
        : powerState === "blocked"
          ? isZh
            ? "连接受阻"
            : "Blocked"
          : isZh
            ? "点击连接"
            : "Tap to Connect";

  const peerRttMs =
    activePeer?.rtt_us != null ? Math.round(activePeer.rtt_us / 1000) : null;
  const rttTone = peerRttMs === null ? "muted" : latencyTone(peerRttMs);
  const latestRate = rateSeries[rateSeries.length - 1] ?? { rx: 0, tx: 0 };
  const maxSparkRate = Math.max(
    1024,
    ...rateSeries.map((point) => Math.max(point.rx, point.tx)),
  );
  const sparkPath = (pick: (point: { rx: number; tx: number }) => number) => {
    if (rateSeries.length < 2) return "";
    return rateSeries
      .map((point, idx) => {
        const x = (idx / Math.max(1, rateSeries.length - 1)) * 160;
        const y = 24 - (pick(point) / maxSparkRate) * 20;
        return `${idx === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  };

  async function apply(
    nextMode: NodeRoutingMode,
    nextTarget: string,
    nextNetworkName = targetNetworkName,
    overrides?: { directCidrs?: string[]; proxyCidrs?: string[] },
  ) {
    if (!action || !targetConfig || blocked || busy) return;
    if (nextMode !== "mesh_only" && !nextTarget) return;
    const netCfg =
      configs.find((item) => item.network_name === nextNetworkName) ??
      targetConfig;
    setFailure("");
    setCidrError("");
    setApplying(true);
    setModeDraft(nextMode);
    setTargetDraft(nextMode === "mesh_only" ? null : nextTarget);
    const nextDirect = overrides?.directCidrs ?? directList;
    const nextProxy = overrides?.proxyCidrs ?? proxyList;
    try {
      const result = await submit(
        action,
        {
          network_name: nextNetworkName,
          mode: nextMode,
          is_exit_node: netCfg.exit_node_enabled,
          ...(nextMode === "mesh_only" ? {} : { exit_node: nextTarget }),
          direct_cidrs: nextDirect.join(","),
          proxy_cidrs: nextProxy.join(","),
        },
        () => {},
      );
      if (result.outcome?.status === "rejected") {
        setModeDraft(null);
        setTargetDraft(null);
        setFailure(problemTextWithRecovery(result.outcome.data, locale));
      } else if (
        !result.outcome ||
        (result.operation && result.operation.state !== "succeeded")
      ) {
        setModeDraft(null);
        setTargetDraft(null);
        setFailure(
          label(
            locale,
            result.operation?.error?.message_key ??
              "common.operation_failed_generic",
          ),
        );
      } else {
        setDirectDraft(null);
        setProxyDraft(null);
      }
    } catch {
      setModeDraft(null);
      setTargetDraft(null);
      setFailure(label(locale, "common.operation_failed_generic"));
    } finally {
      setApplying(false);
    }
  }

  function addCidr(kind: "direct" | "proxy") {
    const raw = (kind === "direct" ? directInput : proxyInput).trim();
    if (!raw) return;
    if (!isValidIpOrCidr(raw)) {
      setCidrError(
        isZh
          ? `「${raw}」格式无效（示例：1.1.1.1 或 10.0.0.0/8）`
          : `Invalid IP or CIDR: "${raw}"`,
      );
      return;
    }
    setCidrError("");
    if (kind === "direct") {
      if (!directList.includes(raw)) {
        setDirectDraft([...directList, raw]);
      }
      setDirectInput("");
    } else {
      if (!proxyList.includes(raw)) {
        setProxyDraft([...proxyList, raw]);
      }
      setProxyInput("");
    }
  }

  function removeCidr(kind: "direct" | "proxy", value: string) {
    setCidrError("");
    if (kind === "direct") {
      setDirectDraft(directList.filter((item) => item !== value));
    } else {
      setProxyDraft(proxyList.filter((item) => item !== value));
    }
  }

  function toggle() {
    if (disabled) return;
    if (enabled) {
      if (configuredMode !== "mesh_only") {
        lastModeRef.current = configuredMode;
      }
      void apply("mesh_only", "", targetNetworkName);
      return;
    }
    const nextOpt = selectedOption ?? allOptions[0];
    if (!nextOpt) return;
    const nextMode: NodeRoutingMode =
      mode === "mesh_only" ? lastModeRef.current : mode;
    void apply(nextMode, nextOpt.peer.peer_id, nextOpt.networkName);
  }

  return (
    <div className="proxy-hiddify">
      <section className="proxy-center-stage">
        <button
          type="button"
          role="switch"
          aria-checked={enabled}
          aria-label={label(locale, "network.exit.switch_aria")}
          className={`proxy-orb is-${powerState}`}
          disabled={disabled || (!enabled && allOptions.length === 0)}
          onClick={toggle}
        >
          <span className="proxy-orb-ring" aria-hidden="true" />
          <span className="proxy-orb-core" aria-hidden="true">
            {powerState === "on" ? (
              <ShieldCheck size={44} strokeWidth={1.75} />
            ) : powerState === "blocked" ? (
              <AlertTriangle size={42} strokeWidth={1.75} />
            ) : (
              <Power size={44} strokeWidth={1.75} />
            )}
          </span>
        </button>

        <div className={`proxy-stage-status is-${powerState}`}>
          <span className="proxy-stage-dot" />
          <strong>{statusText}</strong>
        </div>

        <div className="proxy-telemetry-strip">
          <span className={`proxy-metric-pill is-${rttTone}`}>
            {activePeer?.p2p_active ? (
              <Wifi size={14} aria-hidden="true" />
            ) : (
              <RadioTower size={14} aria-hidden="true" />
            )}
            <span>{peerRttMs !== null ? `${peerRttMs} ms` : "—"}</span>
          </span>
          <span className="proxy-metric-pill is-rx">
            <ArrowDownToLine size={14} aria-hidden="true" />
            <span>{formatRateBps(latestRate.rx)}</span>
          </span>
          <span className="proxy-metric-pill is-tx">
            <ArrowUpFromLine size={14} aria-hidden="true" />
            <span>{formatRateBps(latestRate.tx)}</span>
          </span>
          {rateSeries.length >= 2 ? (
            <svg className="proxy-strip-spark" viewBox="0 0 160 26" aria-hidden="true">
              <path d={sparkPath((p) => p.rx)} className="proxy-spark-rx" />
              <path d={sparkPath((p) => p.tx)} className="proxy-spark-tx" />
            </svg>
          ) : null}
        </div>
      </section>

      <section className="proxy-block" aria-label={isZh ? "出口节点" : "Exit Nodes"}>
        {allOptions.length > 0 ? (
          <div className="proxy-node-list" role="listbox">
            {allOptions.map((option) => {
              const isSelected = selectedOption?.peer.peer_id === option.peer.peer_id;
              const isActive = enabled && isSelected;
              const region = regionDisplay(option.region, locale);
              const optRtt =
                option.peer.rtt_us != null
                  ? Math.round(option.peer.rtt_us / 1000)
                  : null;
              const optTone = optRtt === null ? "muted" : latencyTone(optRtt);
              return (
                <button
                  key={`${option.networkName}:${option.peer.peer_id}`}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  className={`proxy-node-row ${isActive ? "is-active" : isSelected ? "is-selected" : ""}`}
                  disabled={disabled}
                  onClick={() =>
                    void apply(
                      enabled ? mode : lastModeRef.current,
                      option.peer.peer_id,
                      option.networkName,
                    )
                  }
                >
                  <span className="proxy-avatar-flag">
                    {option.avatar ? (
                      <>
                        <img
                          src={option.avatar}
                          alt=""
                          className="proxy-avatar-img"
                        />
                        <span className="proxy-flag-badge">
                          <CountryFlag region={option.region} size="sm" />
                        </span>
                      </>
                    ) : (
                      <span className="proxy-avatar-flag-circle">
                        <CountryFlag region={option.region} size="lg" />
                      </span>
                    )}
                  </span>
                  <span className="proxy-node-meta">
                    <strong>{option.name}</strong>
                    <span>
                      {region.name || (isZh ? "自动识别中" : "Detecting")}
                      {region.code ? ` · ${region.code}` : ""}
                    </span>
                  </span>
                  <span className="proxy-node-right">
                    <span className={`proxy-rtt-tag is-${optTone}`}>
                      {optRtt !== null ? `${optRtt} ms` : "—"}
                    </span>
                    <span className={`proxy-check-dot ${isActive ? "is-on" : ""}`}>
                      {isActive ? <Check size={13} /> : null}
                    </span>
                  </span>
                </button>
              );
            })}
          </div>
        ) : (
          <div className="proxy-empty-flat">
            <Globe2 size={24} aria-hidden="true" />
            <span>{label(locale, "network.exit.no_nodes_title")}</span>
          </div>
        )}
      </section>

      <section className="proxy-block" aria-label={isZh ? "分流模式" : "Routing Mode"}>
        <div className="proxy-mode-bar">
          {(
            [
              ["bypass_mainland", isZh ? "智能分流 · 大陆直连" : "Smart · Bypass CN"],
              ["global_proxy", isZh ? "全局代理" : "Global"],
            ] as const
          ).map(([value, title]) => {
            const active = (enabled ? mode : lastModeRef.current) === value;
            return (
              <button
                key={value}
                type="button"
                className={`proxy-mode-btn ${active ? "is-selected" : ""}`}
                aria-pressed={active}
                disabled={disabled}
                onClick={() => {
                  lastModeRef.current = value;
                  if (enabled && selectedOption) {
                    void apply(
                      value,
                      selectedOption.peer.peer_id,
                      selectedOption.networkName,
                    );
                  }
                }}
              >
                {value === "bypass_mainland" ? (
                  <Globe2 size={16} aria-hidden="true" />
                ) : (
                  <Waypoints size={16} aria-hidden="true" />
                )}
                <span>{title}</span>
              </button>
            );
          })}
          <button
            type="button"
            className={`proxy-mode-btn proxy-rules-toggle ${cidrOpen || customRuleCount > 0 ? "is-selected" : ""}`}
            aria-expanded={cidrOpen}
            onClick={() => setCidrOpen((v) => !v)}
          >
            <Plus size={15} aria-hidden="true" />
            <span>
              {isZh ? "自定义 IP" : "Custom IP"}
              {customRuleCount > 0 ? ` (${customRuleCount})` : ""}
            </span>
          </button>
        </div>

        {cidrOpen ? (
          <div className="proxy-cidr-flat">
            <div className="proxy-cidr-col">
              <div className="proxy-cidr-label">
                <Waypoints size={14} aria-hidden="true" />
                <span>{isZh ? "强制走代理" : "Force Proxy"}</span>
              </div>
              <div className="proxy-cidr-input-row">
                <input
                  type="text"
                  value={proxyInput}
                  placeholder="1.1.1.1 / 8.8.8.0/24"
                  disabled={disabled}
                  onChange={(event) => setProxyInput(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter") {
                      event.preventDefault();
                      addCidr("proxy");
                    }
                  }}
                />
                <button
                  type="button"
                  className="secondary-button"
                  disabled={disabled || !proxyInput.trim()}
                  onClick={() => addCidr("proxy")}
                >
                  <Plus size={14} aria-hidden="true" />
                </button>
              </div>
              <div className="proxy-cidr-list">
                {proxyList.map((item) => (
                  <span key={item} className="proxy-cidr-chip is-proxy">
                    <code>{item}</code>
                    <button
                      type="button"
                      aria-label={item}
                      disabled={disabled}
                      onClick={() => removeCidr("proxy", item)}
                    >
                      <Trash2 size={12} aria-hidden="true" />
                    </button>
                  </span>
                ))}
              </div>
            </div>

            <div className="proxy-cidr-col">
              <div className="proxy-cidr-label">
                <Globe2 size={14} aria-hidden="true" />
                <span>{isZh ? "强制直连" : "Force Direct"}</span>
              </div>
              <div className="proxy-cidr-input-row">
                <input
                  type="text"
                  value={directInput}
                  placeholder="223.5.5.5 / 192.168.0.0/16"
                  disabled={disabled}
                  onChange={(event) => setDirectInput(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter") {
                      event.preventDefault();
                      addCidr("direct");
                    }
                  }}
                />
                <button
                  type="button"
                  className="secondary-button"
                  disabled={disabled || !directInput.trim()}
                  onClick={() => addCidr("direct")}
                >
                  <Plus size={14} aria-hidden="true" />
                </button>
              </div>
              <div className="proxy-cidr-list">
                {directList.map((item) => (
                  <span key={item} className="proxy-cidr-chip is-direct">
                    <code>{item}</code>
                    <button
                      type="button"
                      aria-label={item}
                      disabled={disabled}
                      onClick={() => removeCidr("direct", item)}
                    >
                      <Trash2 size={12} aria-hidden="true" />
                    </button>
                  </span>
                ))}
              </div>
            </div>

            {cidrError ? (
              <p className="form-error" role="alert">
                {cidrError}
              </p>
            ) : null}

            {cidrDirty ? (
              <div className="proxy-cidr-actions">
                <button
                  type="button"
                  className="primary-button"
                  disabled={disabled}
                  onClick={() =>
                    void apply(
                      mode,
                      selectedOption?.peer.peer_id ?? "",
                      targetNetworkName,
                      { directCidrs: directList, proxyCidrs: proxyList },
                    )
                  }
                >
                  <Check size={14} aria-hidden="true" />
                  {isZh ? "应用" : "Apply"}
                </button>
                <button
                  type="button"
                  className="secondary-button"
                  disabled={disabled}
                  onClick={() => {
                    setDirectDraft(null);
                    setProxyDraft(null);
                    setCidrError("");
                  }}
                >
                  {isZh ? "重置" : "Reset"}
                </button>
              </div>
            ) : null}
          </div>
        ) : null}
      </section>

      {failure || blocked ? (
        <p className="form-error" role="alert">
          {failure || blocked}
        </p>
      ) : null}
    </div>
  );
}

type NetworkInventoryEntry = ReturnType<typeof networkInventory>[number];

function MeshNetworkPage(props: PageContentProps) {
  const { snapshot, locale, onSubmitAction, manifestActions } = props;
  const inventory = networkInventory(snapshot);
  if (!inventory.length) return empty(label(locale, "common.no_data"));

  return (
    <div className="page-stack mesh-network-workspace">
      <div className="mesh-network-list">
        {inventory.map((entry) => (
          <div className="mesh-network-entry" key={entry.name}>
            <MeshNetworkCard
              snapshot={snapshot}
              locale={locale}
              entry={entry}
            />
            <RoutingDiagnostics
              snapshot={snapshot}
              locale={locale}
              networkName={entry.name}
              onSubmitAction={onSubmitAction}
              manifestActions={manifestActions}
            />
          </div>
        ))}
      </div>
    </div>
  );
}

function MeshNetworkCard({
  snapshot,
  locale,
  entry,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
  entry: NetworkInventoryEntry;
}) {
  const { name: networkName, network, status } = entry;
  const context = networkContext(snapshot, networkName);
  const config = context.config;
  const peers = snapshot.peers.filter(
    ({ network_name }) => network_name === networkName,
  );
  const boundary = snapshot.topology?.boundaries.find(
    (item) =>
      (context.id && item.network_id === context.id) ||
      item.name === networkName,
  );
  const memberNodes = context.id
    ? (snapshot.topology?.nodes ?? []).filter((node) =>
        node.networks.some((item) => item.network_id === context.id),
      )
    : [];
  const totalMembers = boundary?.member_count ?? (memberNodes.length || null);
  const hasPresence = memberNodes.length > 0;
  const onlineMembers = memberNodes.filter((node) =>
    node.networks.some(
      (item) =>
        item.network_id === context.id && item.presence.state === "online",
    ),
  ).length;
  const tone = statusTone(status ?? "unknown");
  const role = context.role
    ? label(locale, `join_request.role.${context.role}`)
    : "—";
  const capabilities = [...context.capabilities];

  return (
    <section className="surface-card mesh-network-card">
      <div className="card-heading">
        <div className="mesh-network-title">
          <Network size={20} aria-hidden="true" />
          <div className="mesh-network-title-copy">
            <h2>{networkName}</h2>
            {context.profile?.purpose ? (
              <p>{context.profile.purpose}</p>
            ) : null}
          </div>
        </div>
        <span className={`status-pill ${tone}`}>
          {label(
            locale,
            status ? `status.network.${status}` : "common.unknown",
          )}
        </span>
      </div>
      <div className="mesh-network-table">
        <dl className="mesh-network-facts">
        <div className="mesh-network-fact">
          <dt>{label(locale, "routing.workspace.interface_name")}</dt>
          <dd>
            <code>{network?.tun_name || config?.tun_name || "—"}</code>
          </dd>
        </div>
        <div className="mesh-network-fact">
          <dt>IPv4</dt>
          <dd>
            <code>{network?.assigned_ipv4 || "—"}</code>
          </dd>
        </div>
        <div className="mesh-network-fact">
          <dt>IPv6</dt>
          <dd>
            <code>{network?.assigned_ipv6 || "—"}</code>
          </dd>
        </div>
        <div className="mesh-network-fact">
          <dt>{label(locale, "routing.workspace.mtu")}</dt>
          <dd>{config?.mtu || "—"}</dd>
        </div>
        <div className="mesh-network-fact">
          <dt>{label(locale, "network.discovery.members")}</dt>
          <dd>
            {totalMembers == null
              ? "—"
              : formatInteger(locale, totalMembers)}
          </dd>
        </div>
        <div className="mesh-network-fact">
          <dt>{label(locale, "mesh_network.connected_peers")}</dt>
          <dd>
            {hasPresence ? formatInteger(locale, onlineMembers) : "—"}
          </dd>
        </div>
        <div className="mesh-network-fact">
          <dt>{label(locale, "field.membership_role")}</dt>
          <dd>{role}</dd>
        </div>
        <div className="mesh-network-fact">
          <dt>{label(locale, "discovery.result.capabilities")}</dt>
          <dd className="mesh-network-capabilities">
            {capabilities.length
              ? capabilities.map((kind) => {
                  const Icon =
                    {
                      coordinator: RadioTower,
                      relay: Waypoints,
                      exit: DoorOpen,
                      file: FileText,
                    }[kind] ?? Server;
                  const text = label(locale, `capability.${kind}`);
                  return (
                    <span
                      key={kind}
                      className="mesh-network-capability"
                      title={text}
                      aria-label={text}
                    >
                      <Icon size={16} aria-hidden="true" />
                    </span>
                  );
                })
              : "—"}
          </dd>
        </div>
        <div className="mesh-network-fact">
          <dt>{label(locale, "overview.metric.uptime")}</dt>
          <dd>
            {network
              ? formatDuration(locale, network.uptime_secs)
              : "—"}
          </dd>
        </div>
        </dl>
        <div className="mesh-network-peers">
          {peers.length ? (
            <Peers
              snapshot={{ ...snapshot, peers }}
              locale={locale}
              showPath={false}
            />
          ) : (
            <p className="empty-copy">
              {label(locale, "mesh_network.no_peers")}
            </p>
          )}
        </div>
      </div>
    </section>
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
    <section className="surface-card" aria-labelledby="exit-governance-title">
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
                  <div className="state-notice warn" role="status">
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
                      <small></small>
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
                                  )}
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


type RoutingProbeState =
  | { state: "pending" }
  | { state: "result"; rttMs: number | null; direct: boolean; timedOut: boolean }
  | { state: "message"; text: string };

function RoutingDiagnostics({
  snapshot,
  locale,
  networkName,
  onSubmitAction,
  manifestActions,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
  networkName: string;
  onSubmitAction?: PageContentProps["onSubmitAction"];
  manifestActions?: PageContentProps["manifestActions"];
}) {
  const [routeFilter, setRouteFilter] = useState<
    "all" | "virtual" | "interface" | "peer"
  >("all");
  const [probeStates, setProbeStates] = useState<
    Record<string, RoutingProbeState>
  >({});
  const [probingAll, setProbingAll] = useState(false);

  const { network } =
    networkInventory(snapshot).find(({ name }) => name === networkName) ?? {};
  const context = networkContext(snapshot, networkName);
  const config = context.config;
  const interfaceName = network?.tun_name || config?.tun_name || "—";
  const peers = snapshot.peers.filter(
    ({ network_name }) => network_name === networkName,
  );
  const auto = label(locale, "routing.workspace.route_auto");
  type RouteRow = {
    destination: string;
    kind: "virtual" | "interface" | "peer";
    nextHop: string;
    source: string;
  };
  const routes: RouteRow[] = [];
  if (config?.virtual_network) {
    routes.push({
      destination: config.virtual_network,
      kind: "virtual",
      nextHop: interfaceName,
      source: auto,
    });
  }
  if (network?.assigned_ipv4) {
    routes.push({
      destination: `${network.assigned_ipv4}/32`,
      kind: "interface",
      nextHop: interfaceName,
      source: auto,
    });
  }
  if (network?.assigned_ipv6) {
    routes.push({
      destination: `${network.assigned_ipv6}/128`,
      kind: "interface",
      nextHop: interfaceName,
      source: auto,
    });
  }
  for (const peer of peers) {
    if (peer.virtual_ipv4) {
      routes.push({
        destination: `${peer.virtual_ipv4}/32`,
        kind: "peer",
        nextHop: interfaceName,
        source: auto,
      });
    }
    if (peer.virtual_ipv6) {
      routes.push({
        destination: `${peer.virtual_ipv6}/128`,
        kind: "peer",
        nextHop: interfaceName,
        source: auto,
      });
    }
  }
  const routeCounts = {
    all: routes.length,
    virtual: routes.filter(({ kind }) => kind === "virtual").length,
    interface: routes.filter(({ kind }) => kind === "interface").length,
    peer: routes.filter(({ kind }) => kind === "peer").length,
  };
  const visibleRoutes =
    routeFilter === "all"
      ? routes
      : routes.filter(({ kind }) => kind === routeFilter);
  const routeFilters: Array<
    ["all" | "virtual" | "interface" | "peer", string]
  > = [
    ["all", "routing.workspace.filter.all"],
    ["virtual", "routing.workspace.route_virtual"],
    ["interface", "routing.workspace.route_interface"],
    ["peer", "routing.workspace.route_peer"],
  ];
  const probeAction = manifestActions?.find(({ id }) => id === "probe_peer");
  const probeBlock = probeAction
    ? executionBlockReason(probeAction, snapshot, networkName)
    : null;
  const canProbe = Boolean(probeAction && onSubmitAction && !probeBlock);
  const probeBlockedText = probeBlock
    ? blockReasonText(probeBlock, locale)
    : probeAction
      ? ""
      : label(locale, "routing.workspace.probe_unavailable");
  const noOnlinePeer = peers.every((peer) => !peer.online);

  async function probePeer(peer: NodePeerSnapshot) {
    if (!probeAction || !onSubmitAction || probeBlock) return;
    const target = peer.virtual_ipv4 || peer.virtual_ipv6 || peer.peer_id;
    const key = `${peer.network_name}:${peer.peer_id}`;
    setProbeStates((current) => ({ ...current, [key]: { state: "pending" } }));
    try {
      const submission = await onSubmitAction(
        probeAction,
        { network_name: networkName, target, timeout_ms: "1500" },
        () => {},
      );
      const outcome = submission.outcome;
      if (!outcome) {
        setProbeStates((current) => ({
          ...current,
          [key]: {
            state: "message",
            text: label(locale, "routing.workspace.probe_failed"),
          },
        }));
        return;
      }
      if (outcome.status === "probe") {
        const { rtt_us, p2p_active, timed_out } = outcome.data;
        setProbeStates((current) => ({
          ...current,
          [key]: {
            state: "result",
            rttMs: rtt_us == null ? null : rtt_us / 1000,
            direct: p2p_active,
            timedOut: timed_out,
          },
        }));
        return;
      }
      setProbeStates((current) => ({
        ...current,
        [key]: { state: "message", text: outcomeSummary(outcome, locale) },
      }));
    } catch (error) {
      setProbeStates((current) => ({
        ...current,
        [key]: {
          state: "message",
          text:
            error instanceof Error && error.message
              ? error.message
              : label(locale, "routing.workspace.probe_failed"),
        },
      }));
    }
  }

  async function probeAll() {
    if (probingAll) return;
    setProbingAll(true);
    try {
      for (const peer of peers) {
        if (peer.online) await probePeer(peer);
      }
    } finally {
      setProbingAll(false);
    }
  }

  return (
    <div className="routing-diagnostics">
      <section
        className="surface-card routing-table-card"
        aria-labelledby="network-routing-table-title"
      >
        <div className="card-heading">
          <div>
            <h3 id="network-routing-table-title">
              {label(locale, "routing.workspace.routes_title")}
            </h3>
            <p>{label(locale, "routing.workspace.routes_description")}</p>
          </div>
          <span className="count-badge">
            {formatInteger(locale, visibleRoutes.length)}
          </span>
        </div>
        <div
          className="policy-mode-switch routing-filter"
          role="group"
          aria-label={label(locale, "routing.workspace.filter.label")}
        >
          {routeFilters.map(([value, key]) => {
            const active = routeFilter === value;
            return (
              <button
                key={value}
                type="button"
                className={active ? "active" : ""}
                aria-pressed={active}
                onClick={() => setRouteFilter(value)}
              >
                {label(locale, key)}
                <span className="routing-filter-count">
                  {formatInteger(locale, routeCounts[value])}
                </span>
              </button>
            );
          })}
        </div>
        {visibleRoutes.length ? (
          <div className="table-shell">
            <table>
              <thead>
                <tr>
                  <th>{label(locale, "routing.workspace.destination")}</th>
                  <th>{label(locale, "routing.workspace.route_kind")}</th>
                  <th>{label(locale, "routing.workspace.next_hop")}</th>
                  <th>{label(locale, "routing.workspace.route_source")}</th>
                </tr>
              </thead>
              <tbody>
                {visibleRoutes.map((route, index) => (
                  <tr key={`${route.kind}-${route.destination}-${index}`}>
                    <td>
                      <code>{route.destination}</code>
                    </td>
                    <td>
                      <span
                        className={`routing-kind routing-kind-${route.kind}`}
                      >
                        {label(locale, `routing.workspace.route_${route.kind}`)}
                      </span>
                    </td>
                    <td>
                      <code>{route.nextHop}</code>
                    </td>
                    <td>{route.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="empty-copy">{label(locale, "common.no_data")}</p>
        )}
      </section>

      <section
        className="surface-card routing-table-card"
        aria-labelledby="network-routing-path-title"
      >
        <div className="card-heading">
          <div>
            <h3 id="network-routing-path-title">
              {label(locale, "routing.workspace.path_title")}
            </h3>
            <p>{label(locale, "routing.workspace.path_description")}</p>
          </div>
          <div className="routing-path-actions">
            <span className="status-pill neutral">
              {label(locale, "routing.workspace.path_policy")}
            </span>
            {probeAction ? (
              <button
                type="button"
                className="secondary-button"
                disabled={!canProbe || probingAll || noOnlinePeer}
                title={
                  probeBlockedText ||
                  (noOnlinePeer
                    ? label(locale, "routing.workspace.probe_offline")
                    : undefined)
                }
                onClick={() => void probeAll()}
              >
                <RadioTower size={14} aria-hidden="true" />
                {label(
                  locale,
                  probingAll
                    ? "routing.workspace.probing"
                    : "routing.workspace.probe_all",
                )}
              </button>
            ) : null}
          </div>
        </div>
        {peers.length ? (
          <PeerTransportTable
            snapshot={{ ...snapshot, peers }}
            locale={locale}
            renderAction={
              probeAction
                ? (peer) => {
                    const key = `${peer.network_name}:${peer.peer_id}`;
                    const probe = probeStates[key];
                    const offline = !peer.online;
                    const pending = probe?.state === "pending";
                    return (
                      <div className="routing-probe">
                        <button
                          type="button"
                          className="secondary-button"
                          disabled={
                            !canProbe || offline || pending || probingAll
                          }
                          title={
                            probeBlockedText ||
                            (offline
                              ? label(locale, "routing.workspace.probe_offline")
                              : undefined)
                          }
                          onClick={() => void probePeer(peer)}
                        >
                          {label(
                            locale,
                            pending
                              ? "routing.workspace.probing"
                              : "routing.workspace.probe",
                          )}
                        </button>
                        {probe?.state === "result" ? (
                          <small className="routing-probe-result">
                            {probe.timedOut
                              ? label(
                                  locale,
                                  "routing.workspace.probe_timeout",
                                )
                              : probe.rttMs == null
                                ? label(
                                    locale,
                                    probe.direct
                                      ? "routing.workspace.path_direct"
                                      : "routing.workspace.path_relay",
                                  )
                                : tr(locale, "routing.workspace.probe_result", {
                                    rtt: probe.rttMs.toFixed(1),
                                    path: label(
                                      locale,
                                      probe.direct
                                        ? "routing.workspace.path_direct"
                                        : "routing.workspace.path_relay",
                                    ),
                                  })}
                          </small>
                        ) : probe?.state === "message" ? (
                          <small className="routing-probe-result">
                            {probe.text}
                          </small>
                        ) : null}
                      </div>
                    );
                  }
                : undefined
            }
          />
        ) : (
          <p className="empty-copy">{label(locale, "mesh_network.no_peers")}</p>
        )}
        {probeBlockedText ? (
          <p className="muted-copy">{probeBlockedText}</p>
        ) : null}
      </section>
    </div>
  );
}

function NetworkExitPage(props: PageContentProps) {
  const {
    snapshot,
    locale,
    selectedNetwork,
    onSelectNetwork,
    page,
  } = props;
  const configs = snapshot.configuration?.networks ?? [];
  const networkName = configs.some(
    (item) => item.network_name === selectedNetwork,
  )
    ? selectedNetwork
    : configs[0]?.network_name;
  if (!networkName)
    return (
      <div className="proxy-page">
        <div className="proxy-empty">
          <Globe2 size={28} aria-hidden="true" />
          <strong>{label(locale, "network.exit.no_nodes_title")}</strong>
        </div>
      </div>
    );
  const canEdit =
    page.actions.some((entry) => entry.id === "update_routing") &&
    Boolean(props.onSubmitAction);
  return (
    <div className="proxy-page">
      {canEdit ? (
        <InternetExit {...props} selectedNetwork={networkName} />
      ) : (
        <div className="proxy-empty-flat">
          <ShieldCheck size={28} aria-hidden="true" />
          <strong>{label(locale, "network.exit.read_only")}</strong>
        </div>
      )}
    </div>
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
      aria-labelledby="exit-connection-summary-title"
    >
      <div className="card-heading">
        <h3 id="exit-connection-summary-title">
          {label(locale, "exit_summary.title")}
        </h3>
        <span className={`status-pill ${traffic.tone}`}>{traffic.label}</span>
      </div>
      <p className="muted-copy">{label(locale, "exit_summary.hint")}</p>
      <dl className="detail-list" data-traffic-state={traffic.id}>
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
  const exitCheckState = diagnostics?.checks.find(
    (check) => check.layer === "exit",
  )?.state;
  const exitMeasured =
    healthAssessment &&
    (healthAssessment.observed_at_unix_ms || health?.evidence?.length);
  const leakMeasured =
    leakAssessment && leak && (leak.generated_at_unix_ms ?? 0) > 0;
  return (
    <section className="surface-card" aria-labelledby="exit-quality-title">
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
        <div className="empty-state">
          <strong>{label(locale, "exit_quality.not_run")}</strong>
          <span>{label(locale, "exit_quality.not_run_detail")}</span>
        </div>
      ) : (
        <dl className="detail-list">
          <div>
            <dt>{label(locale, "exit_quality.completed_at")}</dt>
            <dd>{formatTimestamp(locale, diagnostics.completed_at_unix_ms)}</dd>
          </div>
          <div>
            <dt>{label(locale, "exit_quality.health")}</dt>
            <dd>
              {exitMeasured
                ? `${label(locale, `diagnostic.exit_health.state.${healthAssessment.state}`)} · ${evidenceFreshnessLabel(locale, healthAssessment.observed_at_unix_ms, health?.max_age_ms)}`
                : label(
                    locale,
                    exitCheckState === "failed"
                      ? "exit_quality.no_result_failed"
                      : "exit_quality.not_run",
                  )}
            </dd>
          </div>
          <div>
            <dt>{label(locale, "exit_quality.leak")}</dt>
            <dd>
              {leakMeasured
                ? `${label(locale, `diagnostic.leak_detection.state.${leakAssessment.state}`)} · ${evidenceFreshnessLabel(locale, leak.generated_at_unix_ms, leak.max_age_ms)}`
                : label(locale, "exit_quality.not_run")}
            </dd>
          </div>
        </dl>
      )}
      {peers.length > 0 ? (
        <div className="exit-governance-candidates">
          <h5>{label(locale, "exit_quality.peers")}</h5>
          {peers.map(({ candidate, peer }) => (
            <div
              className={`exit-governance-candidate ${
                peer.online && peer.p2p_healthy ? "good" : "bad"
              }`}
              key={`${peer.network_name}:${peer.peer_id}`}
            >
              <div className="exit-governance-candidate-heading">
                <span>
                  {peer.network_name} ·{" "}
                  {peer.display_name?.trim() ||
                    label(locale, "topology.node.unnamed")}
                </span>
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
          ))}
        </div>
      ) : null}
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
    <section className="surface-card" aria-labelledby="exit-activity-title">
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

// 字节类限额统一走 formatBytes，避免直接铺开上百位的原始字节数。
function relayLimitBytes(locale: Locale, value?: number | null): string {
  return value === undefined || value === null
    ? label(locale, "relay.limit.none")
    : formatBytes(locale, value);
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
    ["max_bytes", relayLimitBytes(locale, limits.max_bytes)],
    ["max_cpu_percent", relayLimitValue(locale, limits.max_cpu_percent, "%")],
    [
      "max_memory_bytes",
      relayLimitBytes(locale, limits.max_memory_bytes),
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
        <h4>{label(locale, "surface.section.relay_limits")}</h4>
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

function relayAuthorizationLabel(health: RelayHealthSnapshot): string {
  switch (health.reason_code) {
    case "relay.authorization_not_configured":
    case "relay.authorization_denied":
    case "relay.policy_unavailable":
      return health.reason_code;
    default:
      return health.authorization_valid
        ? "relay.authorization.valid"
        : "relay.authorization.invalid";
  }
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
        data-network={networkName}
        data-relay-health={health.status}
      >
        <div className="card-heading">
          <h3>{label(locale, "surface.section.relay_health")}</h3>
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
              {label(locale, relayAuthorizationLabel(health))}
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
        </dl>
        {health.issues.length > 0 ? (
          <div className="state-notice warn">
            <AlertTriangle size={17} aria-hidden="true" />
            <div>
              <strong>{label(locale, "surface.section.relay_issues")}</strong>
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
      <section className="surface-card" data-network={networkName}>
        <div className="card-heading">
          <h4>{label(locale, "surface.section.relay_usage")}</h4>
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
  nodeNames,
}: {
  locale: Locale;
  decision: RelayAuthorizationDiagnostic;
  nodeNames?: (nodeId: string) => string | null;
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
    >
      <div className="relay-governance-event-heading">
        <strong title={decision.node_id}>
          {nodeNames?.(decision.node_id) ?? decision.node_id}
        </strong>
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
  nodeNames,
}: {
  locale: Locale;
  networkName: string;
  audit: RelayAuthorizationAuditSnapshot;
  nodeNames?: (nodeId: string) => string | null;
}) {
  return (
    <section className="surface-card" data-network={networkName}>
      <div className="card-heading">
        <h3>{label(locale, "surface.section.relay_authorization")}</h3>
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
        <p className="state-notice warn">
          {label(locale, "relay.authorization.truncated")}
        </p>
      ) : null}
      {audit.decisions.length === 0 ? (
        <p className="empty-copy">
          {label(locale, "surface.empty.relay_authorization")}
        </p>
      ) : (
        <ol className="relay-governance-events">
          {audit.decisions.map((decision) => (
            <RelayAuthorizationDecision
              key={decision.node_id}
              locale={locale}
              decision={decision}
              nodeNames={nodeNames}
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
    <section className="surface-card" data-network={networkName}>
      <div className="card-heading">
        <h3>{label(locale, "surface.section.relay_governance")}</h3>
        <span className="status-pill neutral">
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
          />
        </label>
        <button
          type="button"
          className="secondary-button"
          onClick={() => setNodeFilter("")}
          disabled={nodeFilter.length === 0}
        >
          {label(locale, "relay.governance.node_filter.clear")}
        </button>
      </div>
      {normalizedNodeFilter ? (
        <p className="muted-copy">
          {tr(locale, "relay.governance.node_filter.matches", {
            node_id: normalizedNodeFilter,
            matched: formatInteger(locale, filteredEvents.length),
          })}
        </p>
      ) : null}
      {audit.dropped_events > 0 ? (
        <p className="state-notice warn">
          {tr(locale, "relay.governance.dropped", {
            dropped: formatInteger(locale, audit.dropped_events),
          })}
        </p>
      ) : null}
      {filteredEvents.length > visibleEvents.length ? (
        <p className="muted-copy">
          {tr(locale, "relay.governance.bounded", {
            shown: formatInteger(locale, visibleEvents.length),
            total: formatInteger(locale, filteredEvents.length),
          })}
        </p>
      ) : null}
      {visibleEvents.length === 0 ? (
        <p className="empty-copy">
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
    if (!networkId || !onExport || pending) return;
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
    } catch {
      setExportFailure(label(locale, "relay.durable_audit.failed"));
    } finally {
      setPending(false);
    }
  }

  return (
    <section
      className="surface-card"
      data-network={networkName}
      aria-busy={pending}
    >
      <div className="card-heading">
        <h3>{label(locale, "surface.section.relay_durable_audit")}</h3>
        <span className="status-pill neutral">
          {label(locale, "relay.durable_audit.persistent")}
        </span>
      </div>
      <p className="muted-copy">{label(locale, "relay.durable_audit.hint")}</p>
      <p className="muted-copy">
        {networkId
          ? tr(locale, "relay.durable_audit.scope", {
              network_id: networkId,
            })
          : unavailableReason}
      </p>
      <form onSubmit={(event) => void submitExport(event)}>
        <DateRangeFields
          locale={locale}
          from={fromValue}
          to={toValue}
          fromLabel={label(locale, "relay.durable_audit.from")}
          toLabel={label(locale, "relay.durable_audit.to")}
          disabled={!networkId || !onExport || pending}
          onChange={(from, to) => {
            setFromValue(from);
            setToValue(to);
            clearFeedback();
          }}
        />
        {validationFailure ? (
          <p className="form-error" role="alert">
            {validationFailure}
          </p>
        ) : null}
        {exportFailure ? (
          <p className="form-error" role="alert">
            {exportFailure}
          </p>
        ) : null}
        <button
          className="primary-button"
          type="submit"
          disabled={!networkId || !onExport || pending}
        >
          {pending
            ? label(locale, "relay.durable_audit.exporting")
            : label(locale, "relay.durable_audit.export")}
        </button>
        {!networkId || !onExport ? (
          <p className="state-notice warn">{unavailableReason}</p>
        ) : null}
        {receipt ? (
          <div className="form-success" role="status">
            {receipt.record_count === 0 ? (
              <p>{label(locale, "relay.durable_audit.empty_success")}</p>
            ) : (
              <p>
                {tr(locale, "relay.durable_audit.success", {
                  records: formatInteger(locale, receipt.record_count),
                })}
              </p>
            )}
            <code>{receipt.filename}</code>
          </div>
        ) : null}
      </form>
    </section>
  );
}

// 中继转发连接：只列本机实际转发过的会话，IP 与字节数属于运行事实，不做节点身份推断。
function RelayConnectionsTable({
  locale,
  networkName,
  connections,
}: {
  locale: Locale;
  networkName: string;
  connections: Array<{
    bytes: number;
    destination_ip: string;
    last_seen_unix_ms: number;
    network_name: string;
    source_ip: string;
  }>;
}) {
  const rows = connections.slice(0, 20);
  return (
    <section
      className="surface-card"
      data-network={networkName}
      aria-labelledby="relay-connections-title"
    >
      <div className="card-heading">
        <h3 id="relay-connections-title">
          {label(locale, "surface.section.relay_connections")}
        </h3>
        <span>{tr(locale, "relay.connections.count", { count: String(connections.length) })}</span>
      </div>
      <div className="table-shell">
        <table>
          <thead>
            <tr>
              <th scope="col">{label(locale, "relay.connections.network")}</th>
              <th scope="col">{label(locale, "relay.connections.source")}</th>
              <th scope="col">{label(locale, "relay.connections.destination")}</th>
              <th scope="col" className="numeric">
                {label(locale, "relay.connections.bytes")}
              </th>
              <th scope="col">{label(locale, "field.last_seen")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row, index) => (
              <tr key={`${row.source_ip}-${row.destination_ip}-${row.last_seen_unix_ms}-${index}`}>
                <td>{row.network_name}</td>
                <td className="mono">{row.source_ip}</td>
                <td className="mono">{row.destination_ip}</td>
                <td className="numeric">{formatBytes(locale, row.bytes)}</td>
                <td>{formatTimestamp(locale, row.last_seen_unix_ms)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {connections.length > rows.length ? (
        <p className="muted-copy">
          {tr(locale, "relay.connections.truncated", { count: String(rows.length) })}
        </p>
      ) : null}
    </section>
  );
}

function RelayCapabilityDetails({
  snapshot,
  locale,
  onExportRelayAudit,
  onToggleRelay,
  relayPending,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
  onExportRelayAudit?: (
    request: RelayAuditExportRequest,
  ) => Promise<RelayAuditExportReceipt>;
  onToggleRelay(networkName: string, enabled: boolean): void;
  relayPending: boolean;
}) {
  const services = snapshot.embedded_services ?? [];
  const relayGuidance = (
    <section className="surface-card" aria-labelledby="relay-host-title">
      <div className="card-heading">
        <h3 id="relay-host-title">
          {label(locale, "runtime.section.services")}
        </h3>
        <span>{label(locale, "relay.host.column_hint")}</span>
      </div>
      {snapshot.networks.length === 0 ? (
        <p className="empty-copy">{label(locale, "runtime.empty.networks")}</p>
      ) : (
        <div className="table-shell">
          <table>
            <thead>
              <tr>
                <th scope="col">{label(locale, "field.network_name")}</th>
                <th scope="col">{label(locale, "field.relay_role")}</th>
                <th scope="col">{label(locale, "field.relay_port")}</th>
                <th scope="col">
                  {label(locale, "surface.section.relay_health")}
                </th>
                <th scope="col">{label(locale, "field.relay_action")}</th>
              </tr>
            </thead>
            <tbody>
              {snapshot.networks.map((network) => {
                const service = services.find(
                  (item) => item.network_name === network.name,
                );
                const hosted = Boolean(service);
                const relayEnabled = network.roles.includes("relay");
                const health = service?.relay_health;
                return (
                  <tr key={network.name}>
                    <td>{network.name}</td>
                    <td>
                      <span
                        className={`status-pill ${relayEnabled ? "good" : "neutral"}`}
                      >
                        {label(
                          locale,
                          relayEnabled ? "common.enabled" : "common.disabled",
                        )}
                      </span>
                      {services.length > 0 ? (
                        <small className="contribution-note">
                          {label(
                            locale,
                            hosted
                              ? "relay.host.here"
                              : "relay.host.other_node",
                          )}
                        </small>
                      ) : null}
                    </td>
                    <td className="numeric">
                      {/* 中继端口来自内嵌服务快照，网络快照本身不带该字段。 */}
                      {(network as { relay_port?: number }).relay_port
                        ? String((network as { relay_port?: number }).relay_port)
                        : label(locale, "common.not_available")}
                    </td>
                    <td>
                      <span
                        className={`status-pill ${health ? relayHealthTone(health.status) : "neutral"}`}
                      >
                        {health
                          ? label(locale, `relay.health.${health.status}`)
                          : label(locale, "relay.health.unknown")}
                      </span>
                    </td>
                    <td>
                      {/* 中继由本机承载，只有托管该网络内嵌服务的节点可以切换；
                          其余情况由动作面板按 blocked.relay_not_hosted 说明原因。 */}
                      <button
                        type="button"
                        className="secondary-button"
                        disabled={!hosted || relayPending}
                        onClick={() =>
                          onToggleRelay(network.name, !relayEnabled)
                        }
                      >
                        <Power size={15} aria-hidden="true" />
                        {label(
                          locale,
                          relayEnabled
                            ? "runtime.contribution.turn_off"
                            : "runtime.contribution.turn_on",
                        )}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted-copy">{label(locale, "capability.relay.hint")}</p>
    </section>
  );
  if (services.length === 0) {
    return (
      <>
        <section className="surface-card">
          <p className="empty-copy">
            {label(locale, "surface.empty.embedded_services")}
          </p>
        </section>
        {relayGuidance}
      </>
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
              data-network={service.network_name}
            >
              <div className="card-heading">
                <h3>{label(locale, "surface.section.relay_health")}</h3>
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
          {(snapshot.relay_connections ?? []).some(
            (row) => row.network_name === service.network_name,
          ) ? (
            <RelayConnectionsTable
              locale={locale}
              networkName={service.network_name}
              connections={(snapshot.relay_connections ?? []).filter(
                (row) => row.network_name === service.network_name,
              )}
            />
          ) : null}
          {service.relay_authorization ? (
            <RelayAuthorizationDetails
              locale={locale}
              networkName={service.network_name}
              audit={service.relay_authorization}
              nodeNames={(nodeId) => resolveNodeDisplayName(snapshot, nodeId)}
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
      {relayGuidance}
    </>
  );
}

// 连接页的底层传输明细：路径、端点、质量与分链路流量都来自节点自报的 peer 事实，
// 名称解析失败时显示地址而不是裸 peer_id。
function PeerTransportTable({
  snapshot,
  locale,
  renderAction,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
  renderAction?: (peer: NodePeerSnapshot) => ReactNode;
}) {
  const peers = snapshot.peers ?? [];
  return (
    <>
      {peers.length === 0 ? (
        <p className="empty-copy">{label(locale, "peer.transport.empty")}</p>
      ) : (
        <div className="table-shell">
          <table>
            <thead>
              <tr>
                <th scope="col">{label(locale, "field.node_name")}</th>
                <th scope="col">{label(locale, "field.network_name")}</th>
                <th scope="col">{label(locale, "network.peer.path")}</th>
                <th scope="col">{label(locale, "peer.transport.endpoints")}</th>
                <th scope="col">{label(locale, "peer.transport.quality")}</th>
                <th scope="col">{label(locale, "peer.transport.traffic")}</th>
                <th scope="col">{label(locale, "common.runtime_status")}</th>
                {renderAction ? (
                  <th scope="col">{label(locale, "common.operation")}</th>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {peers.map((peer) => {
                const name =
                  resolveNodeDisplayName(snapshot, peer.peer_id) ??
                  peer.virtual_ipv4 ??
                  peer.virtual_ipv6 ??
                  label(locale, "common.unknown");
                const path = peerConnectionPath(snapshot, peer);
                const endpoints = (peer.endpoints ?? []).slice(0, 2);
                const lossPct = (peer.loss_rate * 100).toFixed(1);
                return (
                  <tr key={`${peer.network_name}-${peer.peer_id}`}>
                    <td>
                      <strong>{name}</strong>
                      <small className="contribution-note">
                        {peer.virtual_ipv4 || peer.virtual_ipv6}
                      </small>
                    </td>
                    <td>{peer.network_name}</td>
                    <td>
                      <span
                        className={`status-pill ${path === "direct" ? "good" : "neutral"}`}
                      >
                        {path
                          ? label(locale, `network.peer.path.${path}`)
                          : "—"}
                      </span>
                    </td>
                    <td className="mono">
                      {endpoints.length > 0
                        ? endpoints.join(label(locale, "common.list_separator"))
                        : label(locale, "common.not_available")}
                    </td>
                    <td>
                      <div className="transport-metrics">
                        <span>
                          {peer.rtt_us == null
                            ? label(locale, "common.not_available")
                            : tr(locale, "peer.rtt", {
                                value: (peer.rtt_us / 1000).toFixed(1),
                              })}
                        </span>
                        <small>
                          {peer.rtt_variation_us == null
                            ? label(locale, "peer.transport.jitter_unknown")
                            : tr(locale, "peer.transport.jitter", {
                                value: (peer.rtt_variation_us / 1000).toFixed(1),
                              })}
                          {" · "}
                          {tr(locale, "peer.loss", { value: lossPct })}
                          {peer.loss_probe_count
                            ? tr(locale, "peer.transport.probes", {
                                count: String(peer.loss_probe_count),
                              })
                            : ""}
                        </small>
                      </div>
                    </td>
                    <td>
                      <div className="transport-metrics">
                        <span>
                          {tr(locale, "peer.transport.down_up", {
                            down: formatBytes(locale, peer.traffic.p2p_rx_bytes),
                            up: formatBytes(locale, peer.traffic.p2p_tx_bytes),
                          })}
                        </span>
                        <small>
                          {tr(locale, "peer.transport.tun", {
                            down: formatBytes(locale, peer.traffic.tun_rx_bytes),
                            up: formatBytes(locale, peer.traffic.tun_tx_bytes),
                          })}
                          {peer.traffic.error_count
                            ? tr(locale, "peer.transport.errors", {
                                count: String(peer.traffic.error_count),
                              })
                            : ""}
                        </small>
                      </div>
                    </td>
                    <td>
                      <span className={`status-pill ${peer.online ? "good" : "bad"}`}>
                        {label(
                          locale,
                          peer.online ? "status.peer.online" : "status.peer.offline",
                        )}
                      </span>
                      {!peer.p2p_healthy && peer.online ? (
                        <small className="contribution-note">
                          {label(locale, "peer.health.unhealthy")}
                        </small>
                      ) : null}
                    </td>
                    {renderAction ? <td>{renderAction(peer)}</td> : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted-copy">{label(locale, "peer.transport.hint")}</p>
    </>
  );
}

function CapabilityPage({
  snapshot,
  locale,
  kind,
  recentDiagnostics,
  page,
  manifestActions,
  onSubmitAction,
  onRequestAction,
  onExportRelayAudit,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
  kind: "exit" | "relay";
  recentDiagnostics: NodeDiagnosticsSnapshot | null;
  page: NodeUiPage;
  manifestActions?: NodeUiAction[];
  onSubmitAction?: TopologyActionSubmit;
  onRequestAction(
    actionId: string,
    values?: Record<string, string | number | boolean>,
  ): void;
  onExportRelayAudit?: (
    request: RelayAuditExportRequest,
  ) => Promise<RelayAuditExportReceipt>;
}) {
  const [pendingAction, setPendingAction] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    text: string;
    error: boolean;
  } | null>(null);
  const findAction = (actionId: string) =>
    page.actions.find((entry) => entry.id === actionId) ??
    manifestActions?.find((entry) => entry.id === actionId);
  async function runAction(
    actionId: string,
    values: ActionValues,
    successKey: string,
  ): Promise<void> {
    const action = findAction(actionId);
    if (!action || !onSubmitAction || pendingAction) return;
    setPendingAction(actionId);
    setFeedback(null);
    try {
      const result = await onSubmitAction(action, values, () => {});
      if (result.outcome?.status === "rejected") {
        setFeedback({
          text: problemTextWithRecovery(result.outcome.data, locale),
          error: true,
        });
        return;
      }
      if (
        !result.outcome ||
        (result.operation && result.operation.state !== "succeeded")
      ) {
        setFeedback({
          text: label(
            locale,
            result.operation?.error?.message_key ??
              "common.operation_failed_generic",
          ),
          error: true,
        });
        return;
      }
      setFeedback({ text: label(locale, successKey), error: false });
    } catch {
      setFeedback({
        text: label(locale, "common.operation_failed_generic"),
        error: true,
      });
    } finally {
      setPendingAction(null);
    }
  }
  const capability = snapshot.capabilities?.capabilities.find(
    (item) => item.kind === kind,
  );
  // 能力清单缺项时，中继的实际状态以内嵌服务健康为准，避免标题写"暂不可用"
  // 而下方健康卡显示"运行中"的自相矛盾。
  const relayRunning =
    kind === "relay" &&
    (snapshot.embedded_services ?? []).some(
      (service) => service.relay_health?.lifecycle === "running",
    );
  const capabilityState =
    relayRunning &&
    (capability === undefined ||
      capability.state === "unknown" ||
      capability.state === "unavailable" ||
      capability.state === "disabled")
      ? "enabled"
      : (capability?.state ?? "unknown");
  const localExit = kind === "exit" ? snapshot.local_exit : undefined;
  const localExitStage = localExit?.stage ?? "disabled";
  const activeClients = localExit?.active_clients ?? 0;
  const totalClients = localExit?.total_clients ?? 0;
  // 本机不具备退出服务条件时，页面只说明原因，不再铺开空的连接/质量/治理卡片。
  const exitBlocked =
    kind === "exit" &&
    (snapshot.exit_node_capabilities?.supported === false ||
      capability?.state === "unsupported");
  const exitBlockedReasons = (
    snapshot.exit_node_capabilities?.unsupported_reasons ?? []
  ).map((reason) => label(locale, `exit_node.unsupported_reason.${reason}`));
  const exitCapable = snapshot.exit_node_capabilities?.supported === true;
  const exitOn =
    snapshot.local_exit?.owner_exit_enabled ??
    snapshot.networks.some((network) => network.roles.includes("exit_node"));
  return (
    <div className="page-stack">
      <section className="surface-card capability-feature">
        <div
          className={`feature-icon ${statusTone(capabilityState)}`}
        >
          {kind === "exit" ? <DoorOpen size={26} /> : <RadioTower size={26} />}
        </div>
        <div>
          <span>
            {label(locale, kind === "exit" ? "page.exit_node" : "page.relay")}
          </span>
          <h2>
            {label(locale, `status.capability.${capabilityState}`)}
          </h2>
        </div>
      </section>
      {kind === "exit" ? (
        <section
          className="surface-card runtime-contribution"
          aria-labelledby="exit-switch-title"
        >
          <div className="card-heading">
            <h3 id="exit-switch-title">
              {label(locale, "action.set_local_exit_capability")}
            </h3>
            {exitBlocked ? (
              <span className="status-pill bad">
                {label(
                  locale,
                  `status.capability.${capability?.state ?? "unknown"}`,
                )}
              </span>
            ) : null}
          </div>
          <p className="muted-copy">
            {label(locale, "capability.exit.switch_hint")}
          </p>
          <div className="contribution-row contribution-row--plain">
            <div>
              <strong>
                {label(locale, "surface.local_exit.owner_intent")}
              </strong>
              <small>
                {label(locale, exitOn ? "common.enabled" : "common.disabled")}
              </small>
            </div>
            <button
              type="button"
              className={exitOn ? "secondary-button" : "primary-button"}
              disabled={!exitCapable || pendingAction !== null}
              title={
                exitBlocked && exitBlockedReasons.length > 0
                  ? exitBlockedReasons.join(
                      label(locale, "common.list_separator"),
                    )
                  : undefined
              }
              onClick={() => {
                void runAction(
                  "set_local_exit_capability",
                  { enabled: !exitOn },
                  exitOn
                    ? "node.functions.shared_off_feedback"
                    : "node.functions.shared_on_feedback",
                );
              }}
            >
              <Power size={15} aria-hidden="true" />
              {label(
                locale,
                exitOn
                  ? "runtime.contribution.turn_off"
                  : "runtime.contribution.turn_on",
              )}
            </button>
          </div>
        </section>
      ) : null}
      {kind === "exit" && exitBlocked ? (
        <section className="surface-card" aria-labelledby="exit-blocked-title">
          <div className="card-heading">
            <h3 id="exit-blocked-title">
              {label(locale, "features.platform")}
            </h3>
            <span>
              {snapshot.exit_node_capabilities?.platform ?? "unknown"}
            </span>
          </div>
          {exitBlockedReasons.length > 0 ? (
            <ul className="reason-list">
              {exitBlockedReasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
          ) : (
            <p className="empty-copy">{label(locale, "common.unknown")}</p>
          )}
          <p className="muted-copy">
            {label(locale, "capability.exit.blocked_hint")}
          </p>
        </section>
      ) : null}
      {kind === "exit" && localExit && !exitBlocked ? (
        <section
          className="surface-card"
          aria-labelledby="local-exit-status-title"
        >
          <div className="card-heading">
            <h3 id="local-exit-status-title">
              {label(locale, "surface.section.local_exit_status")}
            </h3>
            <span className={`status-pill ${localExitTone(localExitStage)}`}>
              {label(locale, `surface.local_exit.stage.${localExitStage}`)}
            </span>
          </div>
          <dl className="detail-list">
            <div>
              <dt>{label(locale, "surface.local_exit.owner_intent")}</dt>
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
              <dt>{label(locale, "surface.local_exit.stage")}</dt>
              <dd>
                {label(locale, `surface.local_exit.stage.${localExitStage}`)}
              </dd>
            </div>
            <div>
              <dt>
                {label(locale, "surface.local_exit.network_authorization")}
              </dt>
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
              <dt>{label(locale, "surface.local_exit.health")}</dt>
              <dd>
                {label(
                  locale,
                  localExit.healthy
                    ? "surface.local_exit.healthy"
                    : "surface.local_exit.unhealthy",
                )}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "surface.local_exit.clients")}</dt>
              <dd
                data-active-clients={activeClients}
                data-total-clients={totalClients}
              >
                {tr(locale, "surface.local_exit.clients_detail", {
                  active_clients: String(activeClients),
                  total_clients: String(totalClients),
                })}
              </dd>
            </div>
            <div>
              <dt>{label(locale, "surface.local_exit.last_transition")}</dt>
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
            <div className="state-notice danger" role="alert">
              <AlertTriangle size={17} aria-hidden="true" />
              <div>
                <strong>{label(locale, "surface.local_exit.problem")}</strong>
                <p>{problemText(localExit.problem, locale)}</p>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}
      {kind === "exit" && !exitBlocked ? (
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
      {kind === "exit" && snapshot.exit_node_capabilities && !exitBlocked ? (
        <section className="surface-card">
          <div className="card-heading">
            <h3>{label(locale, "features.platform")}</h3>
            <span>{snapshot.exit_node_capabilities.platform}</span>
          </div>
          <div className="capability-grid">
            {[
              [
                label(locale, "features.forwarding_ipv4"),
                snapshot.exit_node_capabilities.ipv4_forwarding,
              ],
              [
                label(locale, "features.forwarding_ipv6"),
                snapshot.exit_node_capabilities.ipv6_forwarding,
              ],
              ["NAT", snapshot.exit_node_capabilities.nat],
              [
                label(locale, "features.cleanup"),
                snapshot.exit_node_capabilities.cleanup,
              ],
            ].map(([name, enabled]) => (
              <div
                className={`capability ${enabled ? "good" : "bad"}`}
                key={String(name)}
              >
                <span className="capability-dot" />
                <div>
                  <strong>{name}</strong>
                  <span>
                    {label(
                      locale,
                      enabled ? "features.available" : "features.unavailable",
                    )}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : null}
      {kind === "relay" ? (
        <RelayCapabilityDetails
          snapshot={snapshot}
          locale={locale}
          onExportRelayAudit={onExportRelayAudit}
          relayPending={pendingAction !== null}
          onToggleRelay={(networkName, enabled) => {
            void runAction(
              "set_relay_role",
              {
                network_name: networkName,
                role: "relay",
                enabled,
              },
              enabled
                ? "node.functions.relay_on_feedback"
                : "node.functions.relay_off_feedback",
            );
          }}
        />
      ) : null}
      {feedback ? (
        <div
          className={`state-notice ${feedback.error ? "danger" : ""}`}
          role="status"
        >
          {feedback.text}
        </div>
      ) : null}
    </div>
  );
}

const NODE_LOG_LIMIT = 256; // 与 crates/client/src/node/runtime_metadata.rs 保持一致

function Logs({
  snapshot,
  locale,
}: Omit<
  PageContentProps,
  "page" | "selectedNetwork" | "onSelectNetwork" | "onNavigate"
>) {
  const parentRef = useRef<HTMLDivElement>(null);
  const entries = snapshot.logs;
  // TanStack Virtual uses the same intentional unstable-callback API as Table.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: entries.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 38,
    overscan: 12,
  });
  return (
    <section className="surface-card log-card">
      <div className="card-heading">
        <div>
          <h2>{label(locale, "logs.stream_heading")}</h2>
          <p className="card-subtitle">
            {tr(locale, "logs.count_hint", {
              count: entries.length,
              limit: NODE_LOG_LIMIT,
            })}
          </p>
        </div>
      </div>
      {entries.length === 0 ? (
        empty(label(locale, "common.no_data"))
      ) : (
        <div className="log-table">
          <div className="log-row log-row-head">
            <span>{label(locale, "logs.column.level")}</span>
            <span>{label(locale, "logs.column.time")}</span>
            <span>{label(locale, "logs.column.target")}</span>
            <span>{label(locale, "logs.column.message")}</span>
          </div>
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
                    <span className={`log-level ${entry.level}`}>
                      {label(locale, `logs.level.${entry.level}`)}
                    </span>
                    <time
                      className="log-time"
                      dateTime={new Date(entry.unix_ms).toISOString()}
                    >
                      {formatActivityTime(locale, entry.unix_ms)}
                    </time>
                    <code className="log-target" title={entry.target}>
                      {entry.target}
                    </code>
                    <p className="log-message" title={entry.message}>
                      {entry.message}
                    </p>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </section>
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
            {nodeAvatarImage(identity.avatar) ? (
              <img src={nodeAvatarImage(identity.avatar) ?? ""} alt="" />
            ) : (
              nodeAvatarEmoji(identity.avatar) ?? <KeyRound size={28} />
            )}
          </div>
          <div className="identity-copy">
            <span>{label(locale, "node.identity.title")}</span>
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

function OwnerPasswordSettings({
  locale,
  configured,
}: {
  locale: Locale;
  configured: boolean;
}) {
  const queryClient = useQueryClient();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [pending, setPending] = useState(false);
  const [feedback, setFeedback] = useState<{
    key: string;
    error: boolean;
  } | null>(null);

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
      setFeedback({
        key: clear
          ? "owner_auth.password.cleared"
          : "owner_auth.password.saved",
        error: false,
      });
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
    <form
      className="owner-password-form"
      onSubmit={(event) => {
        event.preventDefault();
        void changePassword(false);
      }}
    >
      {configured && (
        <label className="form-field">
          <span>{label(locale, "owner_auth.password.current")}</span>
          <input
            type="password"
            autoComplete="current-password"
            value={current}
            required
            onChange={(event) => setCurrent(event.target.value)}
          />
        </label>
      )}
      <label className="form-field">
        <span>{label(locale, "owner_auth.password.new")}</span>
        <input
          type="password"
          autoComplete="new-password"
          value={next}
          required
          onChange={(event) => setNext(event.target.value)}
        />
      </label>
      <label className="form-field">
        <span>{label(locale, "owner_auth.password.repeat")}</span>
        <input
          type="password"
          autoComplete="new-password"
          value={confirmation}
          required
          onChange={(event) => setConfirmation(event.target.value)}
        />
      </label>
      {feedback && (
        <p
          className={feedback.error ? "form-error" : undefined}
          role={feedback.error ? "alert" : "status"}
        >
          {label(locale, feedback.key)}
        </p>
      )}
      <div className="dialog-actions">
        {configured && (
          <button
            className="secondary-button"
            type="button"
            disabled={pending}
            onClick={() => void changePassword(true)}
          >
            <KeyRound size={16} /> {label(locale, "owner_auth.password.clear")}
          </button>
        )}
        <button className="primary-button" type="submit" disabled={pending}>
          <Check size={16} />{" "}
          {label(
            locale,
            configured
              ? "owner_auth.password.change"
              : "owner_auth.password.set",
          )}
        </button>
      </div>
    </form>
  );
}

function BackgroundRange({
  id,
  labelText,
  value,
  min,
  max,
  step,
  disabled,
  display,
  onChange,
}: {
  id: string;
  labelText: string;
  value: number;
  min: number;
  max: number;
  step: number;
  disabled: boolean;
  display: string;
  onChange: (value: number) => void;
}) {
  return (
    <label
      className={`preference-row background-range${disabled ? " is-disabled" : ""}`}
      htmlFor={id}
    >
      <span>{labelText}</span>
      <span className="background-range-control">
        <input
          id={id}
          type="range"
          min={min}
          max={max}
          step={step}
          value={value}
          disabled={disabled}
          onChange={(event) => onChange(Number(event.target.value))}
        />
        <output htmlFor={id}>{display}</output>
      </span>
    </label>
  );
}

function BackgroundSettingsPanel({ locale }: { locale: Locale }) {
  const { settings, imageUrl, ready } = useBackground();
  const [error, setError] = useState<
    "invalid" | "too_large" | "persist_failed" | null
  >(null);
  const hasImage = imageUrl !== null;

  async function handleFile(file: File | undefined) {
    if (!file) return;
    setError(null);
    try {
      await setBackgroundImage(file);
    } catch (cause) {
      const code = cause instanceof Error ? cause.message : "persist_failed";
      setError(
        code === "invalid" || code === "too_large" ? code : "persist_failed",
      );
    }
  }

  return (
    <div className="background-settings">
      <div className="background-picker">
        <div className="background-preview" aria-hidden="true">
          {imageUrl ? (
            <img src={imageUrl} alt="" />
          ) : (
            <ImageIcon size={22} />
          )}
        </div>
        <div className="background-picker-copy">
          <strong>
            {hasImage
              ? settings.imageName ||
                label(locale, "settings.background.image_selected")
              : label(locale, "settings.background.none")}
          </strong>
          <small>
            {ready
              ? label(locale, "settings.background.hint")
              : label(locale, "common.loading")}
          </small>
        </div>
        <div className="background-picker-actions">
          <label className="secondary-button background-upload">
            <Upload size={15} aria-hidden="true" />
            {label(
              locale,
              hasImage
                ? "settings.background.replace"
                : "settings.background.choose",
            )}
            <input
              type="file"
              accept="image/*"
              onChange={(event) => {
                const file = event.target.files?.[0];
                event.target.value = "";
                void handleFile(file);
              }}
            />
          </label>
          {hasImage ? (
            <button
              type="button"
              className="secondary-button"
              onClick={() => {
                setError(null);
                void clearBackground();
              }}
            >
              <Trash2 size={15} aria-hidden="true" />
              {label(locale, "settings.background.clear")}
            </button>
          ) : null}
        </div>
      </div>
      {error ? (
        <p className="form-error" role="alert">
          {label(
            locale,
            error === "invalid"
              ? "error.background_invalid"
              : error === "too_large"
                ? "error.background_too_large"
                : "error.background_persist_failed",
          )}
        </p>
      ) : null}
      <div className="background-range-heading">
        <strong>{label(locale, "settings.background.range")}</strong>
        <small>{label(locale, "settings.background.range_hint")}</small>
      </div>
      <label className="preference-row">
        <span>{label(locale, "settings.background.fit")}</span>
        <Select
          value={settings.fit}
          disabled={!hasImage}
          onChange={(event) =>
            updateBackgroundSettings({
              fit: event.target.value as BackgroundFit,
            })
          }
        >
          <option value="cover">
            {label(locale, "settings.background.fit.cover")}
          </option>
          <option value="contain">
            {label(locale, "settings.background.fit.contain")}
          </option>
          <option value="stretch">
            {label(locale, "settings.background.fit.stretch")}
          </option>
        </Select>
      </label>
      <BackgroundRange
        id="settings-background-scale"
        labelText={label(locale, "settings.background.scale")}
        value={Math.round(settings.scale * 100)}
        min={50}
        max={250}
        step={5}
        disabled={!hasImage}
        display={`${Math.round(settings.scale * 100)}%`}
        onChange={(value) =>
          updateBackgroundSettings({ scale: value / 100 })
        }
      />
      <BackgroundRange
        id="settings-background-position-x"
        labelText={label(locale, "settings.background.position_x")}
        value={settings.positionX}
        min={0}
        max={100}
        step={1}
        disabled={!hasImage}
        display={`${settings.positionX}%`}
        onChange={(value) => updateBackgroundSettings({ positionX: value })}
      />
      <BackgroundRange
        id="settings-background-position-y"
        labelText={label(locale, "settings.background.position_y")}
        value={settings.positionY}
        min={0}
        max={100}
        step={1}
        disabled={!hasImage}
        display={`${settings.positionY}%`}
        onChange={(value) => updateBackgroundSettings({ positionY: value })}
      />
      <BackgroundRange
        id="settings-background-image-opacity"
        labelText={label(locale, "settings.background.image_opacity")}
        value={Math.round(settings.imageOpacity * 100)}
        min={0}
        max={100}
        step={1}
        disabled={!hasImage}
        display={`${Math.round(settings.imageOpacity * 100)}%`}
        onChange={(value) =>
          updateBackgroundSettings({ imageOpacity: value / 100 })
        }
      />
      <BackgroundRange
        id="settings-background-dim"
        labelText={label(locale, "settings.background.dim")}
        value={Math.round(settings.dim * 100)}
        min={0}
        max={100}
        step={1}
        disabled={!hasImage}
        display={`${Math.round(settings.dim * 100)}%`}
        onChange={(value) => updateBackgroundSettings({ dim: value / 100 })}
      />
      <BackgroundRange
        id="settings-background-blur"
        labelText={label(locale, "settings.background.blur")}
        value={settings.blur}
        min={0}
        max={32}
        step={1}
        disabled={!hasImage}
        display={`${settings.blur}px`}
        onChange={(value) => updateBackgroundSettings({ blur: value })}
      />
      <BackgroundRange
        id="settings-background-mask"
        labelText={label(locale, "settings.background.mask")}
        value={Math.round(settings.mask * 100)}
        min={0}
        max={100}
        step={1}
        disabled={!hasImage}
        display={`${Math.round(settings.mask * 100)}%`}
        onChange={(value) => updateBackgroundSettings({ mask: value / 100 })}
      />
    </div>
  );
}

function Settings({
  locale,
  ownerPasswordConfigured,
  languageSettings,
  onNavigate,
  onLogout,
  logoutPending,
  logoutFailed,
}: PageContentProps) {
  const appearance = useAppearance();
  const fontScale = useFontScale();
  return (
    <div className="settings-content">
      <SettingsSection
        group="general"
        title={label(locale, "settings.general")}
        icon={SettingsIcon}
      >
        <label className="preference-row">
          <span>{label(locale, "settings.appearance")}</span>
          <Select
            value={appearance}
            onChange={(event) =>
              setAppearance(event.target.value as Appearance)
            }
          >
            <option value="system">{label(locale, "lang.system")}</option>
            <option value="light">
              {label(locale, "settings.appearance.light")}
            </option>
            <option value="dark">
              {label(locale, "settings.appearance.dark")}
            </option>
          </Select>
        </label>
        <label className="preference-row">
          <span>{label(locale, "settings.font_scale")}</span>
          <Select
            value={fontScale}
            onChange={(event) =>
              setFontScale(event.target.value as FontScale)
            }
          >
            <option value="default">
              {label(locale, "settings.font_scale.default")}
            </option>
            <option value="s">{label(locale, "settings.font_scale.s")}</option>
            <option value="l">{label(locale, "settings.font_scale.l")}</option>
            <option value="xl">
              {label(locale, "settings.font_scale.xl")}
            </option>
          </Select>
        </label>
        {languageSettings ? (
          <label className="preference-row">
            <span>{label(locale, "common.language")}</span>
            <Select
              value={languageSettings.preference}
              disabled={languageSettings.pending}
              onChange={(event) =>
                languageSettings.onChange(
                  event.target.value as LanguagePreference,
                )
              }
            >
              <option value="system">{label(locale, "lang.system")}</option>
              <option value="zh-CN">简体中文</option>
              <option value="en">English</option>
            </Select>
          </label>
        ) : null}
        {languageSettings?.failed ? (
          <p className="form-error" role="alert">
            {label(locale, "error.language_persistence_failed")}
          </p>
        ) : null}
      </SettingsSection>
      <SettingsSection
        group="background"
        title={label(locale, "settings.background.title")}
        icon={ImageIcon}
      >
        <BackgroundSettingsPanel locale={locale} />
      </SettingsSection>
      {ownerPasswordConfigured !== undefined ? (
        <SettingsSection
          group="owner-security"
          title={label(locale, "owner_auth.password.label")}
          icon={ShieldCheck}
        >
          <div className="password-settings">
            <div className="preference-row password-settings-heading">
              <span>
                {label(
                  locale,
                  ownerPasswordConfigured
                    ? "owner_auth.password.change"
                    : "owner_auth.password.set",
                )}
              </span>
              <span className="password-settings-status">
                {label(
                  locale,
                  ownerPasswordConfigured
                    ? "owner_auth.password.on"
                    : "owner_auth.password.off",
                )}
              </span>
            </div>
            <OwnerPasswordSettings
              locale={locale}
              configured={ownerPasswordConfigured}
            />
          </div>
          {onLogout ? (
            <div className="preference-row">
              <button
                className="secondary-button"
                type="button"
                disabled={logoutPending}
                onClick={onLogout}
              >
                {label(locale, "owner_auth.session.logout")}
              </button>
            </div>
          ) : null}
          {logoutFailed ? (
            <p className="form-error" role="alert">
              {label(locale, "owner_auth.session.logout_failed")}
            </p>
          ) : null}
        </SettingsSection>
      ) : null}
      <div className="settings-links">
        <button
          className="compact-row settings-link"
          type="button"
          onClick={() => onNavigate("configuration")}
        >
          <Network size={18} aria-hidden="true" />
          <span>{label(locale, "nav.configuration")}</span>
          <ChevronRight size={16} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}

type NetworkInspectorTab = "overview" | "members" | "governance";

const MEMBER_WORKSPACE_ACTIONS = [
  ["create_invitation", UserPlus],
  ["list_invitations", KeyRound],
  ["list_network_members", Users],
  ["list_join_requests", ShieldCheck],
  ["get_blacklist", AlertTriangle],
] as const;

const GOVERNANCE_CONFIG_ACTIONS = [
  ["update_network_profile", Pencil],
  ["get_network_allocation", Globe2],
  ["update_network_allocation", SettingsIcon],
  ["publish_network_discovery", Compass],
  ["update_network_discovery", Compass],
  ["unpublish_network_discovery", Compass],
] as const;

const GOVERNANCE_ACCESS_ACTIONS = [
  ["list_network_groups", Users],
  ["update_coordinator_candidates", RadioTower],
] as const;

const GOVERNANCE_DANGER_ACTIONS = [
  ["stop_networks", Power],
  ["leave_network", Trash2],
] as const;

const CAPABILITY_META: Record<
  string,
  { Icon: LucideIcon; tone: "info" | "good" | "warn" | "muted" }
> = {
  coordinator: { Icon: RadioTower, tone: "info" },
  relay: { Icon: Waypoints, tone: "muted" },
  exit: { Icon: DoorOpen, tone: "good" },
  file: { Icon: FileText, tone: "warn" },
};

function roleToneClass(role: string | null | undefined): string {
  if (role === "owner") return "network-role-owner";
  if (role === "administrator") return "network-role-admin";
  return "network-role-member";
}

const NETWORK_DRAWER_MEDIA_QUERY = "(max-width: 1180px)";

function useNetworkDrawerLayout(): boolean {
  const [drawerLayout, setDrawerLayout] = useState(() =>
    window.matchMedia(NETWORK_DRAWER_MEDIA_QUERY).matches,
  );
  useEffect(() => {
    const media = window.matchMedia(NETWORK_DRAWER_MEDIA_QUERY);
    const update = () => setDrawerLayout(media.matches);
    update();
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  return drawerLayout;
}

function NetworksPage(props: PageContentProps) {
  const {
    page,
    snapshot,
    locale,
    selectedNetwork,
    manifestActions = [],
    onNavigate,
    onRequestAction,
    onSelectNetwork,
    requestedAction,
  } = props;
  const [inspectorTab, setInspectorTab] =
    useState<NetworkInspectorTab>("overview");
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const drawerLayout = useNetworkDrawerLayout();
  const inspectorPaneRef = useRef<HTMLElement | null>(null);
  const inspectorToggleRef = useRef<HTMLButtonElement | null>(null);
  const inspectorCloseRef = useRef<HTMLButtonElement | null>(null);
  const requestNetworkAction = useCallback(
    (actionId: string, initialValues?: ActionValues) => {
      setInspectorOpen(true);
      onRequestAction(actionId, initialValues);
    },
    [onRequestAction],
  );
  useEffect(() => {
    if (!requestedAction) return;
    const frame = window.requestAnimationFrame(() => setInspectorOpen(true));
    return () => window.cancelAnimationFrame(frame);
  }, [requestedAction]);
  useEffect(() => {
    if (!inspectorOpen || !drawerLayout) return;
    const pane = inspectorPaneRef.current;
    const hasNestedOverlay = () =>
      Array.from(document.querySelectorAll('[role="dialog"]')).some(
        (dialog) => dialog !== pane,
      ) ||
      document.querySelector("[data-radix-popper-content-wrapper]") !== null;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        if (event.defaultPrevented || hasNestedOverlay()) return;
        setInspectorOpen(false);
        inspectorToggleRef.current?.focus();
        return;
      }
      if (event.key !== "Tab" || !pane || hasNestedOverlay()) return;
      const focusable = Array.from(
        pane.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter(
        (element) =>
          element.getClientRects().length > 0 &&
          window.getComputedStyle(element).visibility !== "hidden",
      );
      if (focusable.length === 0) {
        event.preventDefault();
        pane.focus();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const focusIndex = focusable.indexOf(
        document.activeElement as HTMLElement,
      );
      if (event.shiftKey && focusIndex <= 0) {
        event.preventDefault();
        last.focus();
      } else if (
        !event.shiftKey &&
        (focusIndex === -1 || focusIndex === focusable.length - 1)
      ) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    const frame = window.requestAnimationFrame(() => {
      inspectorCloseRef.current?.focus();
    });
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      window.cancelAnimationFrame(frame);
    };
  }, [drawerLayout, inspectorOpen]);
  const topology = snapshot.topology ?? null;
  const inventory = useMemo(() => networkInventory(snapshot), [snapshot]);
  const activeNetworkName = useMemo(() => {
    if (selectedNetwork && inventory.some((item) => item.name === selectedNetwork)) {
      return selectedNetwork;
    }
    return inventory[0]?.name ?? selectedNetwork;
  }, [inventory, selectedNetwork]);
  const context = useMemo(
    () => networkContext(snapshot, activeNetworkName),
    [snapshot, activeNetworkName],
  );
  const pendingConsents = (snapshot.memberships ?? []).filter(
    (membership) =>
      membership.policy_confirmation_required &&
      membership.current_terms?.exit_contribution_scope === "all_members",
  );
  const governanceFreezeReason = useMemo(
    () =>
      activeNetworkName
        ? coordinatorGovernanceFreezeReason(snapshot, activeNetworkName)
        : null,
    [snapshot, activeNetworkName],
  );
  const visibleActionMap = useMemo(() => {
    const map = new Map<string, NodeUiAction>();
    const source = manifestActions.length ? manifestActions : page.actions;
    for (const action of source) {
      if (networkActionVisible(action, context)) {
        map.set(action.id, action);
      }
    }
    return map;
  }, [context, manifestActions, page.actions]);
  const nodeNames = useMemo(() => {
    const names = new Map<string, string>();
    const addName = (nodeId: string | null | undefined, name: string | null | undefined) => {
      const clean = name?.trim();
      if (!nodeId || !clean) return;
      names.set(nodeId, clean);
      names.set(nodeId.startsWith("node_") ? nodeId.slice(5) : `node_${nodeId}`, clean);
    };
    const selfName = snapshot.identity?.display_name?.trim();
    addName(snapshot.identity?.node_id, selfName);
    snapshot.memberships?.forEach((membership) => {
      addName(membership.node_id, membership.display_name);
    });
    snapshot.peers?.forEach((peer) => {
      addName(peer.peer_id, peer.display_name);
    });
    return names;
  }, [snapshot.identity, snapshot.memberships, snapshot.peers]);
  const nodeAddresses = useMemo(() => {
    const addresses = new Map<string, string[]>();
    const addAddress = (nodeId: string | null | undefined, ip: string | null | undefined) => {
      const clean = ip?.trim();
      if (!nodeId || !clean) return;
      const keys = nodeId.startsWith("node_")
        ? [nodeId, nodeId.slice(5)]
        : [nodeId, `node_${nodeId}`];
      for (const key of keys) {
        const list = addresses.get(key) ?? [];
        if (!list.includes(clean)) list.push(clean);
        addresses.set(key, list);
      }
    };
    const selfId =
      topology?.viewer ??
      topology?.nodes?.find((node) => node.is_self)?.node_id ??
      snapshot.identity?.node_id;
    snapshot.networks?.forEach((network) => {
      addAddress(selfId, network.assigned_ipv4);
      addAddress(selfId, network.assigned_ipv6);
    });
    snapshot.peers?.forEach((peer) => {
      addAddress(peer.peer_id, peer.virtual_ipv4);
      addAddress(peer.peer_id, peer.virtual_ipv6);
    });
    return addresses;
  }, [
    snapshot.identity?.node_id,
    snapshot.networks,
    snapshot.peers,
    topology,
  ]);
  const focusNetwork = useCallback(
    (id: string) => {
      const network = snapshot.topology?.boundaries.find(
        (entry) => entry.network_id === id,
      );
      if (network) onSelectNetwork(network.name);
    },
    [onSelectNetwork, snapshot.topology?.boundaries],
  );
  const topologyCounts = useMemo(() => {
    if (!topology) return null;
    const boundaries = topology.boundaries ?? [];
    const nodeIds = new Set<string>();
    boundaries.forEach((boundary) => {
      topology.nodes?.forEach((node) => {
        if (
          node.networks?.some(
            (entry) => entry.network_id === boundary.network_id,
          )
        ) {
          nodeIds.add(node.node_id);
        }
      });
    });
    return { networks: boundaries.length, nodes: nodeIds.size };
  }, [topology]);
  const networkPeers = useMemo(
    () =>
      snapshot.peers.filter(
        (peer) => peer.network_name === activeNetworkName,
      ),
    [snapshot.peers, activeNetworkName],
  );
  const memberNodes = useMemo(() => {
    if (!context.id || !topology?.nodes) return [];
    return topology.nodes
      .map((node) => {
        const membership = node.networks.find(
          (entry) => entry.network_id === context.id,
        );
        return membership ? { node, membership } : null;
      })
      .filter(
        (
          entry,
        ): entry is {
          node: NonNullable<typeof topology.nodes>[number];
          membership: NonNullable<typeof topology.nodes>[number]["networks"][number];
        } => entry !== null,
      );
  }, [context.id, topology]);
  const activeEntry = inventory.find((item) => item.name === activeNetworkName);
  const activeStatus = activeEntry?.status ?? null;
  const activeTone = statusTone(activeStatus ?? "unknown");
  const coordinatorStatus = context.service?.coordinator_candidates ?? null;
  const coordinatorWritable =
    coordinatorStatus?.control_plane?.governance_writable ?? null;
  const onlineMemberCount = memberNodes.filter(
    ({ membership }) => membership.presence.state === "online",
  ).length;
  const memberActions = MEMBER_WORKSPACE_ACTIONS.flatMap(([id, Icon]) => {
    const action = visibleActionMap.get(id);
    return action ? [{ action, Icon }] : [];
  });
  const configActions = GOVERNANCE_CONFIG_ACTIONS.flatMap(([id, Icon]) => {
    const action = visibleActionMap.get(id);
    return action ? [{ action, Icon }] : [];
  });
  const accessActions = GOVERNANCE_ACCESS_ACTIONS.flatMap(([id, Icon]) => {
    const action = visibleActionMap.get(id);
    return action ? [{ action, Icon }] : [];
  });
  const dangerActions = GOVERNANCE_DANGER_ACTIONS.flatMap(([id, Icon]) => {
    const action = visibleActionMap.get(id);
    return action ? [{ action, Icon }] : [];
  });
  const lifecycleAction =
    activeStatus === "online"
      ? visibleActionMap.get("restart_networks")
      : visibleActionMap.get("start_networks");
  const unnamedNodeLabel = label(locale, "topology.node.unnamed");

  const peerMetrics = useMemo(() => {
    const map = new Map<
      string,
      { rttMs?: number; path?: "direct" | "relay"; active?: boolean; isExit?: boolean }
    >();
    const activeExitIds = new Set<string>();
    for (const summary of snapshot.routing_summaries ?? []) {
      if (summary.effective_target?.kind === "exit" && summary.effective_target.node_id) {
        activeExitIds.add(summary.effective_target.node_id);
        activeExitIds.add(`node_${summary.effective_target.node_id}`);
      }
    }
    for (const peer of snapshot.peers ?? []) {
      const rttMs =
        typeof peer.rtt_us === "number" && Number.isFinite(peer.rtt_us) && peer.rtt_us > 0
          ? peer.rtt_us / 1000
          : undefined;
      const isExit =
        snapshot.traffic_session?.state === "protected" &&
        (activeExitIds.has(peer.peer_id) || activeExitIds.has(`node_${peer.peer_id}`));
      const metric = {
        rttMs,
        path: peer.last_tx_path ?? (peer.p2p_active ? ("direct" as const) : ("relay" as const)),
        active: Boolean(peer.online),
        isExit,
      };
      map.set(peer.peer_id, metric);
      map.set(`node_${peer.peer_id}`, metric);
    }
    return map;
  }, [snapshot.peers, snapshot.routing_summaries, snapshot.traffic_session?.state]);

  return (
    <div
      className={`network-workbench${inspectorOpen ? " inspector-open" : ""}`}
    >
      <section className="network-canvas-pane" aria-label={label(locale, page.title_key)}>
        <div className="network-canvas-bar">
          <div className="network-workbench-heading">
            <h1 className="sr-only" id="page-title">
              {label(locale, page.title_key)}
            </h1>
            {topologyCounts && topologyCounts.networks > 0 ? (
              <span className="network-workbench-count">
                {tr(locale, "topology.hero.counts", topologyCounts)}
              </span>
            ) : null}
          </div>
          <div className="network-canvas-actions">
            {visibleActionMap.has("create_network") ? (
              <button
                className="primary-button"
                type="button"
                onClick={() => requestNetworkAction("create_network")}
              >
                <Plus size={15} aria-hidden="true" />{" "}
                {label(locale, "action.create_network")}
              </button>
            ) : null}
            <button
              className="secondary-button"
              type="button"
              onClick={() => requestNetworkAction("join_network")}
            >
              <UserPlus size={15} aria-hidden="true" />{" "}
              {label(locale, "action.join_network")}
            </button>
            <button
              className="icon-button"
              type="button"
              aria-label={label(locale, "nav.network_discovery")}
              title={label(locale, "nav.network_discovery")}
              onClick={() => onNavigate("network_discovery")}
            >
              <Compass size={17} aria-hidden="true" />
            </button>
            <button
              ref={inspectorToggleRef}
              className="secondary-button network-inspector-toggle"
              type="button"
              aria-expanded={inspectorOpen}
              aria-controls="network-inspector-pane"
              aria-label={label(locale, "network.workspace.manage_aria")}
              onClick={() => setInspectorOpen(true)}
            >
              <SlidersHorizontal size={15} aria-hidden="true" />{" "}
              {label(locale, "network.workspace.manage")}
            </button>
          </div>
        </div>
        <NetworkTopologyFlow
          topology={topology}
          locale={locale}
          nodeNames={nodeNames}
          nodeAddresses={nodeAddresses}
          onOpenNetwork={focusNetwork}
          activeNetworkId={context.id ?? null}
          selfAvatar={snapshot.identity?.avatar ?? null}
          peerMetrics={peerMetrics}
        />
      </section>

      <button
        type="button"
        className="network-inspector-scrim"
        aria-hidden="true"
        tabIndex={-1}
        onClick={() => {
          setInspectorOpen(false);
          inspectorToggleRef.current?.focus();
        }}
      />
      <aside
        ref={inspectorPaneRef}
        id="network-inspector-pane"
        className="network-inspector-pane"
        role={drawerLayout ? "dialog" : undefined}
        aria-modal={drawerLayout ? true : undefined}
        aria-label={label(locale, "network.workspace.manage_title")}
        tabIndex={drawerLayout ? -1 : undefined}
      >
        <div className="network-inspector-drawer-head">
          <span className="network-section-label">
            {label(locale, "network.workspace.manage_title")}
          </span>
          <button
            ref={inspectorCloseRef}
            type="button"
            className="icon-button"
            aria-label={label(locale, "common.close")}
            title={label(locale, "common.close")}
            onClick={() => {
              setInspectorOpen(false);
              inspectorToggleRef.current?.focus();
            }}
          >
            <X size={17} aria-hidden="true" />
          </button>
        </div>
        <div className="network-rail-section">
          <div className="network-section-head">
            <span className="network-section-label">
              {label(locale, "network.workspace.joined_networks")}
            </span>
            <span className="network-section-count">
              {formatInteger(locale, inventory.length)}
            </span>
          </div>
          {inventory.length > 0 ? (
            <div className="network-rail-list" role="listbox" aria-label={label(locale, "network.workspace.joined_networks")}>
              {inventory.map((entry) => {
                const entryContext = networkContext(snapshot, entry.name);
                const selected = entry.name === activeNetworkName;
                const tone = statusTone(entry.status ?? "unknown");
                const boundary = snapshot.topology?.boundaries.find(
                  (item) =>
                    (entryContext.id && item.network_id === entryContext.id) ||
                    item.name === entry.name,
                );
                return (
                  <button
                    key={entry.name}
                    type="button"
                    role="option"
                    aria-selected={selected}
                    className={`network-rail-item${selected ? " selected" : ""}`}
                    onClick={() => onSelectNetwork(entry.name)}
                  >
                    <span className="network-rail-item-main">
                      <span className={`status-dot ${tone}`} aria-hidden="true" />
                      <span className="network-rail-name">{entry.name}</span>
                    </span>
                    <span className="network-rail-meta">
                      {entryContext.role ? (
                        <span className={roleToneClass(entryContext.role)}>
                          {label(locale, `join_request.role.${entryContext.role}`)}
                        </span>
                      ) : null}
                      {boundary?.member_count != null ? (
                        <span className="network-rail-count tabular-nums">
                          <Users size={12} aria-hidden="true" />
                          {formatInteger(locale, boundary.member_count)}
                        </span>
                      ) : null}
                    </span>
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="network-empty-pane">
              <strong>{label(locale, "network.workspace.empty_title")}</strong>
              <p>{label(locale, "network.workspace.empty_body")}</p>
            </div>
          )}
        </div>

        <div className="network-inspector-actions-slot">
          {props.headingActions}
          {props.pageStatus}
          {governanceFreezeReason ? (
            <div className="inline-notice warning" role="status" data-governance="frozen">
              <AlertTriangle size={15} aria-hidden="true" />
              <div>
                <strong>{label(locale, "coordinator_governance.frozen.title")}</strong>
                <span>
                  {label(locale, `coordinator_governance.reason.${governanceFreezeReason}`)}
                </span>
                <small>{label(locale, "coordinator_governance.frozen.recovery")}</small>
              </div>
            </div>
          ) : null}
          {pendingConsents.map((membership) => (
            <MembershipExitConsent
              key={membership.network_id}
              membership={membership}
              {...props}
            />
          ))}
        </div>

        {context.exists ? (
          <div className="network-inspector-body">
            <header className="network-inspector-header">
              <div className="network-inspector-title-group">
                <h2>{context.name}</h2>
                <div className="network-inspector-submeta">
                  <span className={`network-status-inline ${activeTone}`}>
                    <span className={`status-dot ${activeTone}`} aria-hidden="true" />
                    {label(
                      locale,
                      activeStatus
                        ? `status.network.${activeStatus}`
                        : "common.unknown",
                    )}
                  </span>
                  {context.role ? (
                    <span className={`network-role-inline ${roleToneClass(context.role)}`}>
                      {label(locale, `join_request.role.${context.role}`)}
                    </span>
                  ) : null}
                </div>
              </div>
              {lifecycleAction ? (
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => requestNetworkAction(lifecycleAction.id)}
                >
                  {activeStatus === "online" ? (
                    <RefreshCw size={14} aria-hidden="true" />
                  ) : (
                    <Power size={14} aria-hidden="true" />
                  )}{" "}
                  {label(locale, lifecycleAction.label_key)}
                </button>
              ) : null}
            </header>

            <div className="network-inspector-tabs" role="tablist">
              {(
                [
                  ["overview", "network.workspace.tab.overview"],
                  ["members", "network.workspace.tab.members"],
                  ["governance", "network.workspace.tab.governance"],
                ] as const
              ).map(([tabId, labelKey]) => (
                <button
                  key={tabId}
                  type="button"
                  role="tab"
                  aria-selected={inspectorTab === tabId}
                  className={`network-inspector-tab${inspectorTab === tabId ? " active" : ""}`}
                  onClick={() => setInspectorTab(tabId)}
                >
                  {label(locale, labelKey)}
                </button>
              ))}
            </div>

            {inspectorTab === "overview" ? (
              <div className="network-inspector-panel" role="tabpanel">
                <dl className="network-kv-grid">
                  <div>
                    <dt className="network-kv-label">
                      <Users size={13} aria-hidden="true" />
                      <span>{label(locale, "network.workspace.online_members")}</span>
                    </dt>
                    <dd className="tabular-nums">
                      <span className={onlineMemberCount > 0 ? "tone-good" : "tone-muted"}>
                        {formatInteger(locale, onlineMemberCount)}
                      </span>
                      <span className="tone-muted">
                        {" / "}
                        {formatInteger(locale, memberNodes.length)}
                      </span>
                    </dd>
                  </div>
                  <div>
                    <dt className="network-kv-label">
                      {coordinatorWritable === false ? (
                        <AlertTriangle size={13} aria-hidden="true" />
                      ) : (
                        <ShieldCheck size={13} aria-hidden="true" />
                      )}
                      <span>{label(locale, "network.workspace.coordinator")}</span>
                    </dt>
                    <dd>
                      {coordinatorWritable === null ? (
                        "—"
                      ) : (
                        <span
                          className={`network-status-inline ${coordinatorWritable ? "good" : "warn"}`}
                        >
                          <span
                            className={`status-dot ${coordinatorWritable ? "good" : "warn"}`}
                            aria-hidden="true"
                          />
                          {label(
                            locale,
                            coordinatorWritable
                              ? "network.workspace.coordinator_writable"
                              : "network.workspace.coordinator_frozen",
                          )}
                        </span>
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt className="network-kv-label">
                      <Globe2 size={13} aria-hidden="true" />
                      <span>IPv4</span>
                    </dt>
                    <dd>
                      <code>{context.network?.assigned_ipv4 || "—"}</code>
                    </dd>
                  </div>
                  <div>
                    <dt className="network-kv-label">
                      <Globe2 size={13} aria-hidden="true" />
                      <span>IPv6</span>
                    </dt>
                    <dd>
                      <code>{context.network?.assigned_ipv6 || "—"}</code>
                    </dd>
                  </div>
                  <div className="network-kv-span">
                    <dt className="network-kv-label">
                      <Network size={13} aria-hidden="true" />
                      <span>{label(locale, "discovery.result.capabilities")}</span>
                    </dt>
                    <dd>
                      {context.capabilities.size ? (
                        <span className="network-cap-list">
                          {[...context.capabilities].map((kind) => {
                            const meta = CAPABILITY_META[kind] ?? {
                              Icon: Server,
                              tone: "muted" as const,
                            };
                            const CapIcon = meta.Icon;
                            return (
                              <span
                                key={kind}
                                className={`network-cap-item tone-${meta.tone}`}
                              >
                                <CapIcon size={13} aria-hidden="true" />
                                <span>{label(locale, `capability.${kind}`)}</span>
                              </span>
                            );
                          })}
                        </span>
                      ) : (
                        "—"
                      )}
                    </dd>
                  </div>
                </dl>

                <div className="network-subsection">
                  <div className="network-section-head">
                    <span className="network-section-label">
                      {label(locale, "network.workspace.peers_section")}
                    </span>
                    <span className="network-section-count">
                      {formatInteger(locale, networkPeers.length)}
                    </span>
                  </div>
                  {networkPeers.length > 0 ? (
                    <ul className="network-peer-list network-peer-list--peers">
                      {networkPeers.map((peer) => {
                        const peerLabel =
                          peer.display_name?.trim() ||
                          nodeNames.get(peer.peer_id) ||
                          unnamedNodeLabel;
                        const peerIp = peer.virtual_ipv4 || peer.virtual_ipv6 || "—";
                        const isDirect =
                          peer.last_tx_path === "direct" ||
                          (peer.p2p_active && peer.p2p_healthy);
                        const pathTone = isDirect
                          ? "good"
                          : peer.online
                            ? "warn"
                            : "muted";
                        const rttMs =
                          peer.rtt_us != null
                            ? Math.max(1, Math.round(peer.rtt_us / 1000))
                            : null;
                        const rttTone =
                          rttMs != null ? latencyTone(rttMs) : "muted";
                        return (
                          <li key={peer.peer_id} className="network-peer-row">
                            <div className="network-peer-main">
                              <span className={`status-dot ${pathTone}`} aria-hidden="true" />
                              <span className="network-peer-name">{peerLabel}</span>
                              {peer.online ? (
                                <span className={`network-path-tag tone-${pathTone}`}>
                                  {isDirect ? (
                                    <Wifi size={12} aria-hidden="true" />
                                  ) : (
                                    <Waypoints size={12} aria-hidden="true" />
                                  )}
                                  {label(
                                    locale,
                                    isDirect
                                      ? "network.workspace.path_direct"
                                      : "network.workspace.path_relay",
                                  )}
                                </span>
                              ) : null}
                            </div>
                            <div className="network-peer-meta">
                              <code>{peerIp}</code>
                              <span className={`tabular-nums tone-${rttTone}`}>
                                {rttMs != null ? `${rttMs} ms` : "—"}
                              </span>
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  ) : (
                    <p className="network-muted-note">
                      {label(locale, "network.workspace.no_peers")}
                    </p>
                  )}
                </div>
              </div>
            ) : null}

            {inspectorTab === "members" ? (
              <div className="network-inspector-panel" role="tabpanel">
                {memberNodes.length > 0 ? (
                  <div className="network-subsection">
                    <div className="network-section-head">
                      <span className="network-section-label">
                        {label(locale, "network.discovery.members")}
                      </span>
                      <span className="network-section-count">
                        {formatInteger(locale, memberNodes.length)}
                      </span>
                    </div>
                    <ul className="network-peer-list">
                      {memberNodes.map(({ node, membership }) => {
                        const memberTone =
                          membership.presence.state === "online"
                            ? "good"
                            : "muted";
                        const memberName =
                          node.display_name?.trim() ||
                          nodeNames.get(node.node_id) ||
                          unnamedNodeLabel;
                        return (
                          <li key={node.node_id} className="network-peer-row">
                            <div className="network-peer-main">
                              <span
                                className={`status-dot ${memberTone}`}
                                aria-hidden="true"
                              />
                              <span className="network-peer-name">{memberName}</span>
                              {node.is_self ? (
                                <span className="network-self-tag">
                                  {label(locale, "network.workspace.self_badge")}
                                </span>
                              ) : null}
                            </div>
                            <div className="network-peer-meta">
                              <span className={roleToneClass(membership.role)}>
                                {label(locale, `join_request.role.${membership.role}`)}
                              </span>
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                ) : null}

                {memberActions.length > 0 ? (
                  <div className="network-subsection">
                    <div className="network-section-head">
                      <span className="network-section-label">
                        {label(locale, "network.workspace.actions_section")}
                      </span>
                    </div>
                    <div className="network-action-list">
                      {memberActions.map(({ action, Icon }) => (
                        <button
                          key={action.id}
                          type="button"
                          className={
                            action.id === "create_invitation"
                              ? "primary-button network-action-primary"
                              : "network-action-row"
                          }
                          onClick={() => requestNetworkAction(action.id)}
                        >
                          <span className="network-action-row-copy">
                            <Icon size={15} aria-hidden="true" />
                            <span>{label(locale, action.label_key)}</span>
                          </span>
                          <ChevronRight size={14} aria-hidden="true" />
                        </button>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>
            ) : null}

            {inspectorTab === "governance" ? (
              <div className="network-inspector-panel" role="tabpanel">
                {configActions.length > 0 ? (
                  <div className="network-subsection">
                    <div className="network-section-head">
                      <span className="network-section-label">
                        {label(locale, "network.workspace.group_config")}
                      </span>
                    </div>
                    <div className="network-action-list">
                      {configActions.map(({ action, Icon }) => (
                        <button
                          key={action.id}
                          type="button"
                          className="network-action-row"
                          onClick={() => requestNetworkAction(action.id)}
                        >
                          <span className="network-action-row-copy">
                            <Icon size={15} aria-hidden="true" />
                            <span>{label(locale, action.label_key)}</span>
                          </span>
                          <ChevronRight size={14} aria-hidden="true" />
                        </button>
                      ))}
                    </div>
                  </div>
                ) : null}

                {accessActions.length > 0 ? (
                  <div className="network-subsection">
                    <div className="network-section-head">
                      <span className="network-section-label">
                        {label(locale, "network.workspace.group_governance")}
                      </span>
                    </div>
                    <div className="network-action-list">
                      {accessActions.map(({ action, Icon }) => (
                        <button
                          key={action.id}
                          type="button"
                          className="network-action-row"
                          onClick={() => requestNetworkAction(action.id)}
                        >
                          <span className="network-action-row-copy">
                            <Icon size={15} aria-hidden="true" />
                            <span>{label(locale, action.label_key)}</span>
                          </span>
                          <ChevronRight size={14} aria-hidden="true" />
                        </button>
                      ))}
                    </div>
                  </div>
                ) : null}

                {dangerActions.length > 0 ? (
                  <div className="network-subsection">
                    <div className="network-section-head">
                      <span className="network-section-label tone-bad">
                        {label(locale, "network.workspace.group_danger")}
                      </span>
                    </div>
                    <div className="network-action-list">
                      {dangerActions.map(({ action, Icon }) => (
                        <button
                          key={action.id}
                          type="button"
                          className="network-action-row danger"
                          onClick={() => requestNetworkAction(action.id)}
                        >
                          <span className="network-action-row-copy">
                            <Icon size={15} aria-hidden="true" />
                            <span>{label(locale, action.label_key)}</span>
                          </span>
                          <ChevronRight size={14} aria-hidden="true" />
                        </button>
                      ))}
                    </div>
                  </div>
                ) : null}

                {configActions.length === 0 &&
                accessActions.length === 0 &&
                dangerActions.length === 0 ? (
                  <p className="network-muted-note">
                    {label(locale, "common.no_data")}
                  </p>
                ) : null}
              </div>
            ) : null}
          </div>
        ) : null}
      </aside>
    </div>
  );
}

function NetworksHubPage(props: PageContentProps) {
  const [subTab, setSubTab] = useState<"topology" | "mesh" | "dns">("topology");
  const isZh = props.locale.startsWith("zh");
  return (
    <div className="merged-page-hub">
      <div className="merged-subtabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "topology"}
          className={`merged-subtab${subTab === "topology" ? " is-active" : ""}`}
          onClick={() => setSubTab("topology")}
        >
          {isZh ? "拓扑与治理" : "Topology & Admin"}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "mesh"}
          className={`merged-subtab${subTab === "mesh" ? " is-active" : ""}`}
          onClick={() => setSubTab("mesh")}
        >
          {isZh ? "连通性" : "Connectivity"}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "dns"}
          className={`merged-subtab${subTab === "dns" ? " is-active" : ""}`}
          onClick={() => setSubTab("dns")}
        >
          DHCP / DNS
        </button>
      </div>
      {subTab === "topology" ? (
        <NetworksPage {...props} />
      ) : subTab === "mesh" ? (
        <MeshNetworkPage {...props} />
      ) : (
        <div className="merged-hub-scroll">
          <DhcpDnsPage {...props} />
          {props.dnsConfiguration}
        </div>
      )}
    </div>
  );
}

function LogsAndActivityPage(props: PageContentProps) {
  const [subTab, setSubTab] = useState<"logs" | "activity">("logs");
  const isZh = props.locale.startsWith("zh");
  return (
    <div className="merged-page-hub">
      <div className="merged-subtabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "logs"}
          className={`merged-subtab${subTab === "logs" ? " is-active" : ""}`}
          onClick={() => setSubTab("logs")}
        >
          {isZh ? "运行日志" : "Runtime Logs"}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "activity"}
          className={`merged-subtab${subTab === "activity" ? " is-active" : ""}`}
          onClick={() => setSubTab("activity")}
        >
          {isZh ? "活动审计" : "Audit Activity"}
        </button>
      </div>
      {subTab === "logs" ? <Logs {...props} /> : <ActivityPage {...props} />}
    </div>
  );
}

export function PageContent(props: PageContentProps) {
  const { page, snapshot, locale, selectedNetwork } = props;
  let content: JSX.Element;
  switch (page.id) {
    case "overview":
      content = <Overview {...props} />;
      break;
    case "networks":
      content = <NetworksHubPage {...props} />;
      break;
    case "mesh_network":
      content = <MeshNetworkPage {...props} />;
      break;
    case "network_discovery":
      content = <NetworkDiscovery {...props} />;
      break;
    case "message":
      content = <div className="page-stack" />;
      break;
    case "mesh_dns":
      content = <DhcpDnsPage {...props} />;
      break;
    case "configuration":
      content = <div className="page-stack" />;
      break;
    case "peers":
      content = <Peers {...props} />;
      break;
    case "node_runtime":
      content = <NodeRuntime {...props} />;
      break;
    case "traffic":
      content = <Traffic {...props} />;
      break;
    case "activity":
      content = <ActivityPage {...props} />;
      break;
    case "exit_node":
      content = <NetworkExitPage {...props} />;
      break;
    case "logs":
      content = <LogsAndActivityPage {...props} />;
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
      content = <Overview {...props} />;
  }
  const isMessagePage = page.id === "message";
  const persistentMessageNode = (
    <section
      className="page-content"
      aria-label={label(locale, "nav.message")}
      style={isMessagePage ? undefined : { display: "none" }}
    >
      {isMessagePage ? props.pageStatus : null}
      <MessagePage
        snapshot={snapshot}
        locale={locale}
        active={isMessagePage}
        selectedNetwork={selectedNetwork}
        onOpenMessages={() => props.onNavigate("message")}
      />
      {isMessagePage ? props.footer : null}
    </section>
  );

  if (page.id === "activity") {
    // 活动页把首屏高度全部留给事件表：标题只保留给读屏，画面上不再占一行。
    return (
      <>
        <section
          className="page-content page-content-activity"
          aria-labelledby="page-title"
        >
          <h1 className="sr-only" id="page-title">
            {label(locale, page.title_key)}
          </h1>
          {props.pageStatus}
          {content}
          {props.footer}
        </section>
        {persistentMessageNode}
      </>
    );
  }
  if (page.id === "networks") {
    return (
      <>
        <section
          className="page-content page-content-topology"
          aria-labelledby="page-title"
        >
          {content}
          {props.footer}
        </section>
        {persistentMessageNode}
      </>
    );
  }
  if (page.id === "message") {
    // Always return the same Fragment shape as every other page so React never
    // unmounts/remounts <MessagePage> (keeping its WebSocket & incoming call
    // alerts alive across tab switches).
    return (
      <>
        {null}
        {persistentMessageNode}
      </>
    );
  }
  if (page.id === "overview") {
    return (
      <>
        <section className="page-content" aria-labelledby="page-title">
          {props.headingActions}
          {props.pageStatus}
          {content}
          {props.footer}
        </section>
        {persistentMessageNode}
      </>
    );
  }
  return (
    <>
      <section className="page-content" aria-labelledby="page-title">
        <header className="page-heading">
          <h1 id="page-title">{label(locale, page.title_key)}</h1>
          {props.headingActions || page.id === "network_discovery" ? (
            <div className="page-heading-actions">
              {page.id === "network_discovery" ? (
                <button
                  className="icon-button"
                  type="button"
                  aria-label={label(locale, "network.back_to_networks")}
                  title={label(locale, "network.back_to_networks")}
                  onClick={() => props.onNavigate("networks")}
                >
                  <ArrowLeft size={18} aria-hidden="true" />
                </button>
              ) : null}
              {props.headingActions}
            </div>
          ) : null}
        </header>
        {props.pageStatus}
        {content}
        {props.footer}
      </section>
      {persistentMessageNode}
    </>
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
