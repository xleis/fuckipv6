import type {
  CapabilityKind,
  MemberLifecycleAction,
  NodeApiCommandResponse,
  NodeApiManifestResponse,
  NodeApiOperationResponse,
  NodeCommand,
  NodeCommandHttpRequest,
  NodeCommandOutcome,
  ConfigurationApplyResult,
  ConfigurationDocument,
  ConfigurationHistoryEntry,
  ConfigurationPreview,
  CoordinatorCandidate,
  CoordinatorEmergencyState,
  NodeNetworkSelection,
  ExitSelectionPolicy,
  NetworkGroupEdit,
  NetworkGroupPreview,
  NetworkGroupState,
  NetworkProfileApplyResult,
  NetworkProfilePreview,
  NodeOperationSnapshot,
  PolicyAffectedObject,
  PolicyApplyResult,
  PolicyCurrent,
  PolicyDiffEntry,
  PolicyHistoryEntry,
  PolicyHistorySnapshot,
  PolicyObjectKind,
  PolicyPreview,
  PolicyRiskLevel,
  PolicyRiskReason,
  PolicyRiskSummary,
  PolicyRollbackResult,
  PolicySnapshot,
  TrafficPolicyAffectedObject,
  TrafficPolicyApplyResult,
  TrafficPolicyChangeKind,
  TrafficPolicyCurrent,
  TrafficPolicyDiffEntry,
  TrafficPolicyHistoryEntry,
  TrafficPolicyHistorySnapshot,
  TrafficPolicyObjectKind,
  TrafficPolicyPreview,
  TrafficPolicyRollbackResult,
  TrafficPolicyTestComparison,
  TrafficProtectionState,
  NodeProblem,
  NodeSnapshot,
  NodeUiAction,
  NodeUiActionBlockReason,
  NodeUiActionGroup,
  NodeUiField,
  NodeJoinRequestReviewItem,
  NodeMemberLifecycleBatchTarget,
  AdminRecoveryRequest,
  AdminRecoveryStatusView,
  NodeUiManifest,
  NodeUiPageState,
  NodeUiPage,
  NetworkMemberDirectory,
} from "../../../contracts/typescript/node-contract-v1";
import { NODE_AVATAR_PRESETS, nodeAvatarImage } from "../node-avatar";
import {
  ADMIN_RECOVERY_STATE_VALUES,
  CAPABILITY_KIND_VALUES,
  EXIT_CONTRIBUTION_MODE_VALUES,
  EXIT_CONTRIBUTION_OBLIGATION_VALUES,
  EXIT_CONTRIBUTION_SCOPE_VALUES,
  MEMBERSHIP_ROLE_VALUES,
  MEMBER_LIFECYCLE_ACTION_VALUES,
  MEMBER_LIFECYCLE_STATUS_VALUES,
  NETWORK_JOIN_MODE_VALUES,
  NETWORK_MEMBER_GROUP_VALUES,
  NETWORK_MEMBER_OBSERVATION_SOURCE_VALUES,
  NETWORK_MEMBER_ONLINE_STATE_VALUES,
  NETWORK_MEMBER_STATUS_VALUES,
  NETWORK_PROFILE_WARNING_CODE_VALUES,
  NETWORK_VISIBILITY_VALUES,
  NODE_NETWORK_ROLE_VALUES,
  NODE_NETWORK_STATUS_VALUES,
  NODE_PERMISSION_VALUES,
  NODE_PHASE_VALUES,
  NODE_UI_AVAILABILITY_VALUES,
  NODE_UI_BACKEND_STATUS_VALUES,
  NODE_UI_INPUT_KIND_VALUES,
  NODE_UI_VALIDATION_VALUES,
  OPERATION_STATE_VALUES,
  POLICY_CHANGE_ACTION_VALUES,
  POLICY_CHANGE_KIND_VALUES,
  POLICY_OBJECT_KIND_VALUES,
  POLICY_RISK_LEVEL_VALUES,
  POLICY_RISK_REASON_VALUES,
  TRAFFIC_FAILURE_DECISION_REASON_VALUES,
  TRAFFIC_FAILURE_KIND_VALUES,
  TRAFFIC_FAILURE_OUTCOME_VALUES,
  TRAFFIC_POLICY_CHANGE_KIND_VALUES,
  TRAFFIC_POLICY_HISTORY_OUTCOME_VALUES,
  TRAFFIC_POLICY_OBJECT_KIND_VALUES,
  TRAFFIC_PROTECTION_STATE_VALUES,
  TRAFFIC_SESSION_EVENT_KIND_VALUES,
  TUN_CAPABILITY_REASON_VALUES,
  TUN_PLATFORM_VALUES,
} from "../../../contracts/typescript/node-contract-v1";

import { ContractError } from "../api/client";
import {
  parsePolicySnapshotJson,
  parsePolicyTestInputJson,
  PolicyJsonError,
  validatePolicySnapshot,
  validatePolicyTestResult,
} from "./policy-test";
import {
  parseTrafficPolicyDraftJson,
  parseTrafficPolicyJson,
  parseTrafficPolicyTestInputJson,
  TrafficPolicyJsonError,
} from "./traffic-policy";

export const HTTP_SCHEMA_VERSION = 1;
export const MANIFEST_SCHEMA_VERSION = 1;

const PAGE_STATES = [
  "initial_loading",
  "error",
  "maintenance",
  "permission_denied",
  "unsupported",
  "offline",
  "control_unavailable",
  "node_failed",
  "degraded",
  "stale",
  "refreshing",
  "empty",
  "ready",
] as const satisfies readonly NodeUiPageState[];

const ACTION_GROUPS = [
  "create_and_join",
  "members_and_invitations",
  "discovery",
  "runtime",
  "routing",
  "security",
  "configuration",
  "inspect",
] as const satisfies readonly NodeUiActionGroup[];

const ACTION_BLOCK_REASONS = [
  "node_not_running",
  "node_not_stopped",
  "no_online_network",
  "no_network_selected",
  "permission_denied",
  "platform_unsupported",
  "exit_node_unsupported",
  "relay_not_hosted",
  "tun_platform_unsupported",
  "tun_permission_denied",
  "tun_device_unavailable",
  "tun_tool_unavailable",
  "tun_unavailable",
  "backend_unavailable",
] as const satisfies readonly NodeUiActionBlockReason[];

const KNOWN_PAGE_IDS = [
  "overview",
  "networks",
  "peers",
  "node_runtime",
  "topology",
  "traffic",
  "activity",
  "routing",
  "exit_node",
  "relay",
  "logs",
  "files",
  "identity",
  "settings",
] as const;

const EXPECTED_ACTIONS: Record<string, string> = {
  refresh_snapshot: "get_snapshot",
  get_node_diagnostics: "get_node_diagnostics",
  start_node: "start_node",
  stop_node: "stop_node",
  restart_node: "restart_node",
  cleanup_node_residuals: "cleanup_node_residuals",
  create_network: "create_network",
  preview_network_profile: "preview_network_profile",
  update_network_profile: "update_network_profile",
  publish_network_discovery: "publish_network_discovery",
  update_network_discovery: "update_network_discovery",
  unpublish_network_discovery: "unpublish_network_discovery",
  refresh_discovery_index: "refresh_discovery_index",
  retry_discovery_index: "retry_discovery_index",
  preview_join_network: "preview_join_network",
  join_network: "join_network",
  submit_join_request: "submit_join_request",
  list_join_requests: "list_join_requests",
  list_network_members: "list_network_members",
  list_network_groups: "list_network_groups",
  preview_network_groups: "preview_network_groups",
  apply_network_groups: "apply_network_groups",
  preview_member_removal: "preview_member_removal",
  change_member_lifecycle: "change_member_lifecycle",
  review_join_request: "review_join_request",
  batch_review_join_requests: "batch_review_join_requests",
  withdraw_join_request: "withdraw_join_request",
  resubmit_join_request: "resubmit_join_request",
  create_invitation: "create_invitation",
  list_invitations: "list_invitations",
  get_invitation_status: "get_invitation_status",
  revoke_invitation: "revoke_invitation",
  preview_invitation: "preview_invitation",
  redeem_invitation: "redeem_invitation",
  leave_network: "leave_network",
  acknowledge_membership_policy: "acknowledge_membership_policy",
  start_networks: "start_networks",
  stop_networks: "stop_networks",
  restart_networks: "restart_networks",
  rebuild_tun: "rebuild_tun",
  probe_peer: "probe_peer",
  get_blacklist: "get_blacklist",
  ban_client: "ban_client",
  unban_client: "unban_client",
  update_routing: "update_routing",
  set_exit_node_role: "set_network_role",
  set_local_exit_capability: "set_local_exit_capability",
  // 代理上网页的一键开关：同一条命令，入口不同 (crates/client/src/node/ui_manifest.rs)
  toggle_local_exit: "set_local_exit_capability",
  set_relay_role: "set_network_role",
  set_node_display_name: "set_node_display_name",
  rotate_node_identity: "rotate_node_identity",
  get_network_allocation: "get_network_allocation",
  update_network_allocation: "update_network_allocation",
  get_coordinator_candidates: "get_coordinator_candidates",
  update_coordinator_candidates: "update_coordinator_candidates",
  publish_coordinator_candidate_declaration:
    "publish_coordinator_candidate_declaration",
  submit_admin_recovery: "submit_admin_recovery",
  get_admin_recovery_status: "get_admin_recovery_status",
  list_admin_recoveries: "list_admin_recoveries",
  revoke_admin_recovery: "revoke_admin_recovery",
  execute_admin_recovery: "execute_admin_recovery",
  get_configuration: "get_configuration",
  preview_configuration: "preview_configuration",
  apply_configuration: "apply_configuration",
  rollback_configuration: "rollback_configuration",
  get_configuration_history: "get_configuration_history",
  test_policy: "test_policy",
  get_policy: "get_policy",
  preview_policy: "preview_policy",
  preview_policy_rollback: "preview_policy_rollback",
  apply_policy: "apply_policy",
  rollback_policy: "rollback_policy",
  get_policy_history: "get_policy_history",
  get_traffic_policy: "get_traffic_policy",
  preview_traffic_policy: "preview_traffic_policy",
  preview_traffic_policy_rollback: "preview_traffic_policy_rollback",
  apply_traffic_policy: "apply_traffic_policy",
  rollback_traffic_policy: "rollback_traffic_policy",
  get_traffic_policy_history: "get_traffic_policy_history",
  test_traffic_policy: "test_traffic_policy",
  shutdown_node: "shutdown",
};

const PERMISSIONS = new Set<string>(NODE_PERMISSION_VALUES);
const AVAILABILITIES = new Set<string>(NODE_UI_AVAILABILITY_VALUES);
const BACKEND_STATUSES = new Set<string>(NODE_UI_BACKEND_STATUS_VALUES);
const OPERATION_STATES = new Set<string>(OPERATION_STATE_VALUES);
const OPERATION_TERMINAL_STATES = new Set([
  "succeeded",
  "failed",
  "cancelled",
  "timed_out",
]);
const INPUT_KINDS = new Set<string>(NODE_UI_INPUT_KIND_VALUES);
const VALIDATIONS = new Set<string>(NODE_UI_VALIDATION_VALUES);
const OUTCOME_STATUSES = new Set([
  "snapshot",
  "ui_manifest",
  "diagnostics",
  "cleanup",
  "blacklist",
  "network_allocation",
  "probe",
  "network_created",
  "network_profile_preview",
  "network_profile_updated",
  "network_join_preview",
  "network_joined",
  "join_request_submitted",
  "join_requests",
  "network_members",
  "network_groups",
  "network_group_preview",
  "member_removal_preview",
  "member_lifecycle_changed",
  "member_lifecycle_batch",
  "join_requests_reviewed",
  "join_request_updated",
  "invitation_created",
  "invitations",
  "invitation_status",
  "invitation_revoked",
  "invitation_preview",
  "invitation_redeemed",
  "network_left",
  "membership_policy_acknowledged",
  "local_exit_capability",
  "configuration",
  "configuration_preview",
  "configuration_applied",
  "configuration_history",
  "policy",
  "policy_preview",
  "policy_applied",
  "policy_history",
  "policy_rolled_back",
  "policy_test",
  "traffic_policy",
  "traffic_policy_preview",
  "traffic_policy_applied",
  "traffic_policy_history",
  "traffic_policy_rolled_back",
  "traffic_policy_test",
  "coordinator_candidates",
  "admin_recovery_status",
  "admin_recoveries",
  "identity_rotated",
  "accepted",
  "completed",
  "rejected",
]);
const LIFECYCLE_PHASES = new Set<string>(NODE_PHASE_VALUES);
const NETWORK_STATUSES = new Set<string>(NODE_NETWORK_STATUS_VALUES);
const NETWORK_ROLES = new Set<string>(NODE_NETWORK_ROLE_VALUES);
const MEMBERSHIP_ROLES = new Set<string>(MEMBERSHIP_ROLE_VALUES);
const MEMBER_LIFECYCLE_ACTIONS = new Set<string>(MEMBER_LIFECYCLE_ACTION_VALUES);
const MEMBER_LIFECYCLE_STATUSES = new Set<string>(MEMBER_LIFECYCLE_STATUS_VALUES);
const MEMBER_REMOVAL_IMPACT_KEYS = new Set([
  "member_removal.impact.network_access",
  "member_removal.impact.file_access",
  "member_removal.impact.incomplete_transfers",
  "member_removal.impact.credentials",
  "member_removal.impact.local_files_kept",
  "member_removal.impact.safe_undo",
]);
const CAPABILITY_KINDS = new Set<string>(CAPABILITY_KIND_VALUES);
const NETWORK_PROFILE_WARNING_CODES = new Set<string>(NETWORK_PROFILE_WARNING_CODE_VALUES);
const NETWORK_VISIBILITIES = new Set<string>(NETWORK_VISIBILITY_VALUES);
const NETWORK_JOIN_MODES = new Set<string>(NETWORK_JOIN_MODE_VALUES);
type ExitContributionMode =
  "autonomous" | "required_on_join" | "disabled" | "approval_required";
type ExitContributionScope =
  "not_applicable" | "joining_members" | "all_members";

function canonicalExitContribution(
  mode: ExitContributionMode,
  requestedScope: ExitContributionScope,
): {
  exit_contribution: "required" | "not_required";
  exit_contribution_scope: ExitContributionScope;
} {
  if (mode === "required_on_join") {
    return {
      exit_contribution: "required",
      exit_contribution_scope: requestedScope,
    };
  }
  return {
    exit_contribution: "not_required",
    exit_contribution_scope: "not_applicable",
  };
}

const EXIT_CONTRIBUTION_OBLIGATIONS = new Set<string>(EXIT_CONTRIBUTION_OBLIGATION_VALUES);
const EXIT_CONTRIBUTION_MODES = new Set<string>(EXIT_CONTRIBUTION_MODE_VALUES);
const EXIT_CONTRIBUTION_SCOPES = new Set<string>(EXIT_CONTRIBUTION_SCOPE_VALUES);
const TUN_PLATFORMS = new Set<string>(TUN_PLATFORM_VALUES);
const TUN_CAPABILITY_REASONS = new Set<string>(TUN_CAPABILITY_REASON_VALUES);

const POLICY_OBJECT_KINDS = new Set<string>(POLICY_OBJECT_KIND_VALUES);
const POLICY_CHANGE_KINDS = new Set<string>(POLICY_CHANGE_KIND_VALUES);
const POLICY_RISK_LEVELS = new Set<string>(POLICY_RISK_LEVEL_VALUES);
const POLICY_RISK_REASONS = new Set<string>(POLICY_RISK_REASON_VALUES);
const POLICY_CHANGE_ACTIONS = new Set<string>(POLICY_CHANGE_ACTION_VALUES);

export type ActionValues = Record<string, string | boolean>;
export type BlockReason = NodeUiActionBlockReason;

export type InvitationLinkPayload = {
  network_id: string;
  coordinator_url: string;
  code: string;
};

function tunBlockReason(
  capabilities: NodeSnapshot["tun_capabilities"] | undefined,
): BlockReason {
  if (!capabilities || !capabilities.supported)
    return "tun_platform_unsupported";
  switch (capabilities.reasons?.[0]) {
    case "platform_unsupported":
      return "tun_platform_unsupported";
    case "permission_denied":
      return "tun_permission_denied";
    case "device_unavailable":
      return "tun_device_unavailable";
    case "tool_unavailable":
      return "tun_tool_unavailable";
    case "unknown":
    default:
      return "tun_unavailable";
  }
}

function fail(message: string): never {
  // Surface the exact contract assertion in the browser console; the thrown
  // error is retried by the query layer and would otherwise be invisible.
  console.error("fuckipv6-contract:", message);
  throw new ContractError(message);
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringValue(
  value: unknown,
  message: string,
  nonEmpty = false,
): string {
  if (typeof value !== "string" || (nonEmpty && value.length === 0))
    fail(message);
  return value;
}

function booleanValueRaw(value: unknown, message: string): boolean {
  if (typeof value !== "boolean") fail(message);
  return value;
}

function nonNegativeInteger(value: unknown, message: string): number {
  if (!Number.isSafeInteger(value) || Number(value) < 0) fail(message);
  return Number(value);
}

function optionalArrayValue(value: unknown, message: string): void {
  if (value === undefined || value === null) return;
  arrayValue(value, message);
}

function arrayValue(value: unknown, message: string): unknown[] {
  if (!Array.isArray(value)) fail(message);
  return value;
}

function unique(values: string[], kind: string): void {
  const seen = new Set<string>();
  for (const value of values) {
    if (!value) fail(`${kind} contains an empty value`);
    if (seen.has(value)) fail(`duplicate ${kind}: ${value}`);
    seen.add(value);
  }
}

export function i18n(): I18nRuntime {
  if (!window.FuckIPV6I18n) throw new Error("shared i18n runtime is missing");
  return window.FuckIPV6I18n;
}

function readableLabelFallback(locale: Locale): string {
  return locale === "zh-CN" ? "暂不可用" : "Unavailable";
}

export function label(locale: Locale, key: string): string {
  const text = i18n().t(locale, key);
  return text && text !== key ? text : readableLabelFallback(locale);
}

function validateVocabulary(
  value: unknown,
  expected: readonly string[],
  name: string,
): void {
  const values = arrayValue(value, `${name} must be an array`).map((entry) =>
    stringValue(entry, `${name} contains a non-string value`, true),
  );
  unique(values, name);
  if (values.some((entry) => !expected.includes(entry)) || values.length !== expected.length)
    fail(`${name} vocabulary mismatch`);
}

export function validateManifestResponse(
  response: NodeApiManifestResponse,
): NodeUiManifest {
  if (!record(response)) fail("manifest response is missing");
  if (response.schema_version !== HTTP_SCHEMA_VERSION)
    fail("HTTP schema mismatch");
  if (!record(response.manifest)) fail("manifest payload is missing");
  const manifest = response.manifest as unknown as NodeUiManifest;
  if (manifest.schema_version !== MANIFEST_SCHEMA_VERSION)
    fail("manifest schema mismatch");
  validateVocabulary(manifest.page_states, PAGE_STATES, "page state");
  validateVocabulary(manifest.action_block_reasons, ACTION_BLOCK_REASONS, "action block reason");
  validateVocabulary(manifest.action_groups, ACTION_GROUPS, "action group");
  if (!Array.isArray(manifest.pages)) fail("manifest pages must be an array");

  const seenActions = new Set<string>();
  const pageIds: string[] = [];
  for (const page of manifest.pages) {
    if (!record(page)) fail(`page ${String(page)} is invalid`);
    stringValue(page.id, "page id missing", true);
    pageIds.push(page.id);
    if (!KNOWN_PAGE_IDS.includes(page.id as (typeof KNOWN_PAGE_IDS)[number]))
      fail(`unknown page ${page.id}`);
    stringValue(page.nav_label_key, "page nav label key missing", true);
    stringValue(page.title_key, "page title key missing", true);
    if (!Array.isArray(page.actions)) fail(`page actions invalid: ${page.id}`);
    const pageActionIds = page.actions.map((action) => {
      if (!record(action)) fail(`action on ${page.id} is invalid`);
      return stringValue(action.id, `action id missing for ${page.id}`, true);
    });
    unique(pageActionIds, `action id for ${page.id}`);
    for (const action of page.actions) validateAction(action, seenActions);
  }
  unique(pageIds, "page id");
  return manifest;
}

function validateAction(action: NodeUiAction, seen: Set<string>): void {
  if (!record(action)) fail("action must be an object");
  stringValue(action.id, "action id missing", true);
  stringValue(action.label_key, "action label key missing", true);
  if (seen.has(action.id)) fail(`duplicate action id: ${action.id}`);
  seen.add(action.id);
  const expectedCommand = EXPECTED_ACTIONS[action.id];
  if (!expectedCommand) fail(`unknown action ${action.id}`);
  if (action.command !== expectedCommand)
    fail(`command mismatch for ${action.id}`);
  if (action.member_lifecycle_batch_limit != null && (
    action.command !== "change_member_lifecycle" ||
    !Number.isSafeInteger(action.member_lifecycle_batch_limit) ||
    action.member_lifecycle_batch_limit < 1 || action.member_lifecycle_batch_limit > 16
  )) fail("invalid member lifecycle batch capacity");
  if (!PERMISSIONS.has(action.permission))
    fail(`unknown permission for ${action.id}`);
  if (!AVAILABILITIES.has(action.availability))
    fail(`unknown availability for ${action.id}`);
  if (!BACKEND_STATUSES.has(action.backend_status))
    fail(`unknown backend status for ${action.id}`);
  if (action.confirmation !== undefined && action.confirmation !== null) {
    if (!record(action.confirmation))
      fail(`confirmation invalid for ${action.id}`);
    stringValue(
      action.confirmation.title_key,
      `confirmation title missing for ${action.id}`,
      true,
    );
    stringValue(
      action.confirmation.consequence_key,
      `confirmation consequence missing for ${action.id}`,
      true,
    );
    if (typeof action.confirmation.destructive !== "boolean")
      fail(`confirmation destructive flag invalid for ${action.id}`);
    if (typeof action.confirmation.recent_authentication_required !== "boolean")
      fail(`confirmation reauthentication flag invalid for ${action.id}`);
  }
  if (!Array.isArray(action.fields)) fail(`fields missing for ${action.id}`);
  unique(
    action.fields.map((field) => field.id),
    `field id for ${action.id}`,
  );
  for (const field of action.fields) validateField(action.id, field);
  if (
    action.command === "shutdown" &&
    action.confirmation?.destructive !== true
  ) {
    fail("shutdown requires destructive confirmation");
  }
}

function validateField(actionId: string, field: NodeUiField): void {
  if (!record(field)) fail(`field invalid for ${actionId}`);
  stringValue(field.id, `field id missing for ${actionId}`, true);
  stringValue(
    field.label_key,
    `field label key missing for ${actionId}.${field.id}`,
    true,
  );
  if (!INPUT_KINDS.has(field.input))
    fail(`unknown input for ${actionId}.${field.id}`);
  if (!VALIDATIONS.has(field.validation))
    fail(`unknown validation for ${actionId}.${field.id}`);
  booleanValueRaw(
    field.required,
    `required must be boolean for ${actionId}.${field.id}`,
  );
}

export function validateSnapshotResponse(response: unknown): NodeSnapshot {
  if (!record(response)) fail("snapshot response is missing");
  if (response.schema_version !== HTTP_SCHEMA_VERSION)
    fail("snapshot HTTP schema mismatch");
  return validateSnapshot(response.snapshot);
}

export function validateSnapshot(snapshot: unknown): NodeSnapshot {
  if (!record(snapshot)) fail("snapshot payload is missing");
  const value = snapshot as NodeSnapshot;
  nonNegativeInteger(value.revision, "snapshot revision invalid");
  if (!record(value.lifecycle)) fail("snapshot lifecycle missing");
  if (!LIFECYCLE_PHASES.has(value.lifecycle.phase))
    fail("lifecycle phase invalid");
  nonNegativeInteger(
    value.lifecycle.configured_networks,
    "configured_networks invalid",
  );
  nonNegativeInteger(
    value.lifecycle.active_networks,
    "active_networks invalid",
  );
  arrayValue(value.lifecycle.failed_networks, "failed_networks invalid");
  // The node omits empty optional collections instead of emitting `[]` (the
  // projected snapshot marks them `skip_serializing_if`). Absent means empty;
  // a present-but-wrong value is still rejected.
  optionalArrayValue(value.networks, "networks invalid");
  optionalArrayValue(value.peers, "peers invalid");
  optionalArrayValue(value.logs, "logs invalid");
  optionalArrayValue(value.embedded_services, "embedded_services invalid");
  if (
    !record(value.configuration) ||
    !Array.isArray(value.configuration.networks)
  ) {
    fail("configuration networks invalid");
  }
  if (
    !record(value.permissions) ||
    !Array.isArray(value.permissions.permissions)
  ) {
    fail("permissions invalid");
  }
  if (value.traffic_session !== undefined)
    validateTrafficSessionSnapshot(value.traffic_session);
  if (value.tun_capabilities !== undefined) {
    const tun = value.tun_capabilities as unknown as Record<string, unknown>;
    if (
      !record(tun) ||
      !Number.isSafeInteger(tun.schema_version) ||
      (tun.schema_version as number) < 0 ||
      !TUN_PLATFORMS.has(tun.platform as string) ||
      typeof tun.supported !== "boolean" ||
      typeof tun.can_rebuild !== "boolean" ||
      (tun.reasons !== undefined && !Array.isArray(tun.reasons))
    ) {
      fail("TUN capabilities invalid");
    }
    for (const reason of (tun.reasons as unknown[]) ?? []) {
      if (!TUN_CAPABILITY_REASONS.has(reason as string))
        fail(`TUN capability reason invalid: ${String(reason)}`);
    }
  }
  for (const network of value.networks ?? []) {
    if (!record(network)) fail("network snapshot invalid");
    stringValue(network.name, "network name invalid", true);
    if (!NETWORK_STATUSES.has(network.status))
      fail(`network status invalid: ${network.name}`);
    arrayValue(network.roles, `network roles invalid: ${network.name}`);
    for (const role of network.roles)
      if (!NETWORK_ROLES.has(role)) fail(`network role invalid: ${role}`);
    if (!record(network.traffic))
      fail(`network traffic invalid: ${network.name}`);
  }
  if (value.network_profiles !== undefined) {
    for (const profile of value.network_profiles ?? []) {
      if (!record(profile)) fail("network profile snapshot invalid");
      stringValue(profile.name, "network profile snapshot name invalid", true);
      stringValue(
        profile.network_id,
        "network profile snapshot id invalid",
        true,
      );
      stringValue(
        profile.purpose,
        "network profile snapshot purpose invalid",
        true,
      );
      stringValue(profile.icon, "network profile snapshot icon invalid", true);
      stringValue(
        profile.language,
        "network profile snapshot language invalid",
        true,
      );
      if (!/^[A-Z]{2}$/.test(String(profile.region)))
        fail("network profile snapshot region invalid");
      stringArray(profile.tags, "network profile snapshot tags invalid");
      const capabilities = stringArray(
        profile.capability_declarations,
        "network profile snapshot capabilities invalid",
      );
      for (const capability of capabilities) {
        if (!CAPABILITY_KINDS.has(capability as CapabilityKind))
          fail("network profile snapshot capability invalid");
      }
      if (!NETWORK_VISIBILITIES.has(String(profile.visibility)))
        fail("network profile snapshot visibility invalid");
      if (!NETWORK_JOIN_MODES.has(String(profile.join_mode)))
        fail("network profile snapshot join mode invalid");
      nonNegativeInteger(
        profile.revision,
        "network profile snapshot revision invalid",
      );
      nonNegativeInteger(
        profile.policy_revision,
        "network profile snapshot policy revision invalid",
      );
      if (
        profile.signed_profile !== undefined &&
        profile.signed_profile !== null
      ) {
        if (!record(profile.signed_profile))
          fail("signed network profile snapshot invalid");
        nonNegativeInteger(
          profile.signed_profile.schema_version,
          "signed network profile snapshot schema invalid",
        );
        nonNegativeInteger(
          profile.signed_profile.issued_at_unix_ms,
          "signed network profile snapshot issue time invalid",
        );
        nonNegativeInteger(
          profile.signed_profile.expires_at_unix_ms,
          "signed network profile snapshot expiry invalid",
        );
      }
    }
  }
  for (const peer of value.peers ?? []) {
    if (!record(peer)) fail("peer snapshot invalid");
    stringValue(peer.peer_id, "peer id invalid", true);
    stringValue(peer.network_name, "peer network invalid", true);
    stringValue(peer.virtual_ipv6, "peer virtual IPv6 invalid", true);
    arrayValue(peer.endpoints, `peer endpoints invalid: ${peer.peer_id}`);
    if (!record(peer.traffic)) fail(`peer traffic invalid: ${peer.peer_id}`);
  }
  for (const entry of value.logs ?? []) {
    if (!record(entry)) fail("log entry invalid");
    stringValue(entry.message, "log message invalid");
    stringValue(entry.target, "log target invalid");
    nonNegativeInteger(entry.unix_ms, "log timestamp invalid");
  }
  return value;
}

export function primaryStatus(
  snapshot: NodeSnapshot,
  locale: Locale,
): { id: string; label: string; detail: string } {
  const phase = snapshot.lifecycle.phase;
  const controlHealth = snapshot.control_health ?? "unknown";
  let id: string;
  if (phase === "starting") id = "starting";
  else if (phase === "stopping") id = "stopping";
  else if (phase === "failed") id = "failed";
  else if (phase === "running") {
    const degraded =
      snapshot.last_error != null ||
      snapshot.lifecycle.failed_networks.length > 0 ||
      snapshot.networks.some((network) =>
        ["connecting", "degraded", "stopping", "failed"].includes(
          network.status,
        ),
      ) ||
      (snapshot.embedded_services ?? []).some((service) =>
        ["starting", "stopping", "failed"].includes(service.status),
      );
    id = degraded
      ? "degraded"
      : controlHealth === "unavailable"
        ? "control_unavailable"
        : "running";
  } else if (phase === "stopped") {
    const uninitialized =
      snapshot.identity == null &&
      (snapshot.configuration?.networks.length ?? 0) === 0 &&
      snapshot.networks.length === 0 &&
      snapshot.lifecycle.configured_networks === 0;
    id = uninitialized ? "uninitialized" : "stopped";
  } else {
    fail(`unknown lifecycle phase ${phase}`);
  }
  return {
    id,
    label: label(locale, `status.primary.${id}`),
    detail: label(locale, `status.primary.${id}.detail`),
  };
}

export function trafficProtectionStatus(
  snapshot: NodeSnapshot,
  locale: Locale,
): {
  id: TrafficProtectionState;
  label: string;
  detail: string;
  tone: "good" | "warn" | "bad" | "neutral";
} {
  const session = snapshot.traffic_session;
  const id = session?.state ?? "idle";
  if (!TRAFFIC_PROTECTION_STATES.has(id))
    fail(`unknown traffic protection state ${id}`);
  return {
    id,
    label: label(locale, `traffic.session.state.${id}`),
    detail: session?.failure ? label(locale, `traffic.session.failure.${session.failure}`) : "",
    tone:
      id === "protected"
        ? "good"
        : id === "fail_closed"
          ? "bad"
          : id === "connecting" ||
              id === "migrating" ||
              id === "explicit_direct_fallback"
            ? "warn"
            : "neutral",
  };
}

export function defaultNetworkName(
  snapshot: NodeSnapshot,
  selected: string,
): string {
  if (
    selected &&
    (snapshot.networks.some((network) => network.name === selected) ||
      snapshot.configuration?.networks.some((network) => network.network_name === selected))
  )
    return selected;
  return (
    snapshot.networks.find((network) => network.status === "online")?.name ??
    snapshot.networks[0]?.name ??
    snapshot.configuration?.networks[0]?.network_name ??
    ""
  );
}

export type CoordinatorGovernanceFreezeReason =
  | "status_missing"
  | "emergency_leader_active"
  | "control_plane_not_writable"
  | CoordinatorEmergencyState;

const coordinatorGovernanceWriteCommands = new Set<NodeUiAction["command"]>([
  "create_network",
  "update_network_profile",
  "publish_network_discovery",
  "update_network_discovery",
  "unpublish_network_discovery",
  "join_network",
  "submit_join_request",
  "review_join_request",
  "batch_review_join_requests",
  "withdraw_join_request",
  "resubmit_join_request",
  "change_member_lifecycle",
  "create_invitation",
  "revoke_invitation",
  "redeem_invitation",
  "leave_network",
  "acknowledge_membership_policy",
  "set_network_role",
  "set_local_exit_capability",
  "ban_client",
  "unban_client",
  "update_network_allocation",
  "apply_configuration",
  "rollback_configuration",
  "apply_policy",
  "rollback_policy",
  "apply_traffic_policy",
  "rollback_traffic_policy",
  "update_coordinator_candidates",
]);

export function actionRequiresCoordinatorGovernance(
  action: Pick<NodeUiAction, "command">,
): boolean {
  return coordinatorGovernanceWriteCommands.has(action.command);
}

function networkNameForId(
  snapshot: NodeSnapshot,
  networkId: string,
): string | null {
  return (
    (snapshot.memberships ?? []).find(
      (membership) => membership.network_id === networkId,
    )?.network_name ??
    snapshot.network_profiles?.find(
      (profile) => profile.network_id === networkId,
    )?.name ??
    null
  );
}

type GovernanceActionScope =
  | { kind: "global" }
  | { kind: "networks"; names: string[] }
  | { kind: "selected" };

function networkNamesForIds(
  snapshot: NodeSnapshot,
  networkIds: string[],
): string[] | null {
  const names: string[] = [];
  for (const networkId of networkIds) {
    const name = networkNameForId(snapshot, networkId);
    if (!name) return null;
    names.push(name);
  }
  return names;
}

function actionGovernanceScope(
  action: Pick<NodeUiAction, "command">,
  snapshot: NodeSnapshot,
  values?: ActionValues,
): GovernanceActionScope {
  if (action.command === "rollback_configuration" ||
      action.command === "rollback_traffic_policy") {
    return { kind: "global" };
  }

  if (action.command === "apply_configuration") {
    if (typeof values?.networks !== "string") return { kind: "global" };
    try {
      const parsed: unknown = JSON.parse(values.networks);
      if (!record(parsed)) return { kind: "global" };
      const names = Object.keys(parsed);
      return names.length > 0 ? { kind: "networks", names } : { kind: "global" };
    } catch {
      return { kind: "global" };
    }
  }

  if (action.command === "apply_policy") {
    if (values?.includes_local_policy === true) return { kind: "global" };
    if (typeof values?.candidate_json !== "string") return { kind: "global" };
    try {
      const candidate = parsePolicySnapshotJson(values.candidate_json);
      if (candidate.local_policy) return { kind: "global" };
      const explicitIds = typeof values.network_ids === "string"
        ? values.network_ids.split(/[\s,]+/).filter(Boolean)
        : [];
      const ids = [
        ...explicitIds,
        ...(candidate.network_acls ?? []).map((acl) => acl.network_id),
      ];
      if (ids.length === 0) return { kind: "global" };
      const names = networkNamesForIds(snapshot, ids);
      return names ? { kind: "networks", names } : { kind: "global" };
    } catch {
      return { kind: "global" };
    }
  }

  if (action.command === "rollback_policy") {
    if (values?.includes_local_policy === true || typeof values?.network_ids !== "string")
      return { kind: "global" };
    const ids = values.network_ids.split(/[\s,]+/).filter(Boolean);
    if (ids.length === 0) return { kind: "global" };
    const names = networkNamesForIds(snapshot, ids);
    return names ? { kind: "networks", names } : { kind: "global" };
  }

  if (action.command === "apply_traffic_policy") {
    if (typeof values?.draft_json !== "string") return { kind: "global" };
    try {
      const draft = parseTrafficPolicyDraftJson(values.draft_json);
      const ids = [draft.default_policy.action, ...(draft.rules ?? []).map((rule) => rule.action)]
        .flatMap((trafficAction) =>
          trafficAction.kind === "network" ? [trafficAction.value] : [],
        );
      if (ids.length === 0) return { kind: "global" };
      const names = networkNamesForIds(snapshot, ids);
      return names ? { kind: "networks", names } : { kind: "global" };
    } catch {
      return { kind: "global" };
    }
  }

  const names = new Set<string>();
  if (typeof values?.network_name === "string" && values.network_name.trim())
    names.add(values.network_name.trim());

  const ids: string[] = [];
  if (typeof values?.network_id === "string" && values.network_id)
    ids.push(values.network_id);
  if (typeof values?.network_ids === "string")
    ids.push(...values.network_ids.split(/[\s,]+/).filter(Boolean));
  const resolvedIds = networkNamesForIds(snapshot, ids);
  if (!resolvedIds) return { kind: "global" };
  resolvedIds.forEach((name) => names.add(name));
  return names.size > 0
    ? { kind: "networks", names: [...names] }
    : { kind: "selected" };
}

export function coordinatorGovernanceFreezeReasonForAction(
  action: Pick<NodeUiAction, "command">,
  snapshot: NodeSnapshot,
  selectedNetwork: string,
  values?: ActionValues,
): CoordinatorGovernanceFreezeReason | null {
  if (!actionRequiresCoordinatorGovernance(action)) return null;
  const scope = actionGovernanceScope(action, snapshot, values);
  if (scope.kind === "global") {
    return (
      (snapshot.embedded_services ?? [])
        .map((service) =>
          coordinatorGovernanceFreezeReason(snapshot, service.network_name),
        )
        .find((reason): reason is CoordinatorGovernanceFreezeReason =>
          Boolean(reason),
        ) ?? null
    );
  }
  const names = scope.kind === "selected" ? [selectedNetwork] : scope.names;
  const reasons = names.map((network) =>
    coordinatorGovernanceFreezeReason(snapshot, network),
  );
  return (
    reasons.find((reason): reason is CoordinatorGovernanceFreezeReason =>
      Boolean(reason),
    ) ?? null
  );
}

/** Fail closed when an embedded Coordinator omits or reports an unsafe status. */
export function coordinatorGovernanceFreezeReason(
  snapshot: NodeSnapshot,
  selectedNetwork: string,
): CoordinatorGovernanceFreezeReason | null {
  const selectedService = (snapshot.embedded_services ?? []).find(
    (candidate) => candidate.network_name === selectedNetwork,
  );
  const network = selectedService
    ? selectedNetwork
    : defaultNetworkName(snapshot, selectedNetwork);
  const service =
    selectedService ??
    (snapshot.embedded_services ?? []).find(
      (candidate) => candidate.network_name === network,
    );
  if (!service) return null;
  const status = service.coordinator_candidates;
  if (!status) return "status_missing";
  if (status.emergency_leader?.state === "active")
    return "emergency_leader_active";
  if (status.emergency !== "none") return status.emergency;
  if (status.control_plane?.governance_writable !== true)
    return "control_plane_not_writable";
  return null;
}

// 中继角色只能由托管该网络内嵌服务的节点切换：后端 set_relay_role 在
// owns_embedded_services=false 时直接返回 Unavailable
// (crates/client/src/node/runtime_control.rs 的 set_relay_role)。这里提前判定，
// 避免用户在页面上点了才看到“服务暂时不可用”。
function hostsNetworkServices(
  snapshot: NodeSnapshot,
  selectedNetwork: string,
): boolean {
  const services = snapshot.embedded_services ?? [];
  if (services.some((service) => service.network_name === selectedNetwork))
    return true;
  return services.some(
    (service) =>
      service.network_name === defaultNetworkName(snapshot, selectedNetwork),
  );
}

export function executionBlockReason(
  action: NodeUiAction,
  snapshot: NodeSnapshot,
  selectedNetwork: string,
): BlockReason | null {
  if (!snapshot.permissions?.permissions.includes(action.permission))
    return "permission_denied";
  if (action.id === "set_exit_node_role" || action.id === "toggle_local_exit") {
    const exitCapability = snapshot.capabilities?.capabilities.find(
      (capability) => capability.kind === "exit",
    );
    if (
      exitCapability?.state === "unsupported" ||
      (exitCapability?.state === "unknown" &&
        snapshot.exit_node_capabilities?.supported === false)
    ) {
      return "exit_node_unsupported";
    }
  }
  if (action.id === "rebuild_tun" && !snapshot.tun_capabilities?.can_rebuild) {
    return tunBlockReason(snapshot.tun_capabilities);
  }
  if (action.id === "set_relay_role" && !hostsNetworkServices(snapshot, selectedNetwork)) {
    return "relay_not_hosted";
  }
  const recoveringFailedNode = snapshot.lifecycle.phase === "failed" &&
    ["stop_node", "restart_node", "shutdown_node"].includes(action.id);
  if (
    action.availability === "node_running" &&
    snapshot.lifecycle.phase !== "running" &&
    !recoveringFailedNode
  )
    return "node_not_running";
  if (
    action.availability === "node_stopped" &&
    snapshot.lifecycle.phase !== "stopped" &&
    snapshot.lifecycle.phase !== "failed"
  )
    return "node_not_stopped";
  if (
    action.availability === "network_online" &&
    !snapshot.networks.some((network) => network.status === "online" ||
      (["stop_networks", "restart_networks"].includes(action.id) &&
        network.name === selectedNetwork && ["connecting", "degraded"].includes(network.status)))
  ) {
    return "no_online_network";
  }
  if (
    action.availability === "network_selected" &&
    !snapshot.networks.some((network) => network.name === selectedNetwork) &&
    !(action.id === "leave_network" && snapshot.configuration?.networks.some((network) => network.network_name === selectedNetwork))
  ) {
    return "no_network_selected";
  }
  if (action.backend_status !== "implemented") return "backend_unavailable";
  return null;
}

export function blockReasonText(
  reason: BlockReason | null,
  locale: Locale,
): string {
  return reason ? label(locale, `blocked.${reason}`) : "";
}

export function invitationNetworkOptions(snapshot: NodeSnapshot) {
  const targets = new Map<string, string>();
  const profiles = new Map(snapshot.network_profiles?.map((profile) => [profile.network_id, profile]));
  for (const entry of [
    ...(snapshot.memberships ?? []).map((entry) => ({
      id: entry.network_id, name: entry.network_name, role: entry.role,
    })),
    ...(snapshot.topology?.boundaries ?? []).map((entry) => ({
      id: entry.network_id, name: entry.name, role: entry.viewer_role,
    })),
  ]) {
    if (entry.role !== "owner" && entry.role !== "administrator") continue;
    const profile = profiles.get(entry.id);
    if (!profile || profile.join_mode === "invite_only") {
      targets.set(entry.id, entry.name);
    }
  }
  return Array.from(targets, ([value, text]) => ({ value, text }));
}

export function defaultFieldValue(
  action: NodeUiAction,
  field: NodeUiField,
  snapshot: NodeSnapshot,
  selectedNetwork: string,
): string | boolean {
  const network = defaultNetworkName(snapshot, selectedNetwork);
  if (action.id === "create_invitation") {
    // Invitations default to the narrowest grant: one redemption, one day.
    if (field.id === "max_uses") return "1";
    if (field.id === "expires_in_ms") return String(24 * 60 * 60 * 1000);
    if (field.id === "network_id") {
      const targets = invitationNetworkOptions(snapshot);
      return targets.find(({ text }) => text === network)?.value ?? targets[0]?.value ?? "";
    }
  }
  const profileAction =
    action.id === "preview_network_profile" ||
    action.id === "update_network_profile";
  const profile = profileAction
    ? (snapshot.network_profiles ?? []).find((entry) => entry.name === network)
    : undefined;
  if (profile) {
    if (field.id === "network_name") return profile.name;
    if (field.id === "expected_revision") return String(profile.revision);
    if (field.id === "purpose") return profile.purpose;
    if (field.id === "icon") return profile.icon;
    if (field.id === "language") return profile.language;
    if (field.id === "region") return profile.region;
    if (field.id === "tags") return profile.tags.join(",");
    if (field.id === "capability_declarations")
      return profile.capability_declarations.join(",");
    if (field.id === "visibility") return profile.visibility;
    if (field.id === "join_mode") return profile.join_mode;
    if (field.id === "exit_contribution_mode")
      return profile.exit_contribution_mode;
    if (field.id === "exit_contribution") return profile.exit_contribution;
    if (field.id === "exit_contribution_scope")
      return profile.exit_contribution_scope;
  }
  if (field.id === "purpose") return "Owner-created network";
  if (field.id === "icon") return "network";
  if (field.id === "language") return "und";
  if (field.id === "region") return "ZZ";
  if (field.id === "tags") return "";
  if (field.id === "capability_declarations") return "";
  if (field.id === "index_url")
    return snapshot.discovery_index?.index_url ?? "";
  if (field.id === "visibility") return "unlisted";
  if (field.id === "join_mode") return "invite_only";
  if (field.id === "exit_contribution_mode") return "disabled";
  if (field.id === "exit_contribution") return "not_required";
  if (field.id === "exit_contribution_scope") return "not_applicable";
  if (field.id === "exit_selection_policy_json")
    return action.id === "create_network" ? "{}" : "";
  if (field.id === "signaling_port") return "6666";
  if (field.id === "relay_port") return "6667";
  if (field.id === "timeout_ms") return "1500";
  if (field.input === "admin_recovery_request_json") return "";
  if (field.input === "admin_recovery_request_id") return "";
  if (field.input === "admin_recovery_reason") return "";
  if (action.id === "update_coordinator_candidates") {
    const status = snapshot.embedded_services?.find(
      (service) => service.network_name === network,
    )?.coordinator_candidates;
    if (field.id === "candidates_json") return JSON.stringify(status?.config?.candidates ?? []);
    if (field.id === "expected_revision") {
      return status?.config ? String(status.config.revision) : status?.config_state === "missing" ? "0" : "";
    }
    if (field.id === "effective_from_unix_ms") {
      return status?.config ? String(status.config.effective_from_unix_ms) : "";
    }
    if (field.id === "expires_at_unix_ms") {
      return status?.config ? String(status.config.expires_at_unix_ms) : "";
    }
  }
  if (field.id === "willingness") return "willing";
  if (field.id === "cpu_cores") return "1";
  if (field.id === "memory_bytes") return "67108864";
  if (field.id === "max_connections") return "100";
  if (field.id === "validity_ms") return "60000";
  if (
    field.id === "auto_connect" ||
    field.id === "start" ||
    field.id === "is_exit_node" ||
    field.id === "reachable_via_relay"
  )
    return true;
  if (field.id === "all") return action.id === "cleanup_node_residuals";
  if (field.id === "enabled") return false;
  if (field.id === "network_name") return network;
  if (field.input === "network_selection") return network || "default";
  if (field.input === "network_mode") return "dual_stack";
  if (field.id === "ipv4_pool") return "10.8.0.0/24";
  if (field.id === "ipv6_pool") return "fd00::/120";
  const config = (snapshot.configuration?.networks ?? []).find(
    (entry) => entry.network_name === network,
  );
  if (field.id === "mode") return config?.routing_mode ?? "mesh_only";
  if (field.id === "exit_node") return config?.exit_node ?? "";
  if (field.id === "role") {
    if (action.id === "create_invitation") return "member";
    return action.id === "set_relay_role" ? "relay" : "exit_node";
  }
  if (field.id === "display_name") return snapshot.identity?.display_name ?? "";
  if (field.id === "avatar") return snapshot.identity?.avatar ?? "";
  if (field.id === "expected_fingerprint")
    return snapshot.identity?.public_key_fingerprint ?? "";
  return "";
}

export function initialActionValues(
  action: NodeUiAction,
  snapshot: NodeSnapshot,
  selectedNetwork: string,
): ActionValues {
  return Object.fromEntries(
    action.fields.map((field) => [
      field.id,
      defaultFieldValue(action, field, snapshot, selectedNetwork),
    ]),
  );
}

function blank(value: string | boolean | undefined): boolean {
  return (
    value === undefined || (typeof value === "string" && value.trim() === "")
  );
}

const INVITE_TOKEN_PREFIX = "fkinv1_";
// 256-bit key words for ChaCha-style ARX keystream encryption of opaque invitation tokens
const INVITE_KEY_WORDS = new Uint32Array([
  0x466b496e, 0x76319b52, 0xc41d7ea3, 0x680fd53a,
  0x812cf749, 0xb65013e8, 0x97346cdf, 0x21a85b0e,
]);

function rotl32(v: number, n: number): number {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
}

function chachaBlock(nonce: Uint8Array, counter: number): Uint8Array {
  const nv = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  const init = new Uint32Array([
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    INVITE_KEY_WORDS[0], INVITE_KEY_WORDS[1], INVITE_KEY_WORDS[2], INVITE_KEY_WORDS[3],
    INVITE_KEY_WORDS[4], INVITE_KEY_WORDS[5], INVITE_KEY_WORDS[6], INVITE_KEY_WORDS[7],
    counter >>> 0,
    nv.getUint32(0, true),
    nv.getUint32(4, true),
    nv.getUint32(8, true),
  ]);
  const s = new Uint32Array(init);
  for (let r = 0; r < 10; r++) {
    quarterRound(s, 0, 4, 8, 12);
    quarterRound(s, 1, 5, 9, 13);
    quarterRound(s, 2, 6, 10, 14);
    quarterRound(s, 3, 7, 11, 15);
    quarterRound(s, 0, 5, 10, 15);
    quarterRound(s, 1, 6, 11, 12);
    quarterRound(s, 2, 7, 8, 13);
    quarterRound(s, 3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) {
    ov.setUint32(i * 4, (s[i] + init[i]) >>> 0, true);
  }
  return out;
}

function xorChaCha(nonce: Uint8Array, input: Uint8Array): Uint8Array {
  const out = new Uint8Array(input.length);
  for (let offset = 0, block = 1; offset < input.length; offset += 64, block++) {
    const ks = chachaBlock(nonce, block);
    const len = Math.min(64, input.length - offset);
    for (let i = 0; i < len; i++) {
      out[offset + i] = input[offset + i] ^ ks[i];
    }
  }
  return out;
}

function inviteAuthTag(nonce: Uint8Array, cipher: Uint8Array): Uint8Array {
  const macKey = chachaBlock(nonce, 0);
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < 32; i++) {
    h1 = Math.imul(h1 ^ macKey[i], 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ macKey[i + 32], 0x85ebca6b) >>> 0;
  }
  for (let i = 0; i < cipher.length; i++) {
    h1 = Math.imul(h1 ^ cipher[i], 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (cipher[i] + (i & 0xff)), 0xc2b2ae35) >>> 0;
  }
  const out = new Uint8Array(8);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, (h1 ^ (h2 >>> 13)) >>> 0, true);
  dv.setUint32(4, (h2 ^ (h1 >>> 17)) >>> 0, true);
  return out;
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str: string): Uint8Array | null {
  try {
    const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/**
 * Encrypt all invitation credentials (coordinator URL with IP/domain/port,
 * network_id, auth token/code, and optional identity metadata) into a single
 * opaque ChaCha20-encrypted token (`fkinv1_...`) with zero plaintext exposure.
 */
export function encodeInvitationLink(
  payload: InvitationLinkPayload & {
    inviter?: string;
    role?: string;
    expires_at?: number;
  },
): string {
  const plain = new TextEncoder().encode(
    JSON.stringify({
      v: 1,
      n: payload.network_id,
      u: payload.coordinator_url,
      c: payload.code,
      ...(payload.inviter ? { i: payload.inviter } : {}),
      ...(payload.role ? { r: payload.role } : {}),
      ...(payload.expires_at ? { e: payload.expires_at } : {}),
    }),
  );
  const nonce = new Uint8Array(12);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(nonce);
  } else {
    for (let i = 0; i < nonce.length; i++) nonce[i] = Math.floor(Math.random() * 256);
  }
  const cipher = xorChaCha(nonce, plain);
  const tag = inviteAuthTag(nonce, cipher);
  const blob = new Uint8Array(nonce.length + cipher.length + tag.length);
  blob.set(nonce, 0);
  blob.set(cipher, nonce.length);
  blob.set(tag, nonce.length + cipher.length);
  return `${INVITE_TOKEN_PREFIX}${toBase64Url(blob)}`;
}

function validateInvitationPayload(
  networkId: string,
  coordinatorUrl: string,
  code: string,
): InvitationLinkPayload | null {
  try {
    const coordinator = new URL(coordinatorUrl);
    if (
      !networkId ||
      !["ws:", "wss:"].includes(coordinator.protocol) ||
      !coordinator.hostname ||
      coordinator.username ||
      coordinator.password ||
      !/^fkinv_[A-Za-z0-9_-]{43}$/.test(code)
    ) {
      return null;
    }
    return {
      network_id: networkId,
      coordinator_url: coordinatorUrl,
      code,
    };
  } catch {
    return null;
  }
}

export function isInvitationLinkInput(value: string): boolean {
  return /^fkinv1_[A-Za-z0-9_-]{28,}$/.test(value.trim());
}

export function parseInvitationLink(value: string): InvitationLinkPayload | null {
  const trimmed = value.trim();
  if (!trimmed.startsWith(INVITE_TOKEN_PREFIX)) return null;
  const blob = fromBase64Url(trimmed.slice(INVITE_TOKEN_PREFIX.length));
  if (!blob || blob.length <= 20) return null;
  const nonce = blob.subarray(0, 12);
  const cipher = blob.subarray(12, blob.length - 8);
  const tag = blob.subarray(blob.length - 8);
  const expected = inviteAuthTag(nonce, cipher);
  let diff = 0;
  for (let i = 0; i < 8; i++) diff |= tag[i] ^ expected[i];
  if (diff !== 0) return null;
  const plain = xorChaCha(nonce, cipher);
  try {
    const parsed = JSON.parse(new TextDecoder().decode(plain)) as {
      n?: string;
      u?: string;
      c?: string;
    };
    return validateInvitationPayload(
      String(parsed.n ?? "").trim(),
      String(parsed.u ?? "").trim(),
      String(parsed.c ?? "").trim(),
    );
  } catch {
    return null;
  }
}

function validJoinRequestId(value: string): boolean {
  if (!/^join_[A-Za-z0-9_-]{43}$/.test(value)) return false;
  try {
    const decoded = atob(
      value.slice("join_".length).replace(/-/g, "+").replace(/_/g, "/") + "=",
    );
    return decoded.length === 32;
  } catch {
    return false;
  }
}

function validJoinRequestText(value: string, maxLength: number): boolean {
  return (
    value.trim() !== "" &&
    value.trim() === value &&
    !/\p{Cc}/u.test(value) &&
    [...value].length <= maxLength
  );
}

function validAdminRecoveryRequestId(value: string): boolean {
  if (!/^recovery_[A-Za-z0-9_-]{43}$/.test(value)) return false;
  try {
    const decoded = atob(
      value
        .slice("recovery_".length)
        .replace(/-/g, "+")
        .replace(/_/g, "/") + "=",
    );
    return decoded.length === 32;
  } catch {
    return false;
  }
}

function validAdminRecoveryReason(value: string): boolean {
  return (
    value.trim() !== "" &&
    value.trim() === value &&
    !/\p{Cc}/u.test(value) &&
    [...value].length <= 512
  );
}

function parseAdminRecoveryRequest(
  value: string | boolean | undefined,
  locale: Locale,
): AdminRecoveryRequest {
  let parsed: unknown;
  try {
    parsed = JSON.parse(String(value ?? ""));
  } catch {
    throw new Error(
      label(locale, "validation.admin_recovery_request_json_invalid"),
    );
  }
  if (!record(parsed) || !record(parsed.proposal)) {
    throw new Error(
      label(locale, "validation.admin_recovery_request_json_invalid"),
    );
  }
  if (
    parsed.approvals !== undefined &&
    !Array.isArray(parsed.approvals)
  ) {
    throw new Error(
      label(locale, "validation.admin_recovery_request_json_invalid"),
    );
  }
  return parsed as AdminRecoveryRequest;
}

function parseJoinRequestReviews(
  value: string | boolean | undefined,
  locale: Locale,
): NodeJoinRequestReviewItem[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(String(value ?? ""));
  } catch {
    throw new Error(label(locale, "join_request.error.invalid_request"));
  }
  if (!Array.isArray(parsed)) {
    throw new Error(label(locale, "join_request.error.invalid_request"));
  }
  if (parsed.length === 0) {
    throw new Error(label(locale, "join_request.error.batch_empty"));
  }
  if (parsed.length > 100) {
    throw new Error(label(locale, "join_request.error.batch_too_large"));
  }

  const seen = new Set<string>();
  const reviews: NodeJoinRequestReviewItem[] = [];
  for (const item of parsed) {
    if (!record(item)) {
      throw new Error(label(locale, "join_request.error.invalid_request"));
    }
    const requestId =
      typeof item.request_id === "string" ? item.request_id : "";
    if (!validJoinRequestId(requestId)) {
      throw new Error(label(locale, "join_request.error.invalid_request_id"));
    }
    if (seen.has(requestId)) {
      throw new Error(label(locale, "join_request.error.batch_duplicate"));
    }
    seen.add(requestId);
    if (
      !Number.isSafeInteger(item.expected_revision) ||
      Number(item.expected_revision) <= 0
    ) {
      throw new Error(label(locale, "join_request.error.invalid_revision"));
    }
    if (
      item.action !== "approve" &&
      item.action !== "reject" &&
      item.action !== "request_information"
    ) {
      throw new Error(label(locale, "join_request.error.invalid_request"));
    }
    const note = item.note;
    if (note !== undefined && note !== null && typeof note !== "string") {
      throw new Error(label(locale, "join_request.error.invalid_action_note"));
    }
    if (item.action === "approve" && note !== undefined && note !== null) {
      throw new Error(label(locale, "join_request.error.invalid_action_note"));
    }
    if (
      item.action === "request_information" &&
      (note === undefined || note === null)
    ) {
      throw new Error(label(locale, "join_request.error.information_required"));
    }
    if (typeof note === "string" && !validJoinRequestText(note, 500)) {
      throw new Error(label(locale, "join_request.error.invalid_action_note"));
    }
    reviews.push({
      request_id: requestId,
      expected_revision: Number(item.expected_revision),
      action: item.action,
      ...(typeof note === "string" ? { note } : {}),
    });
  }
  return reviews;
}

function splitNames(value: string | boolean | undefined): string[] {
  return String(value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function policyNetworkIds(
  value: string | boolean | undefined,
  locale: Locale,
): string[] {
  const ids = String(value ?? "")
    .split(/[,\s]+/)
    .map((item) => item.trim())
    .filter(Boolean);
  const seen = new Set<string>();
  for (const id of ids) {
    if (!/^net_[A-Za-z0-9_-]{43}$/.test(id) || seen.has(id)) {
      throw new Error(label(locale, "validation.policy_network_ids_invalid"));
    }
    seen.add(id);
  }
  if (ids.length === 0)
    throw new Error(label(locale, "validation.policy_network_ids_required"));
  return ids;
}

function networkSelection(
  value: string | boolean | undefined,
): NodeNetworkSelection {
  const normalized = String(value ?? "").trim();
  if (normalized === "none" || normalized === "default" || normalized === "all")
    return normalized;
  return { named: splitNames(value) };
}

function booleanValue(
  value: string | boolean | undefined,
  locale: Locale,
): boolean {
  if (typeof value === "boolean") return value;
  const normalized = String(value ?? "")
    .trim()
    .toLowerCase();
  if (["true", "1", "yes", "on"].includes(normalized)) return true;
  if (["false", "0", "no", "off", ""].includes(normalized)) return false;
  throw new Error(
    i18n().tr(locale, "validation.boolean_invalid", { value: normalized }),
  );
}

function required(
  values: ActionValues,
  id: string,
  locale: Locale,
): string | boolean {
  const value = values[id];
  if (blank(value))
    throw new Error(
      i18n().tr(locale, "validation.missing_field", { field: id }),
    );
  return value;
}

function optional(values: ActionValues, id: string): string | null {
  const value = values[id];
  return blank(value) ? null : String(value).trim();
}

function revisionValue(
  value: string | boolean,
  field: string,
  locale: Locale,
): number {
  const revision = Number(value);
  if (!Number.isSafeInteger(revision) || revision < 0) {
    throw new Error(
      i18n().tr(locale, "validation.revision_invalid", { field }),
    );
  }
  return revision;
}

function coordinatorCandidatesJson(
  value: string | boolean,
  locale: Locale,
): CoordinatorCandidate[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(String(value));
  } catch {
    throw new Error(
      label(locale, "validation.coordinator_candidates_json_invalid"),
    );
  }
  if (!Array.isArray(parsed) || parsed.length > 32) {
    throw new Error(
      label(locale, "validation.coordinator_candidates_json_invalid"),
    );
  }
  const nodes = new Set<string>();
  const priorities = new Set<number>();
  return parsed.map((entry, index) => {
    if (!record(entry)) {
      throw new Error(
        i18n().tr(locale, "validation.coordinator_candidate_invalid", {
          index: index + 1,
        }),
      );
    }
    const nodeId = String(entry.node_id ?? "").trim();
    const priority = Number(entry.priority);
    if (
      !nodeId ||
      !Number.isSafeInteger(priority) ||
      priority < 0 ||
      priority > 0xffff_ffff ||
      nodes.has(nodeId) ||
      priorities.has(priority)
    ) {
      throw new Error(
        i18n().tr(locale, "validation.coordinator_candidate_invalid", {
          index: index + 1,
        }),
      );
    }
    nodes.add(nodeId);
    priorities.add(priority);
    return { node_id: nodeId, priority };
  });
}

function configurationObject(
  value: unknown,
  locale: Locale,
): Record<string, unknown> {
  if (!record(value)) {
    throw new Error(label(locale, "validation.configuration_object"));
  }
  const candidate = record(value.networks) ? value.networks : value;
  if (!record(candidate) || Object.keys(candidate).length === 0) {
    throw new Error(label(locale, "validation.configuration_networks_empty"));
  }
  for (const [name, network] of Object.entries(candidate)) {
    if (!/^[A-Za-z0-9._-]+$/.test(name) || name === "." || name === "..") {
      throw new Error(
        i18n().tr(locale, "validation.configuration_network_name", { name }),
      );
    }
    if (!record(network)) {
      throw new Error(
        i18n().tr(locale, "validation.configuration_network_object", { name }),
      );
    }
  }
  return candidate;
}

export function parseConfigurationNetworks(
  value: string,
  locale: Locale,
): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error(label(locale, "validation.configuration_json_invalid"));
  }
  return configurationObject(parsed, locale);
}

function configurationDocument(value: unknown): ConfigurationDocument {
  if (
    !record(value) ||
    !Number.isSafeInteger(value.schema_version) ||
    !Number.isSafeInteger(value.revision) ||
    !record(value.networks)
  ) {
    fail("configuration document invalid");
  }
  return value as ConfigurationDocument;
}

function configurationPreview(value: unknown): ConfigurationPreview {
  if (
    !record(value) ||
    !configurationDocument(value.current) ||
    !configurationDocument(value.candidate)
  ) {
    fail("configuration preview invalid");
  }
  if (!Array.isArray(value.diffs) || !Array.isArray(value.validation_errors)) {
    fail("configuration preview details invalid");
  }
  return value as ConfigurationPreview;
}

function configurationApplied(value: unknown): ConfigurationApplyResult {
  if (
    !record(value) ||
    !configurationDocument(value.document) ||
    !Array.isArray(value.diffs)
  ) {
    fail("configuration apply result invalid");
  }
  return value as ConfigurationApplyResult;
}

function configurationHistory(value: unknown): ConfigurationHistoryEntry[] {
  if (!Array.isArray(value)) fail("configuration history invalid");
  for (const entry of value) {
    if (
      !record(entry) ||
      !Number.isSafeInteger(entry.revision) ||
      !Array.isArray(entry.changed_paths)
    ) {
      fail("configuration history entry invalid");
    }
  }
  return value as ConfigurationHistoryEntry[];
}

function policySnapshot(value: unknown): PolicySnapshot {
  try {
    return validatePolicySnapshot(value);
  } catch (error) {
    fail(error instanceof Error ? error.message : "policy snapshot invalid");
  }
}

function policyAffectedObjects(value: unknown): PolicyAffectedObject[] {
  for (const entry of arrayValue(value, "policy affected objects invalid")) {
    if (
      !record(entry) ||
      !POLICY_OBJECT_KINDS.has(entry.kind as PolicyObjectKind)
    ) {
      fail("policy affected object invalid");
    }
    if (entry.network_id !== undefined && entry.network_id !== null)
      stringValue(entry.network_id, "policy affected network id invalid", true);
    if (entry.object_id !== undefined && entry.object_id !== null)
      stringValue(entry.object_id, "policy affected object id invalid", true);
  }
  return value as PolicyAffectedObject[];
}

function policyDiffs(value: unknown): PolicyDiffEntry[] {
  for (const entry of arrayValue(value, "policy diff entries invalid")) {
    if (!record(entry)) fail("policy diff entry invalid");
    stringValue(entry.path, "policy diff path invalid", true);
    if (!POLICY_CHANGE_KINDS.has(String(entry.change)))
      fail("policy diff change invalid");
  }
  return value as PolicyDiffEntry[];
}

function policyRisk(value: unknown): PolicyRiskSummary {
  if (!record(value)) fail("policy risk summary invalid");
  if (!POLICY_RISK_LEVELS.has(value.level as PolicyRiskLevel))
    fail("policy risk level invalid");
  for (const reason of arrayValue(value.reasons, "policy risk reasons invalid"))
    if (!POLICY_RISK_REASONS.has(reason as PolicyRiskReason))
      fail("policy risk reason invalid");
  booleanValueRaw(
    value.privilege_expansion,
    "policy privilege expansion flag invalid",
  );
  booleanValueRaw(
    value.requires_explicit_confirmation,
    "policy explicit confirmation flag invalid",
  );
  booleanValueRaw(
    value.requires_recent_reauthentication,
    "policy recent authentication flag invalid",
  );
  return value as PolicyRiskSummary;
}

function policyCurrent(value: unknown): PolicyCurrent {
  if (!record(value)) fail("current policy invalid");
  nonNegativeInteger(value.revision, "current policy revision invalid");
  policySnapshot(value.snapshot);
  return value as PolicyCurrent;
}

function policyPreview(value: unknown): PolicyPreview {
  if (!record(value)) fail("policy preview invalid");
  nonNegativeInteger(
    value.expected_revision,
    "policy expected revision invalid",
  );
  nonNegativeInteger(value.current_revision, "policy current revision invalid");
  policySnapshot(value.current);
  policySnapshot(value.candidate);
  policyDiffs(value.diffs);
  policyAffectedObjects(value.affected_objects);
  policyRisk(value.risk);
  for (const networkId of stringArray(
    value.network_ids,
    "policy network ids invalid",
  )) {
    if (!/^net_[A-Za-z0-9_-]{43}$/.test(networkId))
      fail("policy network id invalid");
  }
  for (const field of [
    "can_apply",
    "has_changes",
    "includes_local_policy",
    "revision_conflict",
  ] as const)
    booleanValueRaw(value[field], `policy ${field} flag invalid`);
  if (
    value.rollback_target_revision !== undefined &&
    value.rollback_target_revision !== null
  )
    nonNegativeInteger(
      value.rollback_target_revision,
      "policy rollback target invalid",
    );
  return value as PolicyPreview;
}

function policyHistoryEntry(value: unknown): PolicyHistoryEntry {
  if (!record(value)) fail("policy history entry invalid");
  if (!POLICY_CHANGE_ACTIONS.has(String(value.action)))
    fail("policy history action invalid");
  stringValue(value.actor, "policy history actor invalid", true);
  stringValue(value.source, "policy history source invalid", true);
  stringValue(value.transaction_id, "policy transaction id invalid", true);
  stringValue(value.occurred_at, "policy history timestamp invalid", true);
  nonNegativeInteger(
    value.previous_revision,
    "policy previous revision invalid",
  );
  nonNegativeInteger(value.revision, "policy history revision invalid");
  policyDiffs(value.diffs);
  policyAffectedObjects(value.affected_objects);
  policyRisk(value.risk);
  if (!record(value.network_acl_revisions))
    fail("policy ACL revisions invalid");
  for (const revision of Object.values(value.network_acl_revisions))
    nonNegativeInteger(revision, "policy ACL revision invalid");
  for (const field of ["local_policy_revision", "target_revision"] as const) {
    if (value[field] !== undefined && value[field] !== null)
      nonNegativeInteger(value[field], `policy ${field} invalid`);
  }
  return value as PolicyHistoryEntry;
}

function policyHistory(value: unknown): PolicyHistorySnapshot {
  if (!record(value)) fail("policy history invalid");
  nonNegativeInteger(value.current_revision, "policy history revision invalid");
  for (const entry of arrayValue(
    value.entries,
    "policy history entries invalid",
  ))
    policyHistoryEntry(entry);
  return value as PolicyHistorySnapshot;
}

function policyApplied(value: unknown): PolicyApplyResult {
  if (!record(value)) fail("policy apply result invalid");
  nonNegativeInteger(
    value.previous_revision,
    "policy previous revision invalid",
  );
  nonNegativeInteger(value.revision, "policy applied revision invalid");
  policySnapshot(value.snapshot);
  policyDiffs(value.diffs);
  policyAffectedObjects(value.affected_objects);
  policyRisk(value.risk);
  const noOp = booleanValueRaw(value.no_op, "policy no-op flag invalid");
  if (noOp && value.revision !== value.previous_revision)
    fail("policy no-op moved revision");
  if (noOp && value.audit !== undefined && value.audit !== null)
    fail("policy no-op unexpectedly has audit");
  if (!noOp && (!record(value.audit) || value.audit === null))
    fail("policy apply is missing audit");
  if (record(value.audit)) policyHistoryEntry(value.audit);
  return value as PolicyApplyResult;
}

function policyRolledBack(value: unknown): PolicyRollbackResult {
  if (!record(value)) fail("policy rollback result invalid");
  nonNegativeInteger(
    value.previous_revision,
    "policy previous revision invalid",
  );
  nonNegativeInteger(value.revision, "policy rolled back revision invalid");
  nonNegativeInteger(value.target_revision, "policy rollback target invalid");
  policySnapshot(value.snapshot);
  policyDiffs(value.diffs);
  policyAffectedObjects(value.affected_objects);
  policyRisk(value.risk);
  if (!record(value.audit)) fail("policy rollback is missing audit");
  const audit = policyHistoryEntry(value.audit);
  if (audit.action !== "rollback")
    fail("policy rollback audit action mismatch");
  return value as PolicyRollbackResult;
}

const TRAFFIC_POLICY_CHANGE_KINDS = new Set<string>(TRAFFIC_POLICY_CHANGE_KIND_VALUES);
const TRAFFIC_POLICY_OBJECT_KINDS = new Set<string>(TRAFFIC_POLICY_OBJECT_KIND_VALUES);
const TRAFFIC_POLICY_CHANGE_ACTIONS = new Set<string>(POLICY_CHANGE_ACTION_VALUES);
const TRAFFIC_POLICY_HISTORY_OUTCOMES = new Set<string>(TRAFFIC_POLICY_HISTORY_OUTCOME_VALUES);
const TRAFFIC_FAILURE_KINDS = new Set<string>(TRAFFIC_FAILURE_KIND_VALUES);

const TRAFFIC_PROTECTION_STATES = new Set<string>(TRAFFIC_PROTECTION_STATE_VALUES);

const TRAFFIC_SESSION_EVENT_KINDS = new Set<string>(TRAFFIC_SESSION_EVENT_KIND_VALUES);

function validateTrafficSessionSnapshot(value: unknown): void {
  if (!record(value)) fail("traffic session snapshot invalid");
  if (
    value.state !== undefined &&
    !TRAFFIC_PROTECTION_STATES.has(value.state as TrafficProtectionState)
  ) {
    fail("traffic session state invalid");
  }
  if (value.changed_at_unix_ms !== undefined)
    nonNegativeInteger(
      value.changed_at_unix_ms,
      "traffic session changed time invalid",
    );
  if (
    value.reason_code !== undefined &&
    value.reason_code !== null &&
    typeof value.reason_code !== "string"
  ) {
    fail("traffic session reason invalid");
  }
  if (
    value.failure !== undefined &&
    value.failure !== null &&
    !TRAFFIC_FAILURE_KINDS.has(String(value.failure))
  ) {
    fail("traffic session failure invalid");
  }
  if (value.validation !== undefined && value.validation !== null) {
    const validation = value.validation;
    if (!record(validation)) fail("traffic session validation invalid");
    for (const field of [
      "tun_validated",
      "routes_validated",
      "dns_validated",
      "reachability_validated",
    ]) {
      booleanValueRaw(validation[field], `traffic session ${field} invalid`);
    }
    nonNegativeInteger(
      validation.observed_at_unix_ms,
      "traffic session validation time invalid",
    );
  }
  if (value.state === "protected") {
    const validation = value.validation;
    if (
      !record(validation) ||
      validation.tun_validated !== true ||
      validation.routes_validated !== true ||
      validation.dns_validated !== true ||
      validation.reachability_validated !== true ||
      !Number.isSafeInteger(validation.observed_at_unix_ms) ||
      Number(validation.observed_at_unix_ms) <= 0
    ) {
      fail("protected traffic session lacks complete validation");
    }
  }
  if (value.events !== undefined) {
    for (const event of arrayValue(
      value.events,
      "traffic session events invalid",
    )) {
      if (!record(event)) fail("traffic session event invalid");
      if (!TRAFFIC_SESSION_EVENT_KINDS.has(String(event.kind)))
        fail("traffic session event kind invalid");
      if (!TRAFFIC_PROTECTION_STATES.has(event.state as TrafficProtectionState))
        fail("traffic session event state invalid");
      nonNegativeInteger(
        event.occurred_at_unix_ms,
        "traffic session event time invalid",
      );
      if (
        event.reason_code !== undefined &&
        event.reason_code !== null &&
        typeof event.reason_code !== "string"
      ) {
        fail("traffic session event reason invalid");
      }
      if (
        event.failure !== undefined &&
        event.failure !== null &&
        !TRAFFIC_FAILURE_KINDS.has(String(event.failure))
      ) {
        fail("traffic session event failure invalid");
      }
    }
  }
}
const TRAFFIC_FAILURE_OUTCOMES = new Set<string>(TRAFFIC_FAILURE_OUTCOME_VALUES);
const TRAFFIC_FAILURE_REASONS = new Set<string>(TRAFFIC_FAILURE_DECISION_REASON_VALUES);
const TRAFFIC_MATCH_RISK_KINDS = new Set([
  "always_matches",
  "any_destination",
  "any_port",
  "any_protocol",
  "any_application",
  "broad_cidr",
  "full_port_range",
]);
const NODE_ID_PATTERN = /^node_[A-Za-z0-9_-]{43}$/;
const NETWORK_ID_PATTERN = /^net_[A-Za-z0-9_-]{43}$/;

function trafficPolicyValue(value: unknown, message: string): void {
  try {
    parseTrafficPolicyJson(JSON.stringify(value));
  } catch {
    fail(message);
  }
}

function trafficPolicyAffectedObjects(
  value: unknown,
): TrafficPolicyAffectedObject[] {
  for (const entry of arrayValue(
    value,
    "traffic policy affected objects invalid",
  )) {
    if (
      !record(entry) ||
      !TRAFFIC_POLICY_OBJECT_KINDS.has(entry.kind as TrafficPolicyObjectKind)
    ) {
      fail("traffic policy affected object invalid");
    }
    if (entry.object_id !== undefined && entry.object_id !== null)
      stringValue(entry.object_id, "traffic policy affected object id invalid");
  }
  return value as TrafficPolicyAffectedObject[];
}

function trafficPolicyDiffs(value: unknown): TrafficPolicyDiffEntry[] {
  for (const entry of arrayValue(
    value,
    "traffic policy diff entries invalid",
  )) {
    if (!record(entry)) fail("traffic policy diff entry invalid");
    stringValue(entry.path, "traffic policy diff path invalid", true);
    if (
      !TRAFFIC_POLICY_CHANGE_KINDS.has(entry.change as TrafficPolicyChangeKind)
    )
      fail("traffic policy diff change invalid");
  }
  return value as TrafficPolicyDiffEntry[];
}

function trafficPolicyRuleRisks(value: unknown): void {
  const seenRuleIds = new Set<string>();
  for (const entry of arrayValue(value, "traffic policy rule risks invalid")) {
    if (!record(entry)) fail("traffic policy rule risk invalid");
    const ruleId = stringValue(
      entry.rule_id,
      "traffic policy risk rule id invalid",
      true,
    );
    if (seenRuleIds.has(ruleId)) fail("duplicate traffic policy risk rule id");
    seenRuleIds.add(ruleId);
    nonNegativeInteger(entry.priority, "traffic policy risk priority invalid");
    booleanValueRaw(entry.enabled, "traffic policy risk enabled flag invalid");
    for (const risk of arrayValue(
      entry.risks,
      "traffic policy match risks invalid",
    )) {
      if (!record(risk) || !TRAFFIC_MATCH_RISK_KINDS.has(String(risk.kind))) {
        fail("traffic policy match risk invalid");
      }
      if (risk.kind === "broad_cidr") {
        stringValue(risk.cidr, "traffic policy broad CIDR invalid", true);
        nonNegativeInteger(
          risk.prefix_len,
          "traffic policy broad CIDR prefix invalid",
        );
      }
      if (risk.kind === "full_port_range") {
        nonNegativeInteger(
          risk.start,
          "traffic policy full port range start invalid",
        );
        nonNegativeInteger(
          risk.end,
          "traffic policy full port range end invalid",
        );
      }
    }
  }
}

function trafficPolicyHistoryEntry(value: unknown): TrafficPolicyHistoryEntry {
  if (!record(value)) fail("traffic policy history entry invalid");
  if (!TRAFFIC_POLICY_CHANGE_ACTIONS.has(String(value.action)))
    fail("traffic policy history action invalid");
  if (!TRAFFIC_POLICY_HISTORY_OUTCOMES.has(String(value.outcome)))
    fail("traffic policy history outcome invalid");
  stringValue(value.actor, "traffic policy history actor invalid", true);
  stringValue(value.source, "traffic policy history source invalid", true);
  stringValue(
    value.transaction_id,
    "traffic policy transaction id invalid",
    true,
  );
  stringValue(
    value.occurred_at,
    "traffic policy history timestamp invalid",
    true,
  );
  stringValue(
    value.content_hash,
    "traffic policy history content hash invalid",
    true,
  );
  nonNegativeInteger(
    value.candidate_revision,
    "traffic policy candidate revision invalid",
  );
  nonNegativeInteger(
    value.previous_revision,
    "traffic policy previous revision invalid",
  );
  for (const field of ["applied_revision", "target_revision"] as const) {
    if (value[field] !== undefined && value[field] !== null)
      nonNegativeInteger(value[field], `traffic policy ${field} invalid`);
  }
  for (const field of ["reason", "reason_code"] as const) {
    if (value[field] !== undefined && value[field] !== null)
      stringValue(value[field], `traffic policy history ${field} invalid`);
  }
  trafficPolicyDiffs(value.diffs);
  trafficPolicyAffectedObjects(value.affected_objects);
  return value as TrafficPolicyHistoryEntry;
}

function trafficPolicyCurrent(value: unknown): TrafficPolicyCurrent {
  if (!record(value)) fail("current traffic policy invalid");
  const revision = nonNegativeInteger(
    value.revision,
    "current traffic policy revision invalid",
  );
  stringValue(value.content_hash, "traffic policy content hash invalid", true);
  trafficPolicyValue(value.policy, "current traffic policy invalid");
  if (record(value.policy) && value.policy.revision !== revision)
    fail("traffic policy revision mismatch");
  return value as TrafficPolicyCurrent;
}

function trafficPolicyPreview(value: unknown): TrafficPolicyPreview {
  if (!record(value)) fail("traffic policy preview invalid");
  nonNegativeInteger(
    value.expected_revision,
    "traffic policy expected revision invalid",
  );
  const currentRevision = nonNegativeInteger(
    value.current_revision,
    "traffic policy current revision invalid",
  );
  const candidateRevision = nonNegativeInteger(
    value.candidate_revision,
    "traffic policy candidate revision invalid",
  );
  trafficPolicyValue(value.current, "traffic policy preview current invalid");
  trafficPolicyValue(
    value.candidate,
    "traffic policy preview candidate invalid",
  );
  if (record(value.current) && value.current.revision !== currentRevision)
    fail("traffic policy current revision mismatch");
  if (record(value.candidate) && value.candidate.revision !== candidateRevision)
    fail("traffic policy candidate revision mismatch");
  trafficPolicyDiffs(value.diffs);
  trafficPolicyAffectedObjects(value.affected_objects);
  trafficPolicyRuleRisks(value.risks);
  for (const field of [
    "can_apply",
    "has_changes",
    "revision_conflict",
  ] as const)
    booleanValueRaw(value[field], `traffic policy ${field} flag invalid`);
  if (
    value.rollback_target_revision !== undefined &&
    value.rollback_target_revision !== null
  )
    nonNegativeInteger(
      value.rollback_target_revision,
      "traffic policy rollback target invalid",
    );
  return value as TrafficPolicyPreview;
}

function trafficPolicyApplied(value: unknown): TrafficPolicyApplyResult {
  if (!record(value)) fail("traffic policy apply result invalid");
  const previousRevision = nonNegativeInteger(
    value.previous_revision,
    "traffic policy previous revision invalid",
  );
  const revision = nonNegativeInteger(
    value.revision,
    "traffic policy applied revision invalid",
  );
  stringValue(value.content_hash, "traffic policy content hash invalid", true);
  trafficPolicyValue(value.policy, "traffic policy apply policy invalid");
  if (record(value.policy) && value.policy.revision !== revision)
    fail("traffic policy applied revision mismatch");
  trafficPolicyDiffs(value.diffs);
  trafficPolicyAffectedObjects(value.affected_objects);
  const noOp = booleanValueRaw(
    value.no_op,
    "traffic policy no-op flag invalid",
  );
  if (noOp && revision !== previousRevision)
    fail("traffic policy no-op moved revision");
  if (noOp && value.history !== undefined && value.history !== null)
    fail("traffic policy no-op unexpectedly has history");
  if (!noOp && (!record(value.history) || value.history === null))
    fail("traffic policy apply is missing history");
  if (record(value.history)) {
    const history = trafficPolicyHistoryEntry(value.history);
    if (history.action !== "apply")
      fail("traffic policy apply history action mismatch");
  }
  return value as TrafficPolicyApplyResult;
}

function trafficPolicyHistory(value: unknown): TrafficPolicyHistorySnapshot {
  if (!record(value)) fail("traffic policy history invalid");
  nonNegativeInteger(
    value.current_revision,
    "traffic policy history revision invalid",
  );
  for (const entry of arrayValue(
    value.entries,
    "traffic policy history entries invalid",
  ))
    trafficPolicyHistoryEntry(entry);
  return value as TrafficPolicyHistorySnapshot;
}

function trafficPolicyRolledBack(value: unknown): TrafficPolicyRollbackResult {
  if (!record(value)) fail("traffic policy rollback result invalid");
  nonNegativeInteger(
    value.previous_revision,
    "traffic policy previous revision invalid",
  );
  const revision = nonNegativeInteger(
    value.revision,
    "traffic policy rolled back revision invalid",
  );
  nonNegativeInteger(
    value.target_revision,
    "traffic policy rollback target invalid",
  );
  stringValue(value.content_hash, "traffic policy content hash invalid", true);
  trafficPolicyValue(value.policy, "traffic policy rollback policy invalid");
  if (record(value.policy) && value.policy.revision !== revision)
    fail("traffic policy rollback revision mismatch");
  trafficPolicyDiffs(value.diffs);
  trafficPolicyAffectedObjects(value.affected_objects);
  if (!record(value.history))
    fail("traffic policy rollback is missing history");
  const history = trafficPolicyHistoryEntry(value.history);
  if (history.action !== "rollback")
    fail("traffic policy rollback history action mismatch");
  return value as TrafficPolicyRollbackResult;
}

function trafficAction(value: unknown): void {
  if (!record(value)) fail("traffic policy test action invalid");
  if (value.kind === "direct" || value.kind === "reject") return;
  if (value.kind === "network") {
    const networkId = stringValue(
      value.value,
      "traffic policy test network target invalid",
    );
    if (!NETWORK_ID_PATTERN.test(networkId))
      fail("traffic policy test network target invalid");
    return;
  }
  if (value.kind === "exit") {
    const exitId = stringValue(
      value.value,
      "traffic policy test exit target invalid",
    );
    if (!NODE_ID_PATTERN.test(exitId))
      fail("traffic policy test exit target invalid");
    return;
  }
  fail("traffic policy test action invalid");
}

function trafficPolicyTestDecision(value: unknown, message: string): void {
  if (!record(value)) fail(message);
  trafficAction(value.action);
  if (value.visibility === "route_summary") return;
  if (value.visibility !== "full") fail(message);
  if (value.reason !== "first_match" && value.reason !== "default")
    fail(message);
  if (value.matched_rule !== undefined && value.matched_rule !== null)
    stringValue(value.matched_rule, message, true);
  for (const decision of arrayValue(value.failure_decisions, message)) {
    if (!record(decision)) fail(message);
    stringValue(decision.consequence_key, message, true);
    if (!TRAFFIC_FAILURE_KINDS.has(String(decision.failure))) fail(message);
    if (!TRAFFIC_FAILURE_OUTCOMES.has(String(decision.outcome))) fail(message);
    if (!TRAFFIC_FAILURE_REASONS.has(String(decision.reason))) fail(message);
    if (decision.recovery_action !== "retry_requested_route") fail(message);
    if (
      decision.direct_fallback !== undefined &&
      decision.direct_fallback !== null
    ) {
      if (!record(decision.direct_fallback)) fail(message);
      for (const failure of arrayValue(
        decision.direct_fallback.allowed_failures,
        message,
      )) {
        if (!TRAFFIC_FAILURE_KINDS.has(String(failure))) fail(message);
      }
      if (
        decision.direct_fallback.confirmed_by !== "owner" &&
        decision.direct_fallback.confirmed_by !== "administrator"
      ) {
        fail(message);
      }
      nonNegativeInteger(
        decision.direct_fallback.confirmed_at_unix_ms,
        message,
      );
    }
  }
}

function trafficPolicyTestComparison(
  value: unknown,
): TrafficPolicyTestComparison {
  if (!record(value)) fail("traffic policy test result invalid");
  const networkId = stringValue(
    value.network_id,
    "traffic policy test network id invalid",
  );
  if (!NETWORK_ID_PATTERN.test(networkId))
    fail("traffic policy test network id invalid");
  if (!record(value.source)) fail("traffic policy test source invalid");
  if (value.source.kind === "manual") {
    // Manual probes do not carry an activity or diagnostic reference.
  } else if (value.source.kind === "activity") {
    stringValue(
      value.source.activity_id,
      "traffic policy test activity id invalid",
      true,
    );
  } else if (value.source.kind === "diagnostic") {
    stringValue(
      value.source.diagnostic_id,
      "traffic policy test diagnostic id invalid",
      true,
    );
  } else {
    fail("traffic policy test source invalid");
  }
  trafficPolicyTestDecision(
    value.before,
    "traffic policy before decision invalid",
  );
  trafficPolicyTestDecision(
    value.after,
    "traffic policy after decision invalid",
  );
  if (!record(value.delta)) fail("traffic policy test delta invalid");
  for (const field of ["changed", "route_changed"] as const)
    booleanValueRaw(
      value.delta[field],
      "traffic policy test delta flag invalid",
    );
  for (const field of [
    "failure_outcomes_changed",
    "matched_rule_changed",
  ] as const) {
    if (value.delta[field] !== undefined && value.delta[field] !== null)
      booleanValueRaw(
        value.delta[field],
        "traffic policy test delta flag invalid",
      );
  }
  return value as TrafficPolicyTestComparison;
}

function stringArray(value: unknown, message: string): string[] {
  const items = arrayValue(value, message);
  for (const item of items) stringValue(item, message);
  return items as string[];
}

function networkGroupIdArray(value: unknown, message: string): string[] {
  const ids = stringArray(value, message);
  unique(ids, message);
  return ids;
}

const GROUP_KINDS = new Set(["manual", "dynamic", "nested"]);

function networkGroupCatalog(value: unknown): string[] {
  if (!record(value)) fail("network group catalog invalid");
  const catalogNetworkId = stringValue(value.network_id, "network group catalog network id invalid", true);
  const revision = nonNegativeInteger(value.revision, "network group catalog revision invalid");
  if (revision <= 0) fail("network group catalog revision invalid");
  const groups = arrayValue(value.groups ?? [], "network group definitions invalid");
  const groupIds: string[] = [];
  const names = new Set<string>();
  for (const [index, group] of groups.entries()) {
    if (!record(group)) fail(`network group ${index} invalid`);
    const groupId = stringValue(group.group_id, `network group ${index} id invalid`, true);
    const groupScope = stringValue(group.network_id, `network group ${index} network id invalid`, true);
    if (groupScope !== catalogNetworkId) fail(`network group ${index} scope invalid`);
    groupIds.push(groupId);
    const normalizedName = stringValue(group.name, `network group ${index} name invalid`, true).trim().toLowerCase();
    if (names.has(normalizedName)) fail(`network group ${index} name duplicated`);
    names.add(normalizedName);
    const definition = group.definition;
    if (!record(definition)) fail(`network group ${index} definition invalid`);
    const kind = stringValue(definition.kind, `network group ${index} kind invalid`, true);
    if (!GROUP_KINDS.has(kind)) fail(`network group ${index} kind invalid`);
    const data = definition.data;
    if (!record(data)) fail(`network group ${index} data invalid`);
    if (kind === "dynamic") {
      if (!record(data.selector)) fail(`network group ${index} selector invalid`);
      const roles = stringArray(data.selector.roles ?? [], `network group ${index} roles invalid`);
      roles.forEach((role) => { if (!MEMBERSHIP_ROLES.has(role)) fail(`network group ${index} role invalid`); });
      unique(roles, `network group ${index} role`);
      networkGroupIdArray(data.selector.nodes ?? [], `network group ${index} nodes invalid`);
      const capabilities = stringArray(data.selector.capabilities ?? [], `network group ${index} capabilities invalid`);
      capabilities.forEach((capability) => { if (!CAPABILITY_KINDS.has(capability as CapabilityKind)) fail(`network group ${index} capability invalid`); });
      unique(capabilities, `network group ${index} capability`);
    } else {
      networkGroupIdArray(data.members, `network group ${index} members invalid`);
    }
  }
  unique(groupIds, "network group id");
  const groupIdSet = new Set(groupIds);
  for (const [index, group] of groups.entries()) {
    const groupRecord = group as Record<string, unknown>;
    const definition = groupRecord.definition as Record<string, unknown>;
    if (definition.kind === "nested") {
      const data = definition.data as Record<string, unknown>;
      for (const child of data.members as string[]) {
        if (!groupIdSet.has(child)) fail(`network group ${index} references unknown group`);
      }
    }
  }
  return groupIds;
}

function networkGroupEvaluation(value: unknown, index: number): string {
  if (!record(value)) fail(`network group evaluation ${index} invalid`);
  const groupId = stringValue(value.group_id, `network group evaluation ${index} id invalid`, true);
  const kind = stringValue(value.kind, `network group evaluation ${index} kind invalid`, true);
  if (!GROUP_KINDS.has(kind)) fail(`network group evaluation ${index} kind invalid`);
  networkGroupIdArray(value.direct_members, `network group evaluation ${index} direct members invalid`);
  networkGroupIdArray(value.resolved_members, `network group evaluation ${index} resolved members invalid`);
  if (!record(value.via)) fail(`network group evaluation ${index} provenance invalid`);
  for (const [nodeId, groups] of Object.entries(value.via)) {
    stringValue(nodeId, `network group evaluation ${index} provenance node invalid`, true);
    networkGroupIdArray(groups, `network group evaluation ${index} provenance groups invalid`);
  }
  return groupId;
}

function networkGroupState(value: unknown): NetworkGroupState {
  if (!record(value)) fail("network group state invalid");
  const groupIds = networkGroupCatalog(value.catalog);
  const evaluations = arrayValue(value.evaluations, "network group evaluations invalid").map(networkGroupEvaluation);
  const evaluatedIds = new Set(evaluations);
  if (evaluations.length !== groupIds.length || groupIds.some((id) => !evaluatedIds.has(id)))
    fail("network group evaluations do not match the catalog");
  const available = arrayValue(value.available_members, "network group roster invalid");
  const seen = new Set<string>();
  for (const [index, member] of available.entries()) {
    if (!record(member)) fail(`network group roster entry ${index} invalid`);
    const nodeId = stringValue(member.node_id, `network group roster entry ${index} id invalid`, true);
    if (seen.has(nodeId)) fail("network group roster contains duplicate node");
    seen.add(nodeId);
    if (member.display_name !== undefined && member.display_name !== null)
      stringValue(member.display_name, `network group roster entry ${index} name invalid`, true);
  }
  booleanValueRaw(value.can_rollback, "network group rollback flag invalid");
  return value as NetworkGroupState;
}

function networkGroupPreview(value: unknown): NetworkGroupPreview {
  if (!record(value)) fail("network group preview invalid");
  stringValue(value.network_id, "network group preview network id invalid", true);
  if (!record(value.changes)) fail("network group change preview invalid");
  const changes = value.changes;
  const base = nonNegativeInteger(changes.base_revision, "network group preview base revision invalid");
  const candidate = nonNegativeInteger(changes.candidate_revision, "network group preview candidate revision invalid");
  if (base <= 0 || candidate !== base + 1) fail("network group preview revision invalid");
  for (const key of ["added_group_ids", "removed_group_ids", "updated_group_ids"] as const)
    networkGroupIdArray(changes[key], `network group preview ${key} invalid`);
  const memberChanges = arrayValue(changes.member_changes, "network group member changes invalid");
  for (const [index, change] of memberChanges.entries()) {
    if (!record(change)) fail(`network group member change ${index} invalid`);
    stringValue(change.group_id, `network group member change ${index} group invalid`, true);
    networkGroupIdArray(change.added_nodes, `network group member change ${index} additions invalid`);
    networkGroupIdArray(change.removed_nodes, `network group member change ${index} removals invalid`);
  }
  const impactIds: string[] = [];
  const impacts = arrayValue(changes.permission_impact, "network group permission impact invalid");
  const aclImpacts = arrayValue(value.acl_impact, "network group ACL impact invalid");
  for (const [index, impact] of [...impacts, ...aclImpacts].entries()) {
    if (!record(impact)) fail(`network group permission impact ${index} invalid`);
    stringValue(impact.node_id, `network group permission impact ${index} node invalid`, true);
    if (index >= impacts.length) {
      stringValue(impact.resource, `network group ACL impact ${index} resource invalid`, true);
      stringValue(impact.action, `network group ACL impact ${index} action invalid`, true);
      impactIds.push(JSON.stringify([impact.node_id, impact.resource, impact.action]));
    }
    for (const side of ["before", "after"] as const) {
      if (!record(impact[side]) || typeof impact[side].allowed !== "boolean") fail(`network group permission impact ${index} ${side} invalid`);
      if (impact[side].code !== undefined && impact[side].code !== null) stringValue(impact[side].code, `network group permission impact ${index} code invalid`, true);
    }
  }
  unique(impactIds, "network group ACL impact");
  nonNegativeInteger(changes.identity_changes, "network group identity change count invalid");
  if (changes.identity_changes !== 0) fail("network group preview changes member identity");
  const refs = arrayValue(changes.blocking_references, "network group references invalid");
  for (const [index, reference] of refs.entries()) {
    if (!record(reference)) fail(`network group reference ${index} invalid`);
    stringValue(reference.group_id, `network group reference ${index} group invalid`, true);
    if (!record(reference.source)) fail(`network group reference ${index} source invalid`);
    const source = reference.source;
    if (source.nested_group !== undefined) {
      if (!record(source.nested_group)) fail(`network group reference ${index} nested source invalid`);
      stringValue(source.nested_group.group_id, `network group reference ${index} nested group invalid`, true);
    } else if (source.permission_rule !== undefined) {
      if (!record(source.permission_rule)) fail(`network group reference ${index} permission source invalid`);
      stringValue(source.permission_rule.rule_id, `network group reference ${index} rule invalid`, true);
    } else fail(`network group reference ${index} source invalid`);
  }
  const applicable = booleanValueRaw(changes.applicable, "network group preview applicability invalid");
  if (applicable !== (refs.length === 0)) fail("network group preview references are not blocking");
  const affected = arrayValue(value.affected_rule_ids, "network group affected rules invalid");
  affected.forEach((id) => stringValue(id, "network group affected rule invalid", true));
  unique(affected as string[], "network group affected rule");
  return value as NetworkGroupPreview;
}

function networkProfileDocument(value: unknown): void {
  if (!record(value)) fail("network profile document invalid");
  stringValue(value.network_id, "network profile id invalid", true);
  stringValue(value.public_key, "network profile public key invalid", true);
  stringValue(value.owner, "network profile owner invalid", true);
  stringValue(value.name, "network profile name invalid", true);
  stringValue(value.purpose, "network profile purpose invalid", true);
  stringValue(value.icon, "network profile icon invalid", true);
  stringValue(value.language, "network profile language invalid", true);
  if (!/^[A-Z]{2}$/.test(stringValue(value.region, "network region invalid")))
    fail("network profile region invalid");
  stringArray(value.tags, "network profile tags invalid");
  const capabilities = stringArray(
    value.capability_declarations,
    "network profile capabilities invalid",
  );
  for (const capability of capabilities) {
    if (!CAPABILITY_KINDS.has(capability as CapabilityKind))
      fail("network profile capability invalid");
  }
  if (!NETWORK_VISIBILITIES.has(String(value.visibility)))
    fail("network profile visibility invalid");
  if (!NETWORK_JOIN_MODES.has(String(value.join_mode)))
    fail("network profile join mode invalid");
  nonNegativeInteger(value.revision, "network profile revision invalid");
  nonNegativeInteger(value.schema_version, "network profile schema invalid");
  nonNegativeInteger(
    value.issued_at_unix_ms,
    "network profile issue time invalid",
  );
  nonNegativeInteger(
    value.expires_at_unix_ms,
    "network profile expiry invalid",
  );
}

function networkProfileRecord(value: unknown): void {
  if (!record(value)) fail("signed network profile invalid");
  networkProfileDocument(value.document);
  stringValue(value.signature, "network profile signature invalid", true);
}

function networkProfileWarnings(value: unknown): void {
  const warnings = arrayValue(value, "network profile warnings invalid");
  for (const warning of warnings) {
    if (
      !record(warning) ||
      !NETWORK_PROFILE_WARNING_CODES.has(String(warning.code))
    ) {
      fail("network profile warning invalid");
    }
    stringValue(warning.message, "network profile warning message invalid");
    if (warning.capability !== undefined && warning.capability !== null) {
      if (!CAPABILITY_KINDS.has(warning.capability as CapabilityKind))
        fail("network profile warning capability invalid");
    }
  }
}

function networkProfileProjections(value: unknown): void {
  if (!record(value)) fail("network profile projections invalid");
  if (!record(value.public_card)) fail("network public card invalid");
  networkProfileDocument(value.public_card.candidate);
  stringArray(
    value.public_card.withheld_categories,
    "network profile withheld categories invalid",
  );
  const published = value.public_card.currently_published;
  if (published !== undefined && published !== null)
    networkProfileRecord(published);

  if (!record(value.member_view)) fail("network member projection invalid");
  networkProfileDocument(value.member_view.profile);
  nonNegativeInteger(
    value.member_view.member_count,
    "network member count invalid",
  );
  nonNegativeInteger(
    value.member_view.administrator_count,
    "network administrator count invalid",
  );

  if (!record(value.administrator_view))
    fail("network administrator projection invalid");
  networkProfileDocument(value.administrator_view.profile);
  nonNegativeInteger(
    value.administrator_view.member_count,
    "network admin member count invalid",
  );
  nonNegativeInteger(
    value.administrator_view.administrator_count,
    "network admin administrator count invalid",
  );
  nonNegativeInteger(
    value.administrator_view.revision,
    "network admin profile revision invalid",
  );
  nonNegativeInteger(
    value.administrator_view.policy_revision,
    "network admin policy revision invalid",
  );

  if (!record(value.local_secret))
    fail("network local secret projection invalid");
  booleanValueRaw(
    value.local_secret.identity_present,
    "network local identity flag invalid",
  );
  booleanValueRaw(
    value.local_secret.secret_material_included,
    "network local secret flag invalid",
  );
  stringValue(
    value.local_secret.public_key_fingerprint,
    "network local fingerprint invalid",
    true,
  );
  stringValue(
    value.local_secret.storage,
    "network local storage invalid",
    true,
  );
}

function networkProfileDiff(value: unknown): void {
  for (const entry of arrayValue(value, "network profile diff invalid")) {
    if (!record(entry)) fail("network profile diff entry invalid");
    stringValue(entry.path, "network profile diff path invalid", true);
    for (const side of [entry.before, entry.after]) {
      if (side !== undefined && side !== null && typeof side !== "string")
        fail("network profile diff value invalid");
    }
  }
}

function networkProfilePreview(value: unknown): NetworkProfilePreview {
  if (!record(value)) fail("network profile preview invalid");
  stringValue(
    value.network_name,
    "network profile preview network invalid",
    true,
  );
  booleanValueRaw(value.can_apply, "network profile can_apply invalid");
  booleanValueRaw(value.conflict, "network profile conflict invalid");
  nonNegativeInteger(
    value.current_revision,
    "network profile current revision invalid",
  );
  nonNegativeInteger(
    value.expected_revision,
    "network profile expected revision invalid",
  );
  nonNegativeInteger(
    value.candidate_revision,
    "network profile candidate revision invalid",
  );
  networkProfileDiff(value.diff);
  networkProfileWarnings(value.warnings);
  networkProfileProjections(value.projections);
  return value as NetworkProfilePreview;
}

function networkProfileApplyResult(value: unknown): NetworkProfileApplyResult {
  if (!record(value)) fail("network profile apply result invalid");
  stringValue(
    value.network_name,
    "network profile apply network invalid",
    true,
  );
  stringValue(value.audit_action, "network profile audit action invalid", true);
  stringArray(value.changed_paths, "network profile changed paths invalid");
  nonNegativeInteger(
    value.applied_at_unix_ms,
    "network profile applied time invalid",
  );
  nonNegativeInteger(
    value.previous_revision,
    "network profile previous revision invalid",
  );
  nonNegativeInteger(value.revision, "network profile revision invalid");
  networkProfileRecord(value.signed_profile);
  networkProfileWarnings(value.warnings);
  networkProfileProjections(value.projections);
  return value as NetworkProfileApplyResult;
}

function isNodeIdValue(value: unknown): boolean {
  return typeof value === "string" && value.trim() !== "";
}

function isNodeIdArray(value: unknown): boolean {
  return Array.isArray(value) && value.every(isNodeIdValue);
}

function isExitSelectionPolicyShape(
  value: unknown,
): value is ExitSelectionPolicy {
  if (!record(value)) return false;
  for (const key of ["available_exits", "denied_exits"] as const) {
    if (value[key] !== undefined && !isNodeIdArray(value[key])) return false;
  }
  if (
    value.default_exit !== undefined &&
    value.default_exit !== null &&
    !isNodeIdValue(value.default_exit)
  )
    return false;
  if (value.mode !== undefined) {
    if (!record(value.mode)) return false;
    if (value.mode.mode === "member_choice") {
      // Structural only: policy validity, deny-first ordering and Exit
      // availability remain backend authority and are never re-resolved here.
    } else if (value.mode.mode === "fixed") {
      if (!isNodeIdValue(value.mode.exit)) return false;
    } else {
      return false;
    }
  }
  if (value.groups !== undefined) {
    if (!Array.isArray(value.groups)) return false;
    for (const group of value.groups) {
      if (!record(group) || !isNodeIdValue(group.group_id)) return false;
      for (const key of ["allow", "deny", "members"] as const) {
        if (group[key] !== undefined && !isNodeIdArray(group[key]))
          return false;
      }
    }
  }
  if (value.members !== undefined) {
    if (!Array.isArray(value.members)) return false;
    for (const member of value.members) {
      if (!record(member) || !isNodeIdValue(member.node_id)) return false;
      for (const key of ["allow", "deny"] as const) {
        if (member[key] !== undefined && !isNodeIdArray(member[key]))
          return false;
      }
    }
  }
  if (
    value.session_transition !== undefined &&
    !["migrate", "terminate", "fail_closed"].includes(
      String(value.session_transition),
    )
  )
    return false;
  return true;
}

function parseExitSelectionPolicyJson(
  value: string | boolean | undefined,
  locale: Locale,
): ExitSelectionPolicy | undefined {
  const text = String(value ?? "").trim();
  if (!text) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(
      label(locale, "validation.exit_selection_policy_json_invalid"),
    );
  }
  if (!isExitSelectionPolicyShape(parsed)) {
    throw new Error(
      label(locale, "validation.exit_selection_policy_json_invalid"),
    );
  }
  return parsed;
}

function isValidFingerprint(value: unknown, fieldId: string): boolean {
  const fingerprint = String(value);
  const prefix =
    fieldId === "invitation_id"
      ? "inv_"
      : ["preview_digest", "terms_hash", "expected_terms_hash"].includes(
            fieldId,
          )
        ? "hash_"
        : "";
  const encoded = prefix ? fingerprint.slice(prefix.length) : fingerprint;
  if (
    (prefix && !fingerprint.startsWith(prefix)) ||
    !/^[A-Za-z0-9_-]{43}$/.test(encoded)
  ) {
    return false;
  }
  try {
    const decoded = atob(encoded.replace(/-/g, "+").replace(/_/g, "/") + "=");
    return decoded.length === 32;
  } catch {
    return false;
  }
}

function canonicalExitSelectionPolicy(
  policy: ExitSelectionPolicy,
): ExitSelectionPolicy {
  return {
    mode: policy.mode ?? { mode: "member_choice" },
    ...(policy.default_exit != null
      ? { default_exit: policy.default_exit }
      : {}),
    available_exits: policy.available_exits ?? [],
    denied_exits: policy.denied_exits ?? [],
    groups:
      policy.groups?.map((group) => ({
        group_id: group.group_id,
        members: group.members ?? [],
        allow: group.allow ?? [],
        deny: group.deny ?? [],
      })) ?? [],
    members:
      policy.members?.map((member) => ({
        node_id: member.node_id,
        allow: member.allow ?? [],
        deny: member.deny ?? [],
      })) ?? [],
    session_transition: policy.session_transition ?? "fail_closed",
  };
}

export function validateActionValues(
  action: NodeUiAction,
  values: ActionValues,
  locale: Locale,
): string[] {
  const errors: string[] = [];
  const invitationInput =
    action.id === "preview_invitation"
      ? String(values.invitation_link ?? "").trim()
      : action.id === "join_network"
        ? String(values.target ?? "").trim()
        : "";
  const invitationLink = parseInvitationLink(invitationInput);
  if (action.id === "join_network" && (invitationLink || isInvitationLinkInput(invitationInput))) {
    return invitationLink ? [] : [label(locale, "validation.invitation_link_invalid")];
  }
  const legacyInvitationValuesPresent =
    action.id === "preview_invitation" &&
    ["network_id", "coordinator_url", "code"].every(
      (field) => !blank(values[field]),
    );
  const invitationPreviewLink =
    action.id === "preview_invitation" &&
    (Boolean(invitationInput) || !legacyInvitationValuesPresent);
  if (invitationPreviewLink && !invitationInput) {
    errors.push(
      i18n().tr(locale, "validation.required", {
        field: label(locale, "invitations.link"),
      }),
    );
  } else if (invitationPreviewLink && !invitationLink) {
    errors.push(label(locale, "validation.invitation_link_invalid"));
  }
  const previewJoin = action.id === "join_network" && !blank(values.network_id);
  for (const field of action.fields) {
    const value = values[field.id];
    if (
      invitationPreviewLink &&
      ["network_id", "coordinator_url", "code"].includes(field.id)
    ) {
      continue;
    }
    if (
      field.required &&
      !(previewJoin && field.id === "target") &&
      blank(value)
    ) {
      errors.push(
        i18n().tr(locale, "validation.required", {
          field: label(locale, field.label_key),
        }),
      );
      continue;
    }
    if (blank(value)) continue;
    if (field.validation === "network_purpose") {
      const purpose = String(value);
      if (
        !purpose.trim() ||
        [...purpose].length > 512 ||
        purpose.trim() !== purpose ||
        /\p{Cc}/u.test(purpose)
      ) {
        errors.push(label(locale, "validation.network_purpose_invalid"));
      }
    } else if (field.validation === "network_icon") {
      const icon = String(value);
      if (!/^[a-z0-9._-]{1,64}$/.test(icon) || icon.trim() !== icon) {
        errors.push(label(locale, "validation.network_icon_invalid"));
      }
    } else if (field.validation === "network_language") {
      const language = String(value);
      if (
        language.length > 35 ||
        !/^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/.test(language)
      ) {
        errors.push(label(locale, "validation.network_language_invalid"));
      }
    } else if (field.validation === "region") {
      if (!/^[A-Z]{2}$/.test(String(value))) {
        errors.push(label(locale, "validation.network_region_invalid"));
      }
    } else if (field.validation === "tags") {
      const tags = splitNames(value);
      if (tags.length > 12) {
        errors.push(label(locale, "validation.network_tags_too_many"));
      }
      const seen = new Set<string>();
      for (const tag of tags) {
        if ([...tag].length > 32 || !/^[\p{L}\p{N}._-]+$/u.test(tag)) {
          errors.push(
            i18n().tr(locale, "validation.network_tag_invalid", { tag }),
          );
        }
        const key = tag.replace(/[A-Z]/g, (character) =>
          character.toLowerCase(),
        );
        if (seen.has(key)) {
          errors.push(
            i18n().tr(locale, "validation.network_tag_duplicate", { tag }),
          );
        }
        seen.add(key);
      }
    } else if (field.validation === "capability_declarations") {
      const capabilities = splitNames(value);
      const seen = new Set<string>();
      for (const capability of capabilities) {
        if (!CAPABILITY_KINDS.has(capability as CapabilityKind)) {
          errors.push(
            i18n().tr(locale, "validation.network_capability_invalid", {
              capability,
            }),
          );
        }
        if (seen.has(capability)) {
          errors.push(
            i18n().tr(locale, "validation.network_capability_duplicate", {
              capability,
            }),
          );
        }
        seen.add(capability);
      }
    } else if (
      field.validation === "visibility" &&
      !NETWORK_VISIBILITIES.has(String(value))
    ) {
      errors.push(label(locale, "validation.network_visibility_invalid"));
    } else if (
      field.validation === "join_mode" &&
      !NETWORK_JOIN_MODES.has(String(value))
    ) {
      errors.push(label(locale, "validation.network_join_mode_invalid"));
    } else if (
      field.validation === "exit_contribution_mode" &&
      !EXIT_CONTRIBUTION_MODES.has(String(value))
    ) {
      errors.push(label(locale, "validation.exit_contribution_mode_invalid"));
    } else if (
      field.validation === "exit_contribution" &&
      !EXIT_CONTRIBUTION_OBLIGATIONS.has(String(value))
    ) {
      errors.push(label(locale, "validation.exit_contribution_invalid"));
    } else if (
      field.validation === "exit_contribution_scope" &&
      !EXIT_CONTRIBUTION_SCOPES.has(String(value))
    ) {
      errors.push(label(locale, "validation.exit_contribution_scope_invalid"));
    } else if (field.validation === "exit_selection_policy_json") {
      try {
        parseExitSelectionPolicyJson(value, locale);
      } catch (error) {
        errors.push(error instanceof Error ? error.message : String(error));
      }
    } else if (
      field.validation === "join_request_id" &&
      !validJoinRequestId(String(value))
    ) {
      errors.push(label(locale, "join_request.error.invalid_request_id"));
    } else if (
      field.validation === "join_request_reason" &&
      !validJoinRequestText(String(value), 1000)
    ) {
      errors.push(label(locale, "join_request.error.invalid_reason"));
    } else if (
      field.validation === "join_request_note" &&
      !validJoinRequestText(String(value), 500)
    ) {
      errors.push(label(locale, "join_request.error.invalid_action_note"));
    } else if (
      field.validation === "join_request_review_action" &&
      !["approve", "reject", "request_information"].includes(String(value))
    ) {
      errors.push(label(locale, "join_request.error.invalid_request"));
    } else if (field.validation === "join_request_reviews") {
      try {
        parseJoinRequestReviews(value, locale);
      } catch (error) {
        errors.push(error instanceof Error ? error.message : String(error));
      }
    } else if (field.validation === "node_id") {
      if (!/^node_[A-Za-z0-9_-]{43}$/.test(String(value).trim())) {
        errors.push(label(locale, "validation.node_id"));
      }
    } else if (field.validation === "member_lifecycle_action") {
      if (!MEMBER_LIFECYCLE_ACTIONS.has(String(value))) {
        errors.push(label(locale, "validation.member_lifecycle_action"));
      }
    } else if (field.validation === "member_lifecycle_reason") {
      const reason = String(value).trim();
      if (
        reason.length === 0 ||
        [...reason].length > 512 ||
        /\p{Cc}/u.test(reason)
      ) {
        errors.push(label(locale, "validation.member_lifecycle_reason"));
      }
    } else if (field.validation === "admin_recovery_request_json") {
      try {
        parseAdminRecoveryRequest(value, locale);
      } catch (error) {
        errors.push(error instanceof Error ? error.message : String(error));
      }
    } else if (
      field.validation === "admin_recovery_request_id" &&
      !validAdminRecoveryRequestId(String(value).trim())
    ) {
      errors.push(
        label(locale, "validation.admin_recovery_request_id_invalid"),
      );
    } else if (
      field.validation === "admin_recovery_reason" &&
      !validAdminRecoveryReason(String(value))
    ) {
      errors.push(label(locale, "validation.admin_recovery_reason_invalid"));
    } else if (field.validation === "network_name") {
      const name = String(value).trim();
      if (!/^[A-Za-z0-9._-]+$/.test(name) || name === "." || name === "..") {
        errors.push(
          `${label(locale, field.label_key)} ${label(locale, "validation.network_name_invalid")}`,
        );
      }
    } else if (
      field.validation === "port" ||
      field.validation === "distinct_ports"
    ) {
      const port = Number(value);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        errors.push(
          i18n().tr(locale, "validation.port_range", {
            field: label(locale, field.label_key),
          }),
        );
      }
    } else if (field.validation === "network_selection") {
      const normalized = String(value).trim();
      if (!["none", "default", "all"].includes(normalized)) {
        const names = splitNames(value);
        if (names.length === 0)
          errors.push(label(locale, "validation.network_selection_empty"));
        const seen = new Set<string>();
        for (const name of names) {
          if (
            !/^[A-Za-z0-9._-]+$/.test(name) ||
            name === "." ||
            name === ".."
          ) {
            errors.push(
              `${name} ${label(locale, "validation.network_name_invalid")}`,
            );
          }
          if (seen.has(name))
            errors.push(
              i18n().tr(locale, "validation.network_duplicate", { name }),
            );
          seen.add(name);
        }
      }
    } else if (field.validation === "role") {
      const allowedRoles =
        field.label_key === "field.invitation_role"
          ? new Set(["member", "administrator"])
          : NETWORK_ROLES;
      if (!allowedRoles.has(String(value)))
        errors.push(label(locale, "validation.role_invalid"));
    } else if (
      field.validation === "routing_mode" &&
      !["mesh_only", "bypass_mainland", "global_proxy"].includes(String(value))
    ) {
      errors.push(label(locale, "validation.routing_invalid"));
    } else if (
      field.validation === "network_mode" &&
      !["ipv4_only", "ipv6_only", "dual_stack"].includes(String(value))
    ) {
      errors.push(label(locale, "validation.network_mode_invalid"));
    } else if (field.validation === "positive_timeout") {
      const timeout = Number(value);
      const noExpiry = action.id === "create_invitation" && field.id === "expires_in_ms" && String(value) === "0";
      if (!noExpiry && (!Number.isInteger(timeout) || timeout <= 0)) {
        errors.push(
          i18n().tr(locale, "validation.positive_integer", {
            field: label(locale, field.label_key),
          }),
        );
      }
    } else if (field.validation === "revision") {
      const revision = Number(value);
      if (!Number.isSafeInteger(revision) || revision < 0) {
        errors.push(
          i18n().tr(locale, "validation.revision_invalid", {
            field: label(locale, field.label_key),
          }),
        );
      }
    } else if (field.validation === "configuration_json") {
      try {
        parseConfigurationNetworks(String(value), locale);
      } catch (error) {
        errors.push(error instanceof Error ? error.message : String(error));
      }
    } else if (field.validation === "policy_json") {
      try {
        parsePolicyTestInputJson(String(value));
      } catch (error) {
        errors.push(policyJsonErrorText(error, locale));
      }
    } else if (field.validation === "policy_snapshot_json") {
      try {
        parsePolicySnapshotJson(String(value));
      } catch (error) {
        errors.push(policyJsonErrorText(error, locale));
      }
    } else if (field.validation === "policy_network_ids") {
      try {
        policyNetworkIds(value, locale);
      } catch (error) {
        errors.push(error instanceof Error ? error.message : String(error));
      }
    } else if (field.validation === "display_name") {
      const displayName = String(value).trim();
      if (/\p{Cc}/u.test(displayName)) {
        errors.push(label(locale, "validation.display_name_control_character"));
      }
      if ([...displayName].length > 80) {
        errors.push(label(locale, "validation.display_name_too_long"));
      }
    } else if (field.validation === "node_avatar") {
      const avatar = String(value).trim();
      if (
        avatar &&
        !NODE_AVATAR_PRESETS.some((preset) => preset.token === avatar) &&
        !nodeAvatarImage(avatar)
      ) {
        errors.push(label(locale, "validation.node_avatar_invalid"));
      }
    } else if (field.validation === "fingerprint") {
      if (!isValidFingerprint(value, field.id)) {
        errors.push(label(locale, "validation.fingerprint_invalid"));
      }
    } else if (field.validation === "invitation_code") {
      const invitationCode = String(value).trim();
      if (
        !/^fkinv_[A-Za-z0-9_-]{43}$/.test(invitationCode) ||
        invitationCode.includes("=")
      ) {
        errors.push(label(locale, "validation.invitation_code_invalid"));
      }
    } else if (field.validation === "coordinator_candidates_json") {
      try {
        coordinatorCandidatesJson(value, locale);
      } catch (error) {
        errors.push(error instanceof Error ? error.message : String(error));
      }
    } else if (
      field.validation === "coordinator_willingness" &&
      !["willing", "unwilling"].includes(String(value))
    ) {
      errors.push(label(locale, "validation.coordinator_willingness_invalid"));
    }
  }
  if (action.id === "rotate_node_identity") {
    if (!isValidFingerprint(values.expected_fingerprint, "expected_fingerprint")) {
      errors.push(label(locale, "validation.fingerprint_invalid"));
    }
  }
  if (previewJoin) {
    const digest = String(values.preview_digest ?? "").trim();
    const termsHash = String(values.terms_hash ?? "").trim();
    const policyRevision = Number(values.network_policy_revision);
    const privacyRevision = Number(values.privacy_policy_revision);
    const acknowledgedAt = Number(values.acknowledged_at_unix_ms);
    if (!digest || !termsHash) {
      errors.push(label(locale, "validation.join_confirmation_incomplete"));
    }
    if (
      !Number.isSafeInteger(policyRevision) ||
      policyRevision <= 0 ||
      !Number.isSafeInteger(privacyRevision) ||
      privacyRevision <= 0
    ) {
      errors.push(label(locale, "validation.join_policy_revision_invalid"));
    }
    if (!Number.isSafeInteger(acknowledgedAt) || acknowledgedAt <= 0) {
      errors.push(label(locale, "validation.join_acknowledgement_invalid"));
    }
  }
  if (
    action.id === "create_network" &&
    Number(values.signaling_port) === Number(values.relay_port)
  ) {
    errors.push(label(locale, "validation.port_distinct"));
  }
  if (action.id === "review_join_request") {
    const reviewAction = String(values.action ?? "");
    const noteError = label(locale, "join_request.error.invalid_action_note");
    if (reviewAction === "approve" && !blank(values.note)) {
      if (!errors.includes(noteError)) errors.push(noteError);
    }
    if (reviewAction === "request_information" && blank(values.note)) {
      errors.push(label(locale, "join_request.error.information_required"));
    }
  }
  if (action.id === "update_network_allocation") {
    const mode = String(values.mode ?? "");
    if (["ipv4_only", "dual_stack"].includes(mode) && blank(values.ipv4_pool)) {
      errors.push(label(locale, "validation.ipv4_pool_required"));
    }
    if (["ipv6_only", "dual_stack"].includes(mode) && blank(values.ipv6_pool)) {
      errors.push(label(locale, "validation.ipv6_pool_required"));
    }
  }
  if (
    ["stop_networks", "restart_networks", "cleanup_node_residuals"].includes(
      action.id,
    )
  ) {
    if (
      !booleanValue(values.all, locale) &&
      splitNames(values.networks).length === 0
    ) {
      const key =
        action.id === "restart_networks"
          ? "validation.restart_networks_selection"
          : action.id === "stop_networks"
            ? "validation.stop_networks_selection"
            : "validation.cleanup_networks_selection";
      errors.push(label(locale, key));
    }
  }
  if (
    action.id === "create_network" ||
    action.id === "preview_network_profile" ||
    action.id === "update_network_profile"
  ) {
    const mode = String(values.exit_contribution_mode ?? "");
    const scope = String(values.exit_contribution_scope ?? "");
    if (mode === "required_on_join" && scope === "not_applicable") {
      errors.push(label(locale, "validation.exit_contribution_scope_required"));
    }
  }
  if (action.id === "update_coordinator_candidates") {
    const effective = blank(values.effective_from_unix_ms)
      ? Date.now()
      : Number(values.effective_from_unix_ms);
    const expires = Number(values.expires_at_unix_ms);
    if (
      !Number.isSafeInteger(effective) ||
      !Number.isSafeInteger(expires) ||
      expires <= effective ||
      expires <= Date.now()
    ) {
      errors.push(
        label(locale, "validation.coordinator_config_window_invalid"),
      );
    }
  }
  if (action.id === "publish_coordinator_candidate_declaration") {
    const validity = Number(values.validity_ms);
    if (
      !Number.isSafeInteger(validity) ||
      validity <= 0 ||
      validity > 15 * 60 * 1000
    ) {
      errors.push(
        label(locale, "validation.coordinator_declaration_validity_invalid"),
      );
    }
  }
  return errors;
}

function policyJsonErrorText(error: unknown, locale: Locale): string {
  if (error instanceof PolicyJsonError) {
    return i18n().tr(locale, "validation.policy_json_path", {
      path: error.path,
      message: error.message,
    });
  }
  return error instanceof Error ? error.message : String(error);
}

function trafficPolicyJsonErrorText(error: unknown, locale: Locale): string {
  if (error instanceof TrafficPolicyJsonError) {
    return i18n().tr(locale, "validation.traffic_policy_json_path", {
      path: error.path,
      message: error.message,
    });
  }
  return error instanceof Error ? error.message : String(error);
}

export function buildCommand(
  action: NodeUiAction,
  values: ActionValues,
  locale: Locale,
): NodeCommand {
  if (values.member_lifecycle_batch_targets !== undefined) {
    return buildMemberLifecycleBatchCommand(action, values, locale);
  }
  const errors = validateActionValues(action, values, locale);
  if (errors.length)
    throw new Error(errors.join(label(locale, "common.list_separator")));
  const requireValue = (id: string) => required(values, id, locale);
  const requiredString = (id: string) => String(requireValue(id)).trim();
  switch (action.id) {
    case "refresh_snapshot":
      return { command: "get_snapshot" };
    case "get_node_diagnostics":
      return { command: "get_node_diagnostics" };
    case "get_blacklist":
      return {
        command: "get_blacklist",
        payload: { network_name: requiredString("network_name") },
      };
    case "get_network_allocation":
      return {
        command: "get_network_allocation",
        payload: { network_name: requiredString("network_name") },
      };
    case "get_coordinator_candidates":
      return {
        command: "get_coordinator_candidates",
        payload: { network_name: requiredString("network_name") },
      };
    case "update_coordinator_candidates": {
      const effective = optional(values, "effective_from_unix_ms");
      return {
        command: "update_coordinator_candidates",
        payload: {
          network_name: requiredString("network_name"),
          expected_revision: Number(requireValue("expected_revision")),
          candidates: coordinatorCandidatesJson(
            requireValue("candidates_json"),
            locale,
          ),
          ...(effective ? { effective_from_unix_ms: Number(effective) } : {}),
          expires_at_unix_ms: Number(requireValue("expires_at_unix_ms")),
        },
      };
    }
    case "publish_coordinator_candidate_declaration": {
      const publicEndpoint = optional(values, "public_endpoint");
      return {
        command: "publish_coordinator_candidate_declaration",
        payload: {
          network_name: requiredString("network_name"),
          willingness: requiredString("willingness") as "willing" | "unwilling",
          public_reachability: {
            ...(publicEndpoint ? { public_endpoint: publicEndpoint } : {}),
            reachable_via_relay: booleanValue(
              values.reachable_via_relay,
              locale,
            ),
          },
          resources: {
            cpu_cores: Number(requireValue("cpu_cores")),
            memory_bytes: Number(requireValue("memory_bytes")),
            max_connections: Number(requireValue("max_connections")),
          },
          validity_ms: Number(requireValue("validity_ms")),
        },
      };
    }
    case "ban_client":
      return {
        command: "ban_client",
        payload: {
          network_name: requiredString("network_name"),
          client_id: requiredString("client_id"),
        },
      };
    case "unban_client":
      return {
        command: "unban_client",
        payload: {
          network_name: requiredString("network_name"),
          client_id: requiredString("client_id"),
        },
      };
    case "update_network_allocation":
      return {
        command: "update_network_allocation",
        payload: {
          network_name: requiredString("network_name"),
          allocation: {
            mode: requiredString("mode") as
              "ipv4_only" | "ipv6_only" | "dual_stack",
            ipv4_pool: optional(values, "ipv4_pool") ?? "",
            ipv6_pool: optional(values, "ipv6_pool") ?? "",
          },
        },
      };
    case "create_network": {
      const exitSelectionPolicy = canonicalExitSelectionPolicy(
        parseExitSelectionPolicyJson(
          values.exit_selection_policy_json,
          locale,
        ) ?? {},
      );
      return {
        command: "create_network",
        payload: {
          name: requiredString("name"),
          purpose: requiredString("purpose"),
          icon: requiredString("icon"),
          language: requiredString("language"),
          region: requiredString("region"),
          tags: splitNames(values.tags),
          capability_declarations: splitNames(
            values.capability_declarations,
          ) as CapabilityKind[],
          visibility: requiredString("visibility") as
            "public" | "unlisted" | "private",
          join_mode: requiredString("join_mode") as
            "open" | "approval_required" | "invite_only",
          exit_contribution_mode: requiredString(
            "exit_contribution_mode",
          ) as ExitContributionMode,
          ...canonicalExitContribution(
            requiredString("exit_contribution_mode") as ExitContributionMode,
            requiredString("exit_contribution_scope") as ExitContributionScope,
          ),
          exit_selection_policy: exitSelectionPolicy,
          signaling_port: Number(requireValue("signaling_port")),
          relay_port: Number(requireValue("relay_port")),
          external_host: optional(values, "external_host"),
          auto_connect: booleanValue(values.auto_connect, locale),
        },
      };
    }
    case "preview_network_profile":
    case "update_network_profile": {
      const parsedExitSelectionPolicy = parseExitSelectionPolicyJson(
        values.exit_selection_policy_json,
        locale,
      );
      const exitSelectionPolicy = parsedExitSelectionPolicy
        ? canonicalExitSelectionPolicy(parsedExitSelectionPolicy)
        : undefined;
      const command = {
        network_name: requiredString("network_name"),
        expected_revision: revisionValue(
          requireValue("expected_revision"),
          label(locale, "field.expected_revision"),
          locale,
        ),
        update: {
          purpose: requiredString("purpose"),
          icon: requiredString("icon"),
          language: requiredString("language"),
          region: requiredString("region"),
          tags: splitNames(values.tags),
          capability_declarations: splitNames(
            values.capability_declarations,
          ) as CapabilityKind[],
          visibility: requiredString("visibility") as
            "public" | "unlisted" | "private",
          join_mode: requiredString("join_mode") as
            "open" | "approval_required" | "invite_only",
          exit_contribution_mode: requiredString(
            "exit_contribution_mode",
          ) as ExitContributionMode,
          ...canonicalExitContribution(
            requiredString("exit_contribution_mode") as ExitContributionMode,
            requiredString("exit_contribution_scope") as ExitContributionScope,
          ),
          ...(exitSelectionPolicy
            ? { exit_selection_policy: exitSelectionPolicy }
            : {}),
        },
      };
      return action.id === "preview_network_profile"
        ? { command: "preview_network_profile", payload: command }
        : { command: "update_network_profile", payload: command };
    }
    case "publish_network_discovery":
    case "update_network_discovery":
    case "unpublish_network_discovery": {
      const command = {
        network_name: requiredString("network_name"),
        index_url: requiredString("index_url"),
      };
      if (action.id === "publish_network_discovery")
        return { command: "publish_network_discovery", payload: command };
      if (action.id === "update_network_discovery")
        return { command: "update_network_discovery", payload: command };
      return { command: "unpublish_network_discovery", payload: command };
    }
    case "refresh_discovery_index":
      return {
        command: "refresh_discovery_index",
        payload: { index_url: optional(values, "index_url") },
      };
    case "retry_discovery_index":
      return { command: "retry_discovery_index" };
    case "preview_join_network":
      return {
        command: "preview_join_network",
        payload: { network_id: requiredString("network_id") },
      };
    case "join_network": {
      const invitationLink = parseInvitationLink(
        optional(values, "target") ?? "",
      );
      if (invitationLink) {
        return {
          command: "preview_invitation",
          payload: invitationLink,
        };
      }
      const networkId = optional(values, "network_id");
      const payload = {
        target: optional(values, "target") ?? "",
        network_name: optional(values, "network_name"),
        start: booleanValue(values.start, locale),
      };
      if (!networkId) {
        return { command: "join_network", payload };
      }
      return {
        command: "join_network",
        payload: {
          ...payload,
          network_id: networkId,
          preview_digest: requiredString("preview_digest"),
          network_policy_revision: Number(
            requireValue("network_policy_revision"),
          ),
          privacy_policy_revision: Number(
            requireValue("privacy_policy_revision"),
          ),
          terms_hash: requiredString("terms_hash"),
          acknowledged_at_unix_ms: Number(
            requireValue("acknowledged_at_unix_ms"),
          ),
          ...(optional(values, "exit_contribution_acknowledged") === "true"
            ? { exit_contribution_acknowledged: true }
            : {}),
        },
      };
    }
    case "submit_join_request":
      return {
        command: "submit_join_request",
        payload: {
          network_id: requiredString("network_id"),
          reason: requiredString("reason"),
        },
      };
    case "list_join_requests":
      return {
        command: "list_join_requests",
        payload: { network_id: requiredString("network_id") },
      };
    case "list_network_members":
      return {
        command: "list_network_members",
        payload: { network_id: requiredString("network_id") },
      };
    case "list_network_groups":
      return { command: "list_network_groups", payload: { network_id: requiredString("network_id") } };
    case "preview_network_groups":
    case "apply_network_groups": {
      let edit: NetworkGroupEdit;
      try {
        edit = JSON.parse(requiredString("edit_json")) as NetworkGroupEdit;
        if (edit.kind !== "rollback" && (edit.kind !== "change" || !Array.isArray(edit.upserts) || !Array.isArray(edit.deletes))) {
          throw new Error();
        }
      } catch {
        throw new Error(label(locale, "groups.error.invalid"));
      }
      const expectedRevision = revisionValue(requireValue("expected_revision"), "expected_revision", locale);
      if (!expectedRevision) throw new Error(label(locale, "groups.error.invalid"));
      return {
        command: action.id,
        payload: { network_id: requiredString("network_id"), expected_revision: expectedRevision, edit },
      };
    }
    case "preview_member_removal":
      return {
        command: "preview_member_removal",
        payload: {
          network_id: requiredString("network_id"),
          target_node_id: requiredString("target_node_id"),
        },
      };
    case "change_member_lifecycle": {
      const reason = optional(values, "reason")?.trim();
      const role = optional(values, "role") ?? "member";
      if (!MEMBERSHIP_ROLES.has(role))
        throw new Error(label(locale, "validation.role_invalid"));
      return {
        command: "change_member_lifecycle",
        payload: {
          network_id: requiredString("network_id"),
          target_node_id: requiredString("target_node_id"),
          action: requiredString("action") as
            | "invite"
            | "approve"
            | "reject"
            | "suspend"
            | "resume"
            | "exit"
            | "remove"
            | "undo_remove"
            | "promote_admin"
            | "demote_admin",
          role: role as "owner" | "administrator" | "member",
          expected_revision: revisionValue(
            requireValue("expected_revision"),
            label(locale, "field.expected_revision"),
            locale,
          ),
          ...(reason ? { reason } : {}),
        },
      };
    }
    case "review_join_request": {
      const note = optional(values, "note");
      return {
        command: "review_join_request",
        payload: {
          network_id: requiredString("network_id"),
          review: {
            request_id: requiredString("request_id"),
            expected_revision: revisionValue(
              requireValue("expected_revision"),
              label(locale, "field.expected_revision"),
              locale,
            ),
            action: requiredString("action") as
              "approve" | "reject" | "request_information",
            ...(note ? { note } : {}),
          },
        },
      };
    }
    case "batch_review_join_requests":
      return {
        command: "batch_review_join_requests",
        payload: {
          network_id: requiredString("network_id"),
          reviews: parseJoinRequestReviews(values.reviews, locale),
        },
      };
    case "withdraw_join_request":
      return {
        command: "withdraw_join_request",
        payload: {
          network_id: requiredString("network_id"),
          request_id: requiredString("request_id"),
        },
      };
    case "resubmit_join_request":
      return {
        command: "resubmit_join_request",
        payload: {
          network_id: requiredString("network_id"),
          request_id: requiredString("request_id"),
          expected_revision: revisionValue(
            requireValue("expected_revision"),
            label(locale, "field.expected_revision"),
            locale,
          ),
          reason: requiredString("reason"),
        },
      };
    case "create_invitation":
      return {
        command: "create_invitation",
        payload: {
          network_id: requiredString("network_id"),
          role: requiredString("role") as "member" | "administrator",
          capabilities: splitNames(values.capabilities) as CapabilityKind[],
          max_uses: revisionValue(
            requireValue("max_uses"),
            label(locale, "field.invitation_max_uses"),
            locale,
          ),
          expires_in_ms: Number(values.expires_in_ms || 0),
        },
      };
    case "list_invitations":
      return {
        command: "list_invitations",
        payload: { network_id: requiredString("network_id") },
      };
    case "get_invitation_status":
      return {
        command: "get_invitation_status",
        payload: {
          network_id: requiredString("network_id"),
          invitation_id: requiredString("invitation_id"),
        },
      };
    case "revoke_invitation":
      return {
        command: "revoke_invitation",
        payload: {
          network_id: requiredString("network_id"),
          invitation_id: requiredString("invitation_id"),
          expected_revision: revisionValue(
            requireValue("expected_revision"),
            label(locale, "field.expected_revision"),
            locale,
          ),
        },
      };
    case "preview_invitation": {
      const invitationLink = parseInvitationLink(
        optional(values, "invitation_link") ??
          optional(values, "target") ??
          "",
      );
      return {
        command: "preview_invitation",
        payload: invitationLink ?? {
          network_id: requiredString("network_id"),
          coordinator_url: requiredString("coordinator_url"),
          code: requiredString("code"),
        },
      };
    }
    case "redeem_invitation":
      return {
        command: "redeem_invitation",
        payload: {
          coordinator_url: requiredString("coordinator_url"),
          request: {
            network_id: requiredString("network_id"),
            code: requiredString("code"),
            invitation_id: requiredString("invitation_id"),
            expected_invitation_revision: revisionValue(
              requireValue("expected_invitation_revision"),
              label(locale, "field.expected_revision"),
              locale,
            ),
            preview_digest: requiredString("preview_digest"),
            terms_hash: requiredString("terms_hash"),
            acknowledged_at_unix_ms: revisionValue(
              requireValue("acknowledged_at_unix_ms"),
              label(locale, "field.acknowledged_at"),
              locale,
            ),
            ...(optional(values, "exit_contribution_acknowledged") === "true"
              ? { exit_contribution_acknowledged: true }
              : {}),
          },
        },
      };
    case "leave_network":
      return {
        command: "leave_network",
        payload: { network_name: requiredString("network_name") },
      };
    case "acknowledge_membership_policy":
      return {
        command: "acknowledge_membership_policy",
        payload: {
          network_id: requiredString("network_id"),
          expected_terms_hash: requiredString("expected_terms_hash"),
          acknowledged_at_unix_ms: revisionValue(
            requireValue("acknowledged_at_unix_ms"),
            label(locale, "field.acknowledged_at"),
            locale,
          ),
          ...(optional(values, "exit_contribution_acknowledged") === "true"
            ? { exit_contribution_acknowledged: true }
            : {}),
        },
      };
    case "start_networks":
      return {
        command: "start_networks",
        payload: { selection: networkSelection(requireValue("selection")) },
      };
    case "stop_networks": {
      const all = booleanValue(values.all, locale);
      return {
        command: "stop_networks",
        payload: { networks: all ? [] : splitNames(values.networks), all },
      };
    }
    case "restart_networks": {
      const all = booleanValue(values.all, locale);
      return {
        command: "restart_networks",
        payload: { networks: all ? [] : splitNames(values.networks), all },
      };
    }
    case "rebuild_tun":
      return {
        command: "rebuild_tun",
        payload: { network_name: requiredString("network_name") },
      };
    case "cleanup_node_residuals": {
      const all = booleanValue(requireValue("all"), locale);
      return {
        command: "cleanup_node_residuals",
        payload: { networks: all ? [] : splitNames(values.networks), all },
      };
    }
    case "probe_peer":
      return {
        command: "probe_peer",
        payload: {
          network_name: requiredString("network_name"),
          target: requiredString("target"),
          timeout_ms: Number(requireValue("timeout_ms")),
        },
      };
    case "update_routing": {
      const parseCidrArray = (raw: unknown): string[] | undefined => {
        if (raw === undefined) return undefined;
        if (Array.isArray(raw)) {
          return raw
            .map((item) => String(item).trim())
            .filter(Boolean);
        }
        if (typeof raw === "string") {
          return raw
            .split(/[\n,;]+/)
            .map((item) => item.trim())
            .filter(Boolean);
        }
        return undefined;
      };
      const directCidrs = parseCidrArray(values.direct_cidrs);
      const proxyCidrs = parseCidrArray(values.proxy_cidrs);
      return {
        command: "update_routing",
        payload: {
          network_name: requiredString("network_name"),
          mode: requiredString("mode") as
            "mesh_only" | "bypass_mainland" | "global_proxy",
          exit_node: optional(values, "exit_node"),
          is_exit_node: booleanValue(values.is_exit_node, locale),
          ...(directCidrs !== undefined ? { direct_cidrs: directCidrs } : {}),
          ...(proxyCidrs !== undefined ? { proxy_cidrs: proxyCidrs } : {}),
        },
      };
    }
    case "set_local_exit_capability":
      return {
        command: "set_local_exit_capability",
        payload: { enabled: booleanValue(requireValue("enabled"), locale) },
      };
    case "set_exit_node_role":
    case "set_relay_role":
      return {
        command: "set_network_role",
        payload: {
          network_name: requiredString("network_name"),
          role: requiredString("role") as
            "member" | "discovery" | "relay" | "exit_node",
          enabled: booleanValue(requireValue("enabled"), locale),
        },
      };
    case "set_node_display_name":
      return {
        command: "set_node_display_name",
        payload: {
          display_name: optional(values, "display_name"),
          ...(Object.hasOwn(values, "avatar")
            ? { avatar: String(values.avatar ?? "").trim() }
            : {}),
        },
      };
    case "rotate_node_identity":
      return {
        command: "rotate_node_identity",
        payload: {
          expected_fingerprint: requiredString("expected_fingerprint"),
        },
      };
    case "get_configuration":
      return { command: "get_configuration" };
    case "preview_configuration":
      return {
        command: "preview_configuration",
        payload: {
          expected_revision: revisionValue(
            requireValue("expected_revision"),
            label(locale, "field.expected_revision"),
            locale,
          ),
          networks: parseConfigurationNetworks(
            requiredString("networks"),
            locale,
          ),
        },
      };
    case "apply_configuration":
      return {
        command: "apply_configuration",
        payload: {
          expected_revision: revisionValue(
            requireValue("expected_revision"),
            label(locale, "field.expected_revision"),
            locale,
          ),
          networks: parseConfigurationNetworks(
            requiredString("networks"),
            locale,
          ),
        },
      };
    case "rollback_configuration":
      return {
        command: "rollback_configuration",
        payload: {
          expected_revision: revisionValue(
            requireValue("expected_revision"),
            label(locale, "field.expected_revision"),
            locale,
          ),
          target_revision: revisionValue(
            requireValue("target_revision"),
            label(locale, "field.target_revision"),
            locale,
          ),
        },
      };
    case "get_configuration_history":
      return { command: "get_configuration_history" };
    case "test_policy":
      try {
        return {
          command: "test_policy",
          payload: parsePolicyTestInputJson(requiredString("policy_json")),
        };
      } catch (error) {
        throw new Error(policyJsonErrorText(error, locale));
      }
    case "get_policy":
      return { command: "get_policy" };
    case "preview_policy":
      try {
        return {
          command: "preview_policy",
          payload: {
            expected_revision: revisionValue(
              requireValue("expected_revision"),
              label(locale, "field.expected_revision"),
              locale,
            ),
            candidate: parsePolicySnapshotJson(
              requiredString("candidate_json"),
            ),
          },
        };
      } catch (error) {
        throw new Error(policyJsonErrorText(error, locale));
      }
    case "preview_policy_rollback":
      return {
        command: "preview_policy_rollback",
        payload: {
          expected_revision: revisionValue(
            requireValue("expected_revision"),
            label(locale, "field.expected_revision"),
            locale,
          ),
          target_revision: revisionValue(
            requireValue("target_revision"),
            label(locale, "field.target_revision"),
            locale,
          ),
        },
      };
    case "apply_policy":
      try {
        return {
          command: "apply_policy",
          payload: {
            expected_revision: revisionValue(
              requireValue("expected_revision"),
              label(locale, "field.expected_revision"),
              locale,
            ),
            candidate: parsePolicySnapshotJson(
              requiredString("candidate_json"),
            ),
            network_ids: policyNetworkIds(requireValue("network_ids"), locale),
            includes_local_policy: booleanValue(
              requireValue("includes_local_policy"),
              locale,
            ),
            confirm_privilege_expansion: booleanValue(
              requireValue("confirm_privilege_expansion"),
              locale,
            ),
          },
        };
      } catch (error) {
        throw new Error(policyJsonErrorText(error, locale));
      }
    case "rollback_policy":
      return {
        command: "rollback_policy",
        payload: {
          expected_revision: revisionValue(
            requireValue("expected_revision"),
            label(locale, "field.expected_revision"),
            locale,
          ),
          target_revision: revisionValue(
            requireValue("target_revision"),
            label(locale, "field.target_revision"),
            locale,
          ),
          network_ids: policyNetworkIds(requireValue("network_ids"), locale),
          includes_local_policy: booleanValue(
            requireValue("includes_local_policy"),
            locale,
          ),
          confirm_privilege_expansion: booleanValue(
            requireValue("confirm_privilege_expansion"),
            locale,
          ),
        },
      };
    case "get_policy_history":
      return { command: "get_policy_history" };
    case "get_traffic_policy":
      return { command: "get_traffic_policy" };
    case "preview_traffic_policy":
      try {
        return {
          command: "preview_traffic_policy",
          payload: {
            expected_revision: revisionValue(
              requireValue("expected_revision"),
              label(locale, "field.expected_revision"),
              locale,
            ),
            draft: parseTrafficPolicyDraftJson(requiredString("draft_json")),
          },
        };
      } catch (error) {
        throw new Error(trafficPolicyJsonErrorText(error, locale));
      }
    case "preview_traffic_policy_rollback":
      return {
        command: "preview_traffic_policy_rollback",
        payload: {
          expected_revision: revisionValue(
            requireValue("expected_revision"),
            label(locale, "field.expected_revision"),
            locale,
          ),
          target_revision: revisionValue(
            requireValue("target_revision"),
            label(locale, "field.target_revision"),
            locale,
          ),
        },
      };
    case "apply_traffic_policy":
      try {
        return {
          command: "apply_traffic_policy",
          payload: {
            expected_revision: revisionValue(
              requireValue("expected_revision"),
              label(locale, "field.expected_revision"),
              locale,
            ),
            draft: parseTrafficPolicyDraftJson(requiredString("draft_json")),
            confirm_risk: booleanValue(requireValue("confirm_risk"), locale),
          },
        };
      } catch (error) {
        throw new Error(trafficPolicyJsonErrorText(error, locale));
      }
    case "rollback_traffic_policy":
      return {
        command: "rollback_traffic_policy",
        payload: {
          expected_revision: revisionValue(
            requireValue("expected_revision"),
            label(locale, "field.expected_revision"),
            locale,
          ),
          target_revision: revisionValue(
            requireValue("target_revision"),
            label(locale, "field.target_revision"),
            locale,
          ),
          confirm_risk: booleanValue(requireValue("confirm_risk"), locale),
        },
      };
    case "get_traffic_policy_history":
      return { command: "get_traffic_policy_history" };
    case "test_traffic_policy":
      try {
        return {
          command: "test_traffic_policy",
          payload: {
            current: parseTrafficPolicyJson(requiredString("current_json")),
            candidate: parseTrafficPolicyJson(requiredString("candidate_json")),
            input: parseTrafficPolicyTestInputJson(
              requiredString("input_json"),
            ),
          },
        };
      } catch (error) {
        throw new Error(trafficPolicyJsonErrorText(error, locale));
      }
    case "submit_admin_recovery":
      return {
        command: "submit_admin_recovery",
        payload: {
          network_name: requiredString("network_name"),
          request: parseAdminRecoveryRequest(values.request_json, locale),
        },
      };
    case "get_admin_recovery_status":
      return {
        command: "get_admin_recovery_status",
        payload: {
          network_name: requiredString("network_name"),
          request_id: requiredString("request_id"),
        },
      };
    case "list_admin_recoveries":
      return {
        command: "list_admin_recoveries",
        payload: { network_name: requiredString("network_name") },
      };
    case "revoke_admin_recovery":
      return {
        command: "revoke_admin_recovery",
        payload: {
          network_name: requiredString("network_name"),
          request_id: requiredString("request_id"),
          reason: requiredString("reason"),
        },
      };
    case "execute_admin_recovery":
      return {
        command: "execute_admin_recovery",
        payload: {
          network_name: requiredString("network_name"),
          request_id: requiredString("request_id"),
        },
      };
    case "start_node":
      return { command: "start_node" };
    case "stop_node":
      return { command: "stop_node" };
    case "restart_node":
      return { command: "restart_node" };
    case "shutdown_node":
      return { command: "shutdown" };
    default:
      throw new Error(
        i18n().tr(locale, "error.unknown_action_command", {
          action: action.id,
        }),
      );
  }
}

function buildMemberLifecycleBatchCommand(
  action: NodeUiAction,
  values: ActionValues,
  locale: Locale,
): Extract<NodeCommand, { command: "change_member_lifecycle_batch" }> {
  const invalid = () => { throw new Error(label(locale, "member_lifecycle.error.invalid_batch")); };
  const limit = action.member_lifecycle_batch_limit;
  if (action.command !== "change_member_lifecycle" || !limit || limit > 16) return invalid();
  const networkId = values.network_id;
  const memberAction = values.action;
  if (typeof networkId !== "string" || !NETWORK_ID_PATTERN.test(networkId) ||
      typeof memberAction !== "string" || !MEMBER_LIFECYCLE_ACTIONS.has(memberAction) || memberAction === "exit") return invalid();
  const encoded = values.member_lifecycle_batch_targets;
  if (typeof encoded !== "string" || encoded.length > 4096) return invalid();
  let raw: unknown;
  try { raw = JSON.parse(encoded); } catch { return invalid(); }
  if (!Array.isArray(raw) || !raw.length || raw.length > limit) return invalid();
  const seen = new Set<string>();
  const targets = raw.map((target: unknown): NodeMemberLifecycleBatchTarget => {
    if (!record(target) || typeof target.target_node_id !== "string" ||
        !NODE_ID_PATTERN.test(target.target_node_id) || seen.has(target.target_node_id)) return invalid();
    const revision = target.expected_revision;
    if (revision !== undefined && (typeof revision !== "number" || !Number.isSafeInteger(revision) || revision < 1)) return invalid();
    seen.add(target.target_node_id);
    return { target_node_id: target.target_node_id, ...(revision === undefined ? {} : { expected_revision: revision }) };
  });
  const reason = optional(values, "reason")?.trim();
  if (reason && (Array.from(reason).length > 512 || /\p{Cc}/u.test(reason))) {
    throw new Error(label(locale, "validation.member_lifecycle_reason"));
  }
  return {
    command: "change_member_lifecycle_batch",
    payload: { network_id: networkId, action: memberAction as Exclude<MemberLifecycleAction, "exit">, targets, ...(reason ? { reason } : {}) },
  };
}

export function commandEnvelope(
  requestId: number,
  action: NodeUiAction,
  values: ActionValues,
  locale: Locale,
  idempotencyKey: string,
): NodeCommandHttpRequest {
  if (!Number.isSafeInteger(requestId) || requestId <= 0)
    fail("request id must be a positive safe integer");
  return {
    schema_version: HTTP_SCHEMA_VERSION,
    idempotency_key: idempotencyKey,
    request: {
      request_id: requestId,
      command: buildCommand(action, values, locale),
    },
  };
}

const MEMBER_STATUSES = new Set<string>(NETWORK_MEMBER_STATUS_VALUES);
const MEMBER_GROUPS = new Set<string>(NETWORK_MEMBER_GROUP_VALUES);
const MEMBER_PRESENCE_STATES = new Set<string>(NETWORK_MEMBER_ONLINE_STATE_VALUES);
const MEMBER_OBSERVATION_SOURCES = new Set<string>(NETWORK_MEMBER_OBSERVATION_SOURCE_VALUES);

function optionalNullableInteger(value: unknown, message: string): void {
  if (value !== undefined && value !== null) nonNegativeInteger(value, message);
}

function memberRemovalPreview(value: unknown): void {
  if (!record(value)) fail("member removal preview invalid");
  stringValue(
    value.network_id,
    "member removal preview network id invalid",
    true,
  );
  stringValue(
    value.target_node_id,
    "member removal preview target node id invalid",
    true,
  );
  const role = stringValue(
    value.role,
    "member removal preview role invalid",
    true,
  );
  if (!MEMBERSHIP_ROLES.has(role)) fail("member removal preview role invalid");
  const status = stringValue(
    value.status,
    "member removal preview status invalid",
    true,
  );
  if (!MEMBER_STATUSES.has(status))
    fail("member removal preview status invalid");
  const lifecycleState = stringValue(
    value.lifecycle_state,
    "member removal preview lifecycle state invalid",
    true,
  );
  if (!MEMBER_LIFECYCLE_STATUSES.has(lifecycleState))
    fail("member removal preview lifecycle state invalid");
  nonNegativeInteger(value.revision, "member removal preview revision invalid");
  nonNegativeInteger(
    value.access_epoch,
    "member removal preview access epoch invalid",
  );
  if (!record(value.presence)) fail("member removal preview presence invalid");
  stringValue(
    value.presence.state,
    "member removal preview presence state invalid",
    true,
  );
  for (const flag of [
    "can_remove",
    "network_access_revoked",
    "file_access_revoked",
    "incomplete_transfers_resume_blocked",
    "credentials_revoked",
    "old_access_epoch_invalidated",
    "local_files_deleted",
    "safe_undo_requires_reapproval",
    "safe_undo_restores_old_credentials",
  ]) {
    booleanValueRaw(value[flag], `member removal preview ${flag} invalid`);
  }
  if (value.local_files_deleted !== false)
    fail("member removal preview must never delete local files");
  if (value.safe_undo_restores_old_credentials !== false)
    fail("member removal preview must never restore old credentials");
  const impactKeys = arrayValue(
    value.impact_keys,
    "member removal preview impact keys invalid",
  ).map((key) => stringValue(key, "member removal impact key invalid", true));
  unique(impactKeys, "member removal impact key");
  if (impactKeys.length === 0)
    fail("member removal preview must disclose its impact");
  for (const key of impactKeys) {
    if (!MEMBER_REMOVAL_IMPACT_KEYS.has(key))
      fail(`unknown member removal impact key: ${key}`);
  }
  if (value.active_capabilities !== undefined) {
    const capabilities = arrayValue(
      value.active_capabilities,
      "member removal preview capabilities invalid",
    ).map((capability) => {
      const kind = stringValue(
        capability,
        "member removal preview capability invalid",
        true,
      );
      if (!CAPABILITY_KINDS.has(kind as CapabilityKind))
        fail("member removal preview capability invalid");
      return kind;
    });
    unique(capabilities, "member removal preview capability");
  }
  if (value.denial_key !== undefined && value.denial_key !== null) {
    stringValue(
      value.denial_key,
      "member removal preview denial key invalid",
      true,
    );
  }
  if (value.display_name !== undefined && value.display_name !== null) {
    stringValue(
      value.display_name,
      "member removal preview display name invalid",
      true,
    );
  }
}

function memberLifecycleChange(value: unknown): void {
  if (!record(value)) fail("member lifecycle change invalid");
  stringValue(value.network_id, "member lifecycle network id invalid", true);
  stringValue(
    value.target_node_id,
    "member lifecycle target node id invalid",
    true,
  );
  const action = stringValue(
    value.action,
    "member lifecycle action invalid",
    true,
  );
  if (!MEMBER_LIFECYCLE_ACTIONS.has(action))
    fail("member lifecycle action invalid");
  const status = stringValue(
    value.status,
    "member lifecycle status invalid",
    true,
  );
  if (!MEMBER_LIFECYCLE_STATUSES.has(status))
    fail("member lifecycle status invalid");
  nonNegativeInteger(value.revision, "member lifecycle revision invalid");
  if (Number(value.revision) < 1) fail("member lifecycle revision invalid");
  nonNegativeInteger(
    value.access_epoch,
    "member lifecycle access epoch invalid",
  );
  if (Number(value.access_epoch) < 1)
    fail("member lifecycle access epoch invalid");
  stringValue(
    value.operation_id,
    "member lifecycle operation id invalid",
    true,
  );
  stringValue(value.audit_id, "member lifecycle audit id invalid", true);
  for (const flag of [
    "idempotent",
    "access_revoked",
    "requires_reauthentication",
    "requires_reapproval",
  ]) {
    booleanValueRaw(value[flag], `member lifecycle ${flag} invalid`);
  }
}

function memberLifecycleBatch(value: unknown): void {
  if (!record(value) || typeof value.network_id !== "string" || !NETWORK_ID_PATTERN.test(value.network_id) ||
      typeof value.action !== "string" || !MEMBER_LIFECYCLE_ACTIONS.has(value.action) || value.action === "exit")
    fail("invalid member lifecycle batch scope");
  const items = arrayValue(value.items, "invalid member lifecycle batch items");
  if (items.length < 1 || items.length > 16) fail("invalid member lifecycle batch item count");
  const ids: string[] = [];
  for (const item of items) {
    if (!record(item) || typeof item.target_node_id !== "string" || !NODE_ID_PATTERN.test(item.target_node_id) ||
        !record(item.outcome) || !record(item.outcome.data)) fail("invalid member lifecycle batch item");
    ids.push(item.target_node_id);
    const { status, data } = item.outcome;
    switch (status) {
      case "changed":
        memberLifecycleChange(data);
        if (data.target_node_id !== item.target_node_id || data.action !== value.action || data.network_id !== value.network_id || data.revision === 0)
          fail("member lifecycle change does not match its batch item");
        break;
      case "skipped":
        stringValue(data.reason_key, "invalid member lifecycle skip reason", true);
        break;
      case "failed":
        stringValue(data.code, "invalid member lifecycle failure code", true);
        stringValue(data.category, "invalid member lifecycle failure category", true);
        stringValue(data.message, "invalid member lifecycle failure message", true);
        stringValue(data.message_key, "invalid member lifecycle failure key", true);
        booleanValueRaw(data.retryable, "invalid member lifecycle failure retry flag");
        if (data.params !== undefined && !record(data.params)) fail("invalid member lifecycle failure parameters");
        break;
      default:
        fail("unknown member lifecycle batch status");
    }
  }
  unique(ids, "member lifecycle batch target");
}

function memberDirectory(value: unknown): NetworkMemberDirectory {
  if (!record(value)) fail("member directory invalid");
  stringValue(value.network_id, "member directory network id invalid", true);
  nonNegativeInteger(
    value.generated_at_unix_ms,
    "member directory generation time invalid",
  );
  const viewerRole = stringValue(
    value.viewer_role,
    "member directory viewer role invalid",
    true,
  );
  if (!MEMBERSHIP_ROLES.has(viewerRole))
    fail("member directory viewer role invalid");
  const canManage = booleanValueRaw(
    value.can_manage_members,
    "member directory manage flag invalid",
  );
  const members = arrayValue(value.members, "member directory rows invalid");
  const seenNodeIds: string[] = [];
  for (const [index, entry] of members.entries()) {
    if (!record(entry)) fail(`member ${index} invalid`);
    const nodeId = stringValue(
      entry.node_id,
      `member ${index} node id invalid`,
      true,
    );
    seenNodeIds.push(nodeId);
    if (entry.display_name !== undefined && entry.display_name !== null) {
      stringValue(
        entry.display_name,
        `member ${index} display name invalid`,
        true,
      );
    }
    if (
      entry.identity_fingerprint !== undefined &&
      entry.identity_fingerprint !== null
    ) {
      stringValue(
        entry.identity_fingerprint,
        `member ${index} fingerprint invalid`,
        true,
      );
    }
    const role = stringValue(entry.role, `member ${index} role invalid`, true);
    if (!MEMBERSHIP_ROLES.has(role)) fail(`member ${index} role invalid`);
    const groups = arrayValue(
      entry.groups,
      `member ${index} groups invalid`,
    ).map((group) => {
      const value = stringValue(group, `member ${index} group invalid`, true);
      if (!MEMBER_GROUPS.has(value)) fail(`member ${index} group invalid`);
      return value;
    });
    unique(groups, `member ${index} group`);
    if (entry.capabilities !== undefined && entry.capabilities !== null) {
      const capabilities = arrayValue(
        entry.capabilities,
        `member ${index} capabilities invalid`,
      ).map((capability) => {
        const value = stringValue(
          capability,
          `member ${index} capability invalid`,
          true,
        );
        if (!CAPABILITY_KINDS.has(value as CapabilityKind))
          fail(`member ${index} capability invalid`);
        return value;
      });
      unique(capabilities, `member ${index} capability`);
    }
    const status = stringValue(
      entry.status,
      `member ${index} status invalid`,
      true,
    );
    if (!MEMBER_STATUSES.has(status)) fail(`member ${index} status invalid`);
    optionalNullableInteger(
      entry.joined_at_unix_ms,
      `member ${index} join time invalid`,
    );
    const lifecycleState = stringValue(
      entry.lifecycle_state,
      `member ${index} lifecycle state invalid`,
      true,
    );
    if (!MEMBER_LIFECYCLE_STATUSES.has(lifecycleState))
      fail(`member ${index} lifecycle state invalid`);
    const memberRevision = nonNegativeInteger(
      entry.revision,
      `member ${index} revision invalid`,
    );
    if (memberRevision < 1) fail(`member ${index} revision invalid`);
    const accessEpoch = nonNegativeInteger(
      entry.access_epoch,
      `member ${index} access epoch invalid`,
    );
    if (accessEpoch < 1) fail(`member ${index} access epoch invalid`);
    if (entry.available_actions !== undefined) {
      const actions = arrayValue(
        entry.available_actions,
        `member ${index} available actions invalid`,
      ).map((action) => {
        const value = stringValue(
          action,
          `member ${index} available action invalid`,
          true,
        );
        if (!MEMBER_LIFECYCLE_ACTIONS.has(value))
          fail(`member ${index} available action invalid`);
        return value;
      });
      unique(actions, `member ${index} available action`);
      // A regular member can leave the network; that is not roster governance.
      if (!canManage && actions.some((action) => action !== "exit"))
        fail(`member ${index} exposes actions without governance`);
    }

    if (!record(entry.presence)) fail(`member ${index} presence invalid`);
    const presenceState = stringValue(
      entry.presence.state,
      `member ${index} presence state invalid`,
      true,
    );
    const source = stringValue(
      entry.presence.source,
      `member ${index} presence source invalid`,
      true,
    );
    if (!MEMBER_PRESENCE_STATES.has(presenceState))
      fail(`member ${index} presence state invalid`);
    if (!MEMBER_OBSERVATION_SOURCES.has(source))
      fail(`member ${index} presence source invalid`);
    optionalNullableInteger(
      entry.presence.observed_at_unix_ms,
      `member ${index} presence time invalid`,
    );
    const observedAt = entry.presence.observed_at_unix_ms;
    if (presenceState === "unknown") {
      if (
        source !== "not_observed" ||
        (observedAt !== undefined && observedAt !== null)
      )
        fail(`member ${index} unknown presence is inconsistent`);
    } else if (presenceState === "online") {
      if (
        source !== "live_session" ||
        observedAt === undefined ||
        observedAt === null
      )
        fail(`member ${index} online presence is inconsistent`);
    } else if (
      source !== "disconnect_observed" ||
      observedAt === undefined ||
      observedAt === null
    ) {
      fail(`member ${index} offline presence is inconsistent`);
    }
  }
  unique(seenNodeIds, "member node id");
  return value as NetworkMemberDirectory;
}

const ADMIN_RECOVERY_STATES = new Set<string>(ADMIN_RECOVERY_STATE_VALUES);

function adminRecoveryStringList(value: unknown, message: string): string[] {
  const values = arrayValue(value, message).map((entry) =>
    stringValue(entry, message, true),
  );
  unique(values, message);
  return values;
}

function adminRecoveryStatus(value: unknown): AdminRecoveryStatusView {
  if (!record(value)) fail("admin recovery status invalid");
  const requestId = stringValue(
    value.request_id,
    "admin recovery request id invalid",
    true,
  );
  if (!validAdminRecoveryRequestId(requestId))
    fail("admin recovery request id invalid");
  stringValue(value.network_id, "admin recovery network id invalid", true);
  const state = stringValue(value.state, "admin recovery state invalid", true);
  if (!ADMIN_RECOVERY_STATES.has(state))
    fail("admin recovery state invalid");
  if (!record(value.impact)) fail("admin recovery impact invalid");
  adminRecoveryStringList(
    value.impact.administrators_added,
    "admin recovery administrators added invalid",
  );
  adminRecoveryStringList(
    value.impact.administrators_removed,
    "admin recovery administrators removed invalid",
  );
  adminRecoveryStringList(
    value.impact.members_added,
    "admin recovery members added invalid",
  );
  adminRecoveryStringList(
    value.impact.members_removed,
    "admin recovery members removed invalid",
  );
  stringValue(
    value.impact.owner_before,
    "admin recovery previous owner invalid",
    true,
  );
  stringValue(
    value.impact.owner_after,
    "admin recovery target owner invalid",
    true,
  );
  stringValue(value.initiator, "admin recovery initiator invalid", true);
  const participants = adminRecoveryStringList(
    value.participants,
    "admin recovery participants invalid",
  );
  const signatureCount = nonNegativeInteger(
    value.signature_count,
    "admin recovery signature count invalid",
  );
  const requiredSignatures = nonNegativeInteger(
    value.required_signatures,
    "admin recovery required signatures invalid",
  );
  if (
    signatureCount !== participants.length ||
    requiredSignatures === 0 ||
    signatureCount < 0
  ) {
    fail("admin recovery signature counts are inconsistent");
  }
  const issuedAt = nonNegativeInteger(
    value.issued_at_unix_ms,
    "admin recovery issue time invalid",
  );
  const expiresAt = nonNegativeInteger(
    value.expires_at_unix_ms,
    "admin recovery expiry time invalid",
  );
  if (issuedAt === 0 || expiresAt <= issuedAt)
    fail("admin recovery validity window invalid");
  if (!record(value.revocation)) fail("admin recovery revocation invalid");
  for (const flag of [
    "old_sessions",
    "pending_invitations",
    "unconfirmed_writes",
  ]) {
    booleanValueRaw(
      value.revocation[flag],
      `admin recovery revocation ${flag} invalid`,
    );
  }
  const canExecute = booleanValueRaw(
    value.can_execute,
    "admin recovery can_execute invalid",
  );
  if (value.denial_key !== undefined && value.denial_key !== null) {
    stringValue(
      value.denial_key,
      "admin recovery denial key invalid",
      true,
    );
  }
  if (canExecute) {
    if (state !== "pending" || value.denial_key != null)
      fail("admin recovery executable state is inconsistent");
  } else if (state !== "pending" && value.denial_key == null) {
    fail("admin recovery terminal state must expose its denial");
  } else if (state === "pending" && value.denial_key == null) {
    fail("admin recovery pending state must be executable or explain why not");
  }
  return value as AdminRecoveryStatusView;
}

export function validateCommandOutcome(value: unknown): NodeCommandOutcome {
  if (!record(value) || !OUTCOME_STATUSES.has(String(value.status)))
    fail("unknown command outcome");
  const outcome = value as NodeCommandOutcome;
  if (outcome.status === "snapshot") validateSnapshot(outcome.data);
  if (outcome.status === "network_members") memberDirectory(outcome.data);
  if (outcome.status === "network_groups") networkGroupState(outcome.data);
  if (outcome.status === "network_group_preview") networkGroupPreview(outcome.data);
  if (outcome.status === "admin_recovery_status")
    adminRecoveryStatus(outcome.data);
  if (outcome.status === "admin_recoveries") {
    arrayValue(outcome.data, "admin recovery list invalid").forEach(
      adminRecoveryStatus,
    );
  }
  if (outcome.status === "member_removal_preview")
    memberRemovalPreview(outcome.data);
  if (outcome.status === "member_lifecycle_changed")
    memberLifecycleChange(outcome.data);
  if (outcome.status === "member_lifecycle_batch") memberLifecycleBatch(outcome.data);
  if (outcome.status === "configuration") configurationDocument(outcome.data);
  if (outcome.status === "configuration_preview")
    configurationPreview(outcome.data);
  if (outcome.status === "configuration_applied")
    configurationApplied(outcome.data);
  if (outcome.status === "configuration_history")
    configurationHistory(outcome.data);
  if (outcome.status === "policy_test") validatePolicyTestResult(outcome.data);
  if (outcome.status === "policy") policyCurrent(outcome.data);
  if (outcome.status === "policy_preview") policyPreview(outcome.data);
  if (outcome.status === "policy_applied") policyApplied(outcome.data);
  if (outcome.status === "policy_history") policyHistory(outcome.data);
  if (outcome.status === "policy_rolled_back") policyRolledBack(outcome.data);
  if (outcome.status === "traffic_policy") trafficPolicyCurrent(outcome.data);
  if (outcome.status === "traffic_policy_preview")
    trafficPolicyPreview(outcome.data);
  if (outcome.status === "traffic_policy_applied")
    trafficPolicyApplied(outcome.data);
  if (outcome.status === "traffic_policy_history")
    trafficPolicyHistory(outcome.data);
  if (outcome.status === "traffic_policy_rolled_back")
    trafficPolicyRolledBack(outcome.data);
  if (outcome.status === "traffic_policy_test")
    trafficPolicyTestComparison(outcome.data);
  if (outcome.status === "network_profile_preview")
    networkProfilePreview(outcome.data);
  if (outcome.status === "network_profile_updated")
    networkProfileApplyResult(outcome.data);
  if (outcome.status === "identity_rotated") {
    if (!record(outcome.data)) fail("identity rotation result invalid");
    stringValue(outcome.data.old_node_id, "old node id invalid", true);
    stringValue(outcome.data.new_node_id, "new node id invalid", true);
    stringValue(outcome.data.old_fingerprint, "old fingerprint invalid", true);
    stringValue(outcome.data.new_fingerprint, "new fingerprint invalid", true);
    nonNegativeInteger(
      outcome.data.created_at_unix_ms,
      "identity creation time invalid",
    );
    nonNegativeInteger(
      outcome.data.affected_configured_network_count,
      "affected network count invalid",
    );
    booleanValueRaw(
      outcome.data.owner_initialized,
      "owner initialized flag invalid",
    );
    booleanValueRaw(
      outcome.data.owner_sessions_invalidated,
      "owner session invalidation flag invalid",
    );
  }
  if (outcome.status === "rejected" && !record(outcome.data))
    fail("rejected outcome is missing problem");
  if (outcome.status === "accepted" && !record(outcome.data))
    fail("accepted outcome is missing operation");
  return outcome;
}

export function validateOperationSnapshot(
  value: unknown,
): NodeOperationSnapshot {
  if (
    !record(value) ||
    typeof value.operation_id !== "string" ||
    !value.operation_id
  )
    fail("operation snapshot is missing its id");
  if (!OPERATION_STATES.has(String(value.state)))
    fail("operation snapshot has an unknown state");
  if (value.result !== undefined && value.result !== null) {
    if (!record(value.result)) fail("operation result is invalid");
    validateCommandOutcome(value.result.outcome);
  }
  return value as NodeOperationSnapshot;
}

export function operationStateIsTerminal(state: string): boolean {
  return OPERATION_TERMINAL_STATES.has(state);
}

export function validateCommandResponse(
  response: unknown,
  requestId: number,
): NodeCommandOutcome {
  if (!record(response) || response.schema_version !== HTTP_SCHEMA_VERSION)
    fail("command HTTP schema mismatch");
  if (!record(response.result) || response.result.request_id !== requestId)
    fail("command request id mismatch");
  return validateCommandOutcome(response.result.outcome);
}

export function validateAcceptedCommandResponse(
  response: NodeApiCommandResponse,
  requestId: number,
): NodeOperationSnapshot {
  if (!record(response) || response.schema_version !== HTTP_SCHEMA_VERSION)
    fail("command HTTP schema mismatch");
  if (response.request_id !== requestId) fail("command request id mismatch");
  if (response.result !== undefined && response.result !== null)
    fail("accepted command unexpectedly returned a synchronous result");
  if (!response.operation) fail("accepted command is missing its operation");
  const operation = validateOperationSnapshot(response.operation);
  if (operation.operation_id !== response.operation.operation_id)
    fail("accepted command operation id mismatch");
  return operation;
}

export function validateOperationResponse(
  response: NodeApiOperationResponse,
  operationId: string,
): NodeOperationSnapshot {
  if (!record(response) || response.schema_version !== HTTP_SCHEMA_VERSION)
    fail("operation HTTP schema mismatch");
  if (!record(response.operation))
    fail("operation HTTP response is missing its operation");
  const operation = validateOperationSnapshot(response.operation);
  if (operation.operation_id !== operationId)
    fail("operation HTTP response id mismatch");
  return operation;
}

const GENERIC_ERROR_KEYS = new Set([
  "error.not_found",
  "error.unavailable",
  "error.invalid_request",
  "error.permission_denied",
  "error.internal",
  "error.conflict",
]);

export function problemText(
  problem: NodeProblem | null | undefined,
  locale: Locale,
): string {
  if (!problem) return label(locale, "common.unknown");
  const key = problem.message_key || `error.${problem.code}`;
  const detail = typeof problem.message === "string" ? problem.message.trim() : "";
  if (detail && GENERIC_ERROR_KEYS.has(key)) return detail;
  const localized = i18n().tr(locale, key, problem.params ?? {});
  if (localized !== key) return localized;
  if (detail) return detail;
  const fallbackKey = `error.${problem.code}`;
  const fallback = label(locale, fallbackKey);
  return fallback === fallbackKey ? label(locale, "common.operation_failed_generic") : fallback;
}

export function problemTextWithRecovery(
  problem: NodeProblem | null | undefined,
  locale: Locale,
): string {
  const message = problemText(problem, locale);
  if (!problem?.recovery) return message;
  const hint = label(locale, problem.recovery.hint_key);
  if (hint === problem.recovery.hint_key || message.includes(hint)) return message;
  return `${message} · ${hint}`;
}

export function outcomeSummary(
  outcome: NodeCommandOutcome,
  locale: Locale,
): string {
  if (outcome.status === "rejected") return problemText(outcome.data, locale);
  if (outcome.status === "accepted") {
    return label(locale, "outcome.accepted");
  }
  if (outcome.status === "completed") return label(locale, "outcome.completed");
  if (outcome.status === "admin_recovery_status") {
    return i18n().tr(locale, "outcome.admin_recovery_status", {
      request: outcome.data.request_id,
      state: label(locale, `admin_recovery.state.${outcome.data.state}`),
      signatures: i18n().formatInteger(locale, outcome.data.signature_count),
      required: i18n().formatInteger(
        locale,
        outcome.data.required_signatures,
      ),
    });
  }
  if (outcome.status === "admin_recoveries") {
    return i18n().tr(locale, "outcome.admin_recoveries", {
      count: i18n().formatInteger(locale, outcome.data.length),
    });
  }
  if (outcome.status === "configuration") {
    return i18n().tr(locale, "outcome.configuration_loaded", {
      revision: i18n().formatInteger(locale, outcome.data.revision),
    });
  }
  if (outcome.status === "configuration_preview") {
    return i18n().tr(locale, "outcome.configuration_previewed", {
      changes: i18n().formatInteger(locale, outcome.data.diffs.length),
      errors: i18n().formatInteger(
        locale,
        outcome.data.validation_errors.length,
      ),
    });
  }
  if (outcome.status === "configuration_applied") {
    return i18n().tr(locale, "outcome.configuration_applied", {
      previous: i18n().formatInteger(locale, outcome.data.previous_revision),
      revision: i18n().formatInteger(locale, outcome.data.revision),
      status: label(
        locale,
        outcome.data.no_op ? "outcome.unchanged" : "outcome.changed",
      ),
    });
  }
  if (outcome.status === "configuration_history") {
    return i18n().tr(locale, "outcome.configuration_history", {
      count: i18n().formatInteger(locale, outcome.data.length),
    });
  }
  if (outcome.status === "policy") {
    return i18n().tr(locale, "outcome.policy_loaded", {
      revision: i18n().formatInteger(locale, outcome.data.revision),
    });
  }
  if (outcome.status === "policy_preview") {
    return i18n().tr(
      locale,
      outcome.data.revision_conflict
        ? "outcome.policy_preview_conflict"
        : "outcome.policy_previewed",
      {
        revision: i18n().formatInteger(locale, outcome.data.current_revision),
        changes: i18n().formatInteger(locale, outcome.data.diffs.length),
        objects: i18n().formatInteger(
          locale,
          outcome.data.affected_objects.length,
        ),
      },
    );
  }
  if (outcome.status === "policy_applied") {
    return i18n().tr(
      locale,
      outcome.data.no_op
        ? "outcome.policy_unchanged"
        : "outcome.policy_applied",
      {
        previous: i18n().formatInteger(locale, outcome.data.previous_revision),
        revision: i18n().formatInteger(locale, outcome.data.revision),
      },
    );
  }
  if (outcome.status === "policy_history") {
    return i18n().tr(locale, "outcome.policy_history", {
      count: i18n().formatInteger(locale, outcome.data.entries.length),
      revision: i18n().formatInteger(locale, outcome.data.current_revision),
    });
  }
  if (outcome.status === "policy_rolled_back") {
    return i18n().tr(locale, "outcome.policy_rolled_back", {
      target: i18n().formatInteger(locale, outcome.data.target_revision),
      revision: i18n().formatInteger(locale, outcome.data.revision),
    });
  }
  if (outcome.status === "policy_test") {
    return i18n().tr(locale, "outcome.policy_test", {
      decision: label(
        locale,
        outcome.data.decision.allowed
          ? "policy.result.allowed"
          : "policy.result.denied",
      ),
      reason: label(
        locale,
        `policy.choice.reason.${outcome.data.decision.reason}`,
      ),
    });
  }
  if (outcome.status === "traffic_policy") {
    return i18n().tr(locale, "outcome.traffic_policy_loaded", {
      revision: i18n().formatInteger(locale, outcome.data.revision),
    });
  }
  if (outcome.status === "traffic_policy_preview") {
    return i18n().tr(
      locale,
      outcome.data.revision_conflict
        ? "outcome.traffic_policy_preview_conflict"
        : "outcome.traffic_policy_previewed",
      {
        revision: i18n().formatInteger(locale, outcome.data.current_revision),
        changes: i18n().formatInteger(locale, outcome.data.diffs.length),
        objects: i18n().formatInteger(
          locale,
          outcome.data.affected_objects.length,
        ),
      },
    );
  }
  if (outcome.status === "traffic_policy_applied") {
    return i18n().tr(
      locale,
      outcome.data.no_op
        ? "outcome.traffic_policy_unchanged"
        : "outcome.traffic_policy_applied",
      {
        previous: i18n().formatInteger(locale, outcome.data.previous_revision),
        revision: i18n().formatInteger(locale, outcome.data.revision),
      },
    );
  }
  if (outcome.status === "traffic_policy_history") {
    return i18n().tr(locale, "outcome.traffic_policy_history", {
      count: i18n().formatInteger(locale, outcome.data.entries.length),
      revision: i18n().formatInteger(locale, outcome.data.current_revision),
    });
  }
  if (outcome.status === "traffic_policy_rolled_back") {
    return i18n().tr(locale, "outcome.traffic_policy_rolled_back", {
      target: i18n().formatInteger(locale, outcome.data.target_revision),
      revision: i18n().formatInteger(locale, outcome.data.revision),
    });
  }
  if (outcome.status === "traffic_policy_test") {
    const actionText = (decision: typeof outcome.data.before): string =>
      label(locale, `routing.action.${decision.action.kind}`);
    return i18n().tr(locale, "outcome.traffic_policy_test", {
      before: actionText(outcome.data.before),
      after: actionText(outcome.data.after),
      change: label(
        locale,
        outcome.data.delta.changed ? "outcome.changed" : "outcome.unchanged",
      ),
    });
  }
  if (outcome.status === "network_created") {
    return i18n().tr(locale, "outcome.network_created", {
      network: outcome.data.network_name,
      network_id: outcome.data.network_id,
      persistence: label(
        locale,
        outcome.data.config_saved
          ? "outcome.persisted"
          : "outcome.not_persisted",
      ),
      startup: label(
        locale,
        outcome.data.started ? "outcome.started" : "outcome.not_started",
      ),
      next_steps: outcome.data.next_steps
        .map((step) => label(locale, `next_step.${step}`))
        .join(label(locale, "common.list_separator")),
    });
  }
  if (outcome.status === "network_profile_preview") {
    return i18n().tr(locale, "outcome.network_profile_previewed", {
      changes: i18n().formatInteger(locale, outcome.data.diff.length),
      warnings: i18n().formatInteger(locale, outcome.data.warnings.length),
    });
  }
  if (outcome.status === "network_profile_updated") {
    return i18n().tr(locale, "outcome.network_profile_updated", {
      previous: i18n().formatInteger(locale, outcome.data.previous_revision),
      revision: i18n().formatInteger(locale, outcome.data.revision),
      warnings: i18n().formatInteger(locale, outcome.data.warnings.length),
    });
  }
  if (outcome.status === "network_join_preview") {
    return i18n().tr(locale, "outcome.network_join_previewed", {
      network: outcome.data.network_name,
      members: i18n().formatInteger(locale, outcome.data.member_count),
    });
  }
  if (outcome.status === "network_members") {
    return i18n().tr(locale, "outcome.network_members_loaded", {
      count: i18n().formatInteger(locale, outcome.data.members.length),
      presence: i18n().formatInteger(
        locale,
        outcome.data.members.filter(
          (member) => member.presence.state === "online",
        ).length,
      ),
    });
  }
  if (outcome.status === "member_removal_preview") {
    return i18n().tr(locale, "outcome.member_removal_previewed", {
      member: outcome.data.display_name ?? outcome.data.target_node_id,
      state: label(
        locale,
        `member_directory.lifecycle_state.${outcome.data.lifecycle_state}`,
      ),
    });
  }
  if (outcome.status === "member_lifecycle_changed") {
    return i18n().tr(locale, "outcome.member_lifecycle_changed", {
      action: label(locale, `choice.member_lifecycle.${outcome.data.action}`),
      member: outcome.data.target_node_id,
      revision: i18n().formatInteger(locale, outcome.data.revision),
    });
  }
  if (outcome.status === "member_lifecycle_batch") {
    const counts = { success: 0, skipped: 0, failed: 0 };
    for (const { outcome: item } of outcome.data.items) {
      counts[item.status === "changed" ? "success" : item.status]++;
    }
    return i18n().tr(locale, "topology.batch.result.summary", {
      success: String(counts.success), skipped: String(counts.skipped), failed: String(counts.failed),
    });
  }
  if (outcome.status === "network_joined") {
    return i18n().tr(locale, "outcome.network_joined", {
      network: outcome.data.membership.network_name,
      state: label(
        locale,
        outcome.data.idempotent
          ? "outcome.membership_unchanged"
          : "outcome.membership_created",
      ),
    });
  }
  if (outcome.status === "network_left") {
    return i18n().tr(locale, "outcome.network_left", {
      network: outcome.data.network_name,
    });
  }
  if (outcome.status === "blacklist") {
    return i18n().tr(locale, "outcome.blacklist", {
      nodes: i18n().formatInteger(locale, outcome.data.clients.length),
      change: label(
        locale,
        outcome.data.changed ? "outcome.changed" : "outcome.unchanged",
      ),
    });
  }
  if (outcome.status === "identity_rotated") {
    return i18n().tr(locale, "outcome.identity_rotated", {
      old_node_id: outcome.data.old_node_id,
      new_node_id: outcome.data.new_node_id,
      old_fingerprint: outcome.data.old_fingerprint,
      new_fingerprint: outcome.data.new_fingerprint,
      networks: i18n().formatInteger(
        locale,
        outcome.data.affected_configured_network_count,
      ),
      sessions: label(
        locale,
        outcome.data.owner_sessions_invalidated
          ? "identity.rotation.sessions_invalidated"
          : "identity.rotation.sessions_preserved",
      ),
    });
  }
  return label(locale, "outcome.completed");
}

export function allActions(manifest: NodeUiManifest): NodeUiAction[] {
  return manifest.pages.flatMap((page: NodeUiPage) => page.actions);
}
