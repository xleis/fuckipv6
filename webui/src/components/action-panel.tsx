import * as Dialog from "@radix-ui/react-dialog";
import {
  AlertTriangle,
  Ban,
  Check,
  ChevronRight,
  Copy,
  KeyRound,
  Link2,
  ListChecks,
  MoreHorizontal,
  Network,
  Play,
  Plus,
  Power,
  Radio,
  RefreshCw,
  RotateCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Stethoscope,
  Trash2,
  UserPlus,
  Users,
  X,
} from "lucide-react";
import {
  useEffect,
  useEffectEvent,
  useId,
  useRef,
  useState,
  type FormEvent,
  type JSX,
} from "react";
import { CAPABILITY_KIND_VALUES } from "../../../contracts/typescript/node-contract-v1";
import type {
  CoordinatorCandidate,
  ExitContributionMode,
  ExitContributionObligation,
  InvitationPreview,
  InvitationState,
  InvitationStatusView,
  IssuedInvitation,
  JoinRequest,
  JoinRequestReviewAction,
  MemberLifecycleChange,
  NetworkMemberDirectory,
  NetworkProfileApplyResult,
  NetworkProfilePreview,
  NetworkProfileProjections,
  NetworkPublicProfileDocument,
  NodeCommandOutcome,
  NodeJoinRequestReviewAck,
  NodeNetworkJoinPreview,
  NodeOperationSnapshot,
  NodeSnapshot,
  NodeUiAction,
  NodeUiActionGroup,
  NodeUiField,
  NodeJoinRequestListResult,
  AdminRecoveryStatusView,
} from "../../../contracts/typescript/node-contract-v1";
import {
  actionRequiresCoordinatorGovernance,
  blockReasonText,
  coordinatorGovernanceFreezeReason,
  coordinatorGovernanceFreezeReasonForAction,
  executionBlockReason,
  i18n,
  initialActionValues,
  invitationNetworkOptions,
  isInvitationLinkInput,
  label,
  operationStateIsTerminal,
  outcomeSummary,
  parseInvitationLink,
  validateActionValues,
  type ActionValues,
} from "../contract/invariants";
import { MemberDirectoryCard } from "../member-directory";
import { resolveNetworkMembershipId } from "../members";
import { tr } from "../i18n";
import { pageStateDefinition, type PageStateKind } from "../state-matrix";

import { knownNetworkNames, networkActionTarget, networkContext, type NetworkContext } from "../network-workspace";
import { AdvancedFields, numericOptions, PresetNumber, ReasonSelect, ValueChecks, ValueSelect, type FormOption } from "./form-options";

type ActionPanelProps = {
  actions: NodeUiAction[];
  actionGroups: NodeUiActionGroup[];
  pageId?: string;
  showToolbar?: boolean;
  snapshot: NodeSnapshot;
  networkTarget?: NetworkContext | null;
  selectedNetwork: string;
  locale: Locale;
  isActionPending?(action: NodeUiAction, values?: ActionValues): boolean;
  interactionBlocked: PageStateKind | null;
  requestedAction: {
    requestId?: number;
    actionId: string;
    values?: ActionValues;
  } | null;
  operation: NodeOperationSnapshot | null;
  onRetryOperation?: (operationId: string) => Promise<void>;
  onRequestedActionOpened(): void;
  onCancel(operationId: string): Promise<void>;
  onSubmit(
    action: NodeUiAction,
    values: ActionValues,
    onOperation: (operation: NodeOperationSnapshot) => void,
  ): Promise<ActionSubmission>;
};

export type ActionSubmission = {
  outcome?: NodeCommandOutcome;
  operation?: NodeOperationSnapshot;
};

const PRIMARY_ACTION_CANDIDATES: Record<string, string[]> = {
  networks: ["create_network"],
  network_discovery: ["join_network"],
  peers: ["probe_peer"],
  topology: ["probe_peer"],
  network_exit: ["set_exit_node_role"],
  network_relay: ["set_relay_role"],
  network_coordinator: ["get_coordinator_candidates"],
  node_runtime: ["restart_node", "stop_node", "start_node"],
  routing: ["update_routing"],
  exit_node: ["set_local_exit_capability", "set_exit_node_role"],
  relay: ["set_relay_role"],
  identity: ["set_node_display_name"],
};

const QUICK_ACTION_IDS: Record<string, string[]> = {
  network_discovery: ["refresh_discovery_index"],
  peers: ["get_blacklist"],
  node_runtime: ["refresh_snapshot", "get_node_diagnostics"],
  routing: ["get_traffic_policy"],
  exit_node: [],
  relay: [],
  identity: [],
  settings: [],
};

const ACTION_ICON_IDS = {
  refresh_snapshot: RefreshCw,
  refresh_discovery_index: RefreshCw,
  retry_discovery_index: RefreshCw,
  get_node_diagnostics: Stethoscope,
  start_node: Play,
  stop_node: Square,
  restart_node: RotateCw,
  start_networks: Play,
  stop_networks: Square,
  restart_networks: RotateCw,
  cleanup_node_residuals: Trash2,
  create_network: Plus,
  list_network_members: Users,
  list_invitations: UserPlus,
  get_blacklist: Ban,
  get_traffic_policy: ListChecks,
  probe_peer: Radio,
  set_local_exit_capability: Power,
  set_exit_node_role: Network,
  set_relay_role: Radio,
  set_node_display_name: KeyRound,
  add_member: UserPlus,
  remove_member: Trash2,
  rotate_node_identity: RotateCw,
  update_routing: SlidersHorizontal,
} as const;

function inferCommandPageId(actions: NodeUiAction[]): string {
  const ids = new Set(actions.map((action) => action.id));
  if (ids.has("create_network")) return "networks";
  if (ids.has("probe_peer")) return "peers";
  if (
    ids.has("refresh_snapshot") ||
    ids.has("start_node") ||
    ids.has("restart_node")
  ) {
    return "node_runtime";
  }
  if (ids.has("update_routing")) return "routing";
  if (ids.has("set_local_exit_capability") || ids.has("set_exit_node_role")) {
    return "exit_node";
  }
  if (ids.has("set_relay_role")) return "relay";
  if (ids.has("set_node_display_name")) return "identity";
  return "";
}

function commandPrimaryAction(
  pageId: string,
  actions: NodeUiAction[],
  snapshot: NodeSnapshot,
): NodeUiAction | undefined {
  const candidates = PRIMARY_ACTION_CANDIDATES[pageId] ?? [];
  if (pageId === "node_runtime") {
    const ordered =
      snapshot.lifecycle.phase === "running"
        ? ["restart_node", "stop_node"]
        : snapshot.lifecycle.phase === "stopped" ||
            snapshot.lifecycle.phase === "failed"
          ? ["start_node"]
          : [];
    for (const id of ordered) {
      const action = actions.find((candidate) => candidate.id === id);
      if (action) return action;
    }
  }
  for (const id of candidates) {
    const action = actions.find((candidate) => candidate.id === id);
    if (action) return action;
  }
  return undefined;
}

function commandActionIcon(actionId: string): JSX.Element {
  const Icon =
    ACTION_ICON_IDS[actionId as keyof typeof ACTION_ICON_IDS] ??
    (actionId.includes("invitation")
      ? Link2
      : actionId.includes("ban")
        ? ShieldCheck
        : SlidersHorizontal);
  return <Icon size={15} aria-hidden="true" />;
}

const actionNumberPresets: Record<string, readonly number[]> = {
  timeout_ms: [500, 1000, 1500, 3000, 5000, 10000],
  signaling_port: [6666, 16666, 29666, 39666],
  relay_port: [6667, 16667, 29667, 39667],
  cpu_cores: [1, 2, 4, 8, 16, 32],
  memory_bytes: [64, 128, 256, 512, 1024].map((mb) => mb * 1024 * 1024),
  max_connections: [25, 50, 100, 250, 500, 1000],
  validity_ms: [60000, 300000, 900000, 3600000, 86400000],
};
const selectInputs = new Set([
  "network_mode",
  "network_selection",
  "role",
  "routing_mode",
  "visibility",
  "join_mode",
  "exit_contribution_mode",
  "exit_contribution_scope",
  "join_request_review_action",
  "member_lifecycle_action",
  "coordinator_willingness",
]);

function selectOptions(
  field: NodeUiField,
  snapshot: NodeSnapshot,
  locale: Locale,
): Array<{ value: string; text: string }> {
  if (field.input === "visibility") {
    return ["public", "unlisted", "private"].map((value) => ({
      value,
      text: label(locale, `choice.visibility.${value}`),
    }));
  }
  if (field.input === "join_mode") {
    return ["open", "approval_required", "invite_only"].map((value) => ({
      value,
      text: label(locale, `choice.join_mode.${value}`),
    }));
  }
  if (field.input === "exit_contribution_mode") {
    return [
      "disabled",
      "autonomous",
      "required_on_join",
      "approval_required",
    ].map((value) => ({
      value,
      text: label(locale, `choice.exit_contribution_mode.${value}`),
    }));
  }
  if (field.input === "exit_contribution_scope") {
    return ["not_applicable", "joining_members", "all_members"].map((value) => ({
      value,
      text: label(locale, `choice.exit_contribution_scope.${value}`),
    }));
  }
  if (field.input === "join_request_review_action") {
    return ["approve", "reject", "request_information"].map((value) => ({
      value,
      text: label(locale, `choice.join_request_review.${value}`),
    }));
  }
  if (field.input === "network_mode") {
    return ["dual_stack", "ipv4_only", "ipv6_only"].map((value) => ({
      value,
      text: label(locale, `choice.network_mode.${value}`),
    }));
  }
  if (field.input === "member_lifecycle_action") {
    return [
      "invite",
      "approve",
      "reject",
      "suspend",
      "resume",
      "exit",
      "remove",
      "undo_remove",
    ].map((value) => ({
      value,
      text: label(locale, `choice.member_lifecycle.${value}`),
    }));
  }
  if (field.input === "role") {
    if (field.label_key === "field.membership_role") {
      return ["owner", "administrator", "member"].map((value) => ({
        value,
        text: label(locale, `join_request.role.${value}`),
      }));
    }
    if (field.label_key === "field.invitation_role") {
      return ["member", "administrator"].map((value) => ({
        value,
        text: label(locale, `join_request.role.${value}`),
      }));
    }
    return ["member", "discovery", "relay", "exit_node"].map((value) => ({
      value,
      text: label(locale, `choice.role.${value}`),
    }));
  }
  if (field.input === "routing_mode") {
    return ["mesh_only", "bypass_mainland", "global_proxy"].map((value) => ({
      value,
      text: label(locale, `choice.routing.${value}`),
    }));
  }
  if (field.input === "coordinator_willingness") {
    return ["willing", "unwilling"].map((value) => ({
      value,
      text: label(locale, `choice.coordinator_willingness.${value}`),
    }));
  }
  return [
    { value: "default", text: label(locale, "choice.network.default") },
    { value: "all", text: label(locale, "choice.network.all") },
    { value: "none", text: label(locale, "choice.network.none") },
    ...snapshot.networks.map((network) => ({
      value: network.name,
      text: network.name,
    })),
  ];
}

function CoordinatorCandidatesField({ options, value, locale, onChange }: {
  options: FormOption[];
  value: string;
  locale: Locale;
  onChange(value: string): void;
}) {
  const id = useId();
  const candidates = (JSON.parse(value || "[]") as CoordinatorCandidate[])
    .sort((left, right) => left.priority - right.priority);
  const remaining = options.filter(({ value: nodeId }) =>
    !candidates.some(({ node_id }) => node_id === nodeId),
  );
  function save(order: CoordinatorCandidate[]): void {
    onChange(JSON.stringify(order.map(({ node_id }, priority) => ({ node_id, priority }))));
  }
  function move(index: number, offset: number): void {
    const order = [...candidates];
    [order[index], order[index + offset]] = [order[index + offset], order[index]];
    save(order);
  }
  return (
    <fieldset className="form-field">
      <legend>{label(locale, "field.coordinator_candidates_json")}</legend>
      {candidates.length > 0 ? (
        <ol>
          {candidates.map(({ node_id }, index) => {
            const name = options.find(({ value }) => value === node_id)?.text ?? node_id;
            return (
              <li key={node_id}>
                {name}{" "}
                <button type="button" disabled={index === 0}
                  aria-label={tr(locale, "coordinator.form.move_up", { name })}
                  onClick={() => move(index, -1)}>↑</button>{" "}
                <button type="button" disabled={index === candidates.length - 1}
                  aria-label={tr(locale, "coordinator.form.move_down", { name })}
                  onClick={() => move(index, 1)}>↓</button>{" "}
                <button type="button" aria-label={tr(locale, "coordinator.form.remove", { name })}
                  onClick={() => save(candidates.filter((entry) => entry.node_id !== node_id))}>×</button>
              </li>
            );
          })}
        </ol>
      ) : null}
      <label htmlFor={id}>{label(locale, "coordinator.form.add")}</label>
      <ValueSelect id={id} value="" disabled={remaining.length === 0 || candidates.length >= 32}
        options={[{ value: "", text: label(locale, "form.choose") }, ...remaining]}
        onChange={(node_id) => {
          if (node_id) save([...candidates, { node_id, priority: candidates.length }]);
        }} />
    </fieldset>
  );
}

function RecoveryRequestFile({ fieldLabel, locale, onChange }: {
  fieldLabel: string;
  locale: Locale;
  onChange(value: string): void;
}) {
  const id = useId();
  const [failure, setFailure] = useState("");
  const currentFile = useRef<File | undefined>(undefined);
  return (
    <label className="form-field" htmlFor={id}>
      <span id={`${id}-label`}>{fieldLabel}</span>
      <input id={id} type="file" accept=".json,application/json"
        aria-labelledby={`${id}-label`}
        aria-describedby={`${id}-help`}
        onChange={async (event) => {
          const file = event.currentTarget.files?.[0];
          currentFile.current = file;
          setFailure("");
          onChange("");
          if (!file) return;
          try {
            const contents = await file.text();
            if (currentFile.current === file) onChange(contents);
          } catch {
            if (currentFile.current === file) setFailure(label(locale, "admin_recovery.file_read_failed"));
          }
        }} />
      <small className="field-help" id={`${id}-help`}>{label(locale, "admin_recovery.request_json_help")}</small>
      {failure ? <small role="alert">{failure}</small> : null}
    </label>
  );
}

function FieldControl({
  field,
  locale,
  snapshot,
  options,
  value,
  onChange,
}: {
  field: NodeUiField;
  locale: Locale;
  snapshot: NodeSnapshot;
  options?: FormOption[];
  value: string | boolean;
  onChange(value: string | boolean): void;
}) {
  const id = useId();
  const fieldLabel = label(locale, field.label_key);
  const stringValue = String(value);
  if (field.input === "boolean") {
    return (
      <label className="check-field" htmlFor={id}>
        <input
          id={id}
          type="checkbox"
          checked={Boolean(value)}
          onChange={(event) => onChange(event.target.checked)}
        />
        <span>{fieldLabel}</span>
      </label>
    );
  }
  if (field.input === "capability_declarations") {
    return <ValueChecks name={fieldLabel}
      selected={stringValue.split(",").map((item) => item.trim()).filter(Boolean)}
      options={CAPABILITY_KIND_VALUES.map((kind) => ({ value: kind, text: label(locale, `capability.${kind}`) }))}
      onChange={(selected) => onChange(selected.join(","))} />;
  }
  if (options || selectInputs.has(field.input)) {
    const customText = ["peer_target", "icon", "language"].includes(field.input);
    if (customText) {
      const customLabel = label(locale, "form.custom_text");
      return (
        <div className="form-field">
          <label htmlFor={id}>{fieldLabel}</label>
          <ValueSelect id={id} value={stringValue} options={options ?? []} onChange={onChange} />
          <AdvancedFields locale={locale} title={customLabel}>
            <input aria-label={`${fieldLabel} (${customLabel})`} value={stringValue} autoComplete="off"
              onChange={(event) => onChange(event.currentTarget.value)} />
          </AdvancedFields>
        </div>
      );
    }
    return (
      <label className="form-field" htmlFor={id}>
        <span>{fieldLabel}</span>
        <ValueSelect id={id} value={stringValue} options={options ?? selectOptions(field, snapshot, locale)} onChange={onChange} />
      </label>
    );
  }
  const presets = actionNumberPresets[field.id];
  if (presets) {
    return <div className="form-field">
      <span>{fieldLabel}</span>
      <PresetNumber id={id} name={fieldLabel} locale={locale} value={stringValue}
        options={numericOptions(locale, presets)} min={1} max={field.input === "port" ? 65535 : undefined}
        onChange={onChange} />
    </div>;
  }
  if (field.input === "purpose") {
    return (
      <label className="form-field" htmlFor={id}>
        <span>{fieldLabel}</span>
        <textarea
          id={id}
          value={String(value)}
          required={field.required}
          rows={3}
          maxLength={512}
          placeholder={label(locale, "placeholder.network_purpose")}
          onChange={(event) => onChange(event.target.value)}
        />
      </label>
    );
  }
  if (field.input === "admin_recovery_request_json") {
    return <RecoveryRequestFile fieldLabel={fieldLabel} locale={locale} onChange={onChange} />;
  }
  if (field.input === "admin_recovery_reason") {
    const reason = String(value);
    const helpId = `${id}-help`;
    return (
      <label className="form-field" htmlFor={id}>
        <span>{fieldLabel}</span>
        <input
          id={id}
          type="text"
          value={reason}
          required={field.required}
          maxLength={512}
          aria-describedby={helpId}
          placeholder={label(locale, "placeholder.admin_recovery_reason")}
          autoComplete="off"
          onChange={(event) => onChange(event.target.value)}
        />
        <small
          className="field-help"
          id={helpId}
          data-character-count={[...reason].length}
        >
          {tr(locale, "admin_recovery.reason_counter", {
            count: [...reason].length,
            max: 512,
          })}
        </small>
      </label>
    );
  }
  if (field.input === "join_request_reason") {
    return <ReasonSelect name={fieldLabel} locale={locale} kind="join" value={stringValue} required={field.required} onChange={onChange} />;
  }
  if (field.input === "member_lifecycle_reason" || field.input === "join_request_note") {
    return <ReasonSelect name={fieldLabel} locale={locale} kind={field.input === "join_request_note" ? "review" : "membership"}
      value={stringValue} required={field.required} onChange={onChange} />;
  }
  return (
    <label className="form-field" htmlFor={id}>
      <span>{fieldLabel}</span>
      <input
        id={id}
        type={
          field.input === "discovery_index_url" ? "url" : "text"
        }
        value={String(value)}
        required={field.required}
        placeholder={
          field.input === "fingerprint"
            ? label(locale, "placeholder.fingerprint")
            : field.input === "admin_recovery_request_id"
              ? label(locale, "placeholder.admin_recovery_request_id")
            : undefined
        }
        autoComplete="off"
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}

function operationFailureSummary(
  operation: NodeOperationSnapshot,
  locale: Locale,
): string {
  const error = operation.error;
  if (!error) return label(locale, "common.operation_failed_generic");
  const message = tr(locale, error.message_key, error.params ?? {});
  return message === error.message_key
    ? label(locale, "common.operation_failed_generic")
    : message;
}

function actionFailureMessage(error: unknown, locale: Locale): string {
  const cancelledMessage = label(locale, "owner_auth.reauth.cancelled");
  return error instanceof Error && error.message === cancelledMessage
    ? cancelledMessage
    : label(locale, "common.operation_failed_generic");
}

type NetworkProfileOutcome = Extract<
  NodeCommandOutcome,
  { status: "network_profile_preview" | "network_profile_updated" }
>;

function profileList(
  values: string[],
  locale: Locale,
  className = "profile-chip-list",
) {
  if (values.length === 0)
    return (
      <span className="profile-empty-value">
        {label(locale, "common.none")}
      </span>
    );
  return (
    <span className={className}>
      {values.map((value) => (
        <code key={value}>{value}</code>
      ))}
    </span>
  );
}

function ProfileDocumentCard({
  title,
  document,
  locale,
  signatureValid,
  memberCount,
  administratorCount,
  policyRevision,
}: {
  title: string;
  document: NetworkPublicProfileDocument;
  locale: Locale;
  signatureValid?: boolean;
  memberCount?: number;
  administratorCount?: number;
  policyRevision?: number;
}) {
  return (
    <section className="profile-projection-card">
      <div className="profile-projection-heading">
        <span>{title}</span>
        <strong>{document.name}</strong>
      </div>
      <dl className="profile-definition-list">
        <div>
          <dt>{label(locale, "field.purpose")}</dt>
          <dd>{document.purpose}</dd>
        </div>
        <div>
          <dt>{label(locale, "field.icon")}</dt>
          <dd>
            <code>{document.icon}</code>
          </dd>
        </div>
        <div>
          <dt>{label(locale, "field.language")}</dt>
          <dd>
            <code>{document.language}</code>
          </dd>
        </div>
        <div>
          <dt>{label(locale, "field.region")}</dt>
          <dd>
            <code>{document.region}</code>
          </dd>
        </div>
        <div>
          <dt>{label(locale, "field.tags")}</dt>
          <dd>{profileList(document.tags, locale)}</dd>
        </div>
        <div>
          <dt>{label(locale, "field.capability_declarations")}</dt>
          <dd>{profileList(document.capability_declarations, locale)}</dd>
        </div>
        <div>
          <dt>{label(locale, "field.visibility")}</dt>
          <dd>{label(locale, `choice.visibility.${document.visibility}`)}</dd>
        </div>
        <div>
          <dt>{label(locale, "field.join_mode")}</dt>
          <dd>{label(locale, `choice.join_mode.${document.join_mode}`)}</dd>
        </div>
      </dl>
      <div className="profile-signature-meta">
        <span>
          {tr(locale, "profile.revision", {
            revision: i18n().formatInteger(locale, document.revision),
          })}
        </span>
        <span>
          {tr(locale, "profile.schema_version", {
            version: i18n().formatInteger(locale, document.schema_version),
          })}
        </span>
        <span>
          {tr(locale, "profile.expires_at", {
            time: i18n().formatTimestamp(locale, document.expires_at_unix_ms),
          })}
        </span>
        {signatureValid ? (
          <span>{label(locale, "profile.signature_valid")}</span>
        ) : null}
        {memberCount !== undefined ? (
          <span>
            {tr(locale, "profile.member_count", {
              count: i18n().formatInteger(locale, memberCount),
            })}
          </span>
        ) : null}
        {administratorCount !== undefined ? (
          <span>
            {tr(locale, "profile.admin_count", {
              count: i18n().formatInteger(locale, administratorCount),
            })}
          </span>
        ) : null}
        {policyRevision !== undefined ? (
          <span>
            {tr(locale, "profile.policy_revision", {
              revision: i18n().formatInteger(locale, policyRevision),
            })}
          </span>
        ) : null}
      </div>
    </section>
  );
}

function ProfileProjectionGrid({
  projections,
  locale,
  signedProfile,
}: {
  projections: NetworkProfileProjections;
  locale: Locale;
  signedProfile: boolean;
}) {
  return (
    <div className="profile-projection-grid">
      <ProfileDocumentCard
        title={label(locale, "profile.public_card")}
        document={projections.public_card.candidate}
        locale={locale}
        signatureValid={signedProfile}
      />
      <ProfileDocumentCard
        title={label(locale, "profile.member_view")}
        document={projections.member_view.profile}
        locale={locale}
        signatureValid={signedProfile}
        memberCount={projections.member_view.member_count}
        administratorCount={projections.member_view.administrator_count}
      />
      <ProfileDocumentCard
        title={label(locale, "profile.admin_view")}
        document={projections.administrator_view.profile}
        locale={locale}
        signatureValid={signedProfile}
        memberCount={projections.administrator_view.member_count}
        administratorCount={projections.administrator_view.administrator_count}
        policyRevision={projections.administrator_view.policy_revision}
      />
      <section className="profile-projection-card">
        <div className="profile-projection-heading">
          <span>{label(locale, "profile.local_secret")}</span>
          <strong>{projections.local_secret.storage}</strong>
        </div>
        <div className="profile-secret-flags">
          <span>
            {label(
              locale,
              projections.local_secret.identity_present
                ? "profile.identity_present"
                : "profile.identity_absent",
            )}
          </span>
          <span>
            {label(
              locale,
              projections.local_secret.secret_material_included
                ? "profile.secret_included"
                : "profile.secret_not_included",
            )}
          </span>
        </div>
        <code className="profile-fingerprint">
          {projections.local_secret.public_key_fingerprint}
        </code>
      </section>
    </div>
  );
}

function ProfileWarnings({
  outcome,
  locale,
}: {
  outcome: NetworkProfileOutcome;
  locale: Locale;
}) {
  const warnings = outcome.data.warnings;
  return (
    <section className="profile-result-section">
      <h4>{label(locale, "profile.warnings")}</h4>
      {warnings.length === 0 ? (
        <p className="profile-muted">{label(locale, "profile.no_warnings")}</p>
      ) : (
        <ul className="profile-warning-list">
          {warnings.map((warning, index) => (
            <li key={`${warning.code}:${warning.capability ?? ""}:${index}`}>
              <AlertTriangle size={14} />
              <div>
                <strong>
                  {label(locale, `warning.network_profile.${warning.code}`)}
                </strong>
                <span>{warning.message}</span>
                {warning.capability ? <code>{warning.capability}</code> : null}
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function NetworkProfileResultCard({
  outcome,
  locale,
}: {
  outcome: NetworkProfileOutcome;
  locale: Locale;
}) {
  const previewData: NetworkProfilePreview | null =
    outcome.status === "network_profile_preview" ? outcome.data : null;
  const updateData: NetworkProfileApplyResult | null =
    outcome.status === "network_profile_updated" ? outcome.data : null;
  const data = previewData ?? updateData;
  if (!data) return null;
  return (
    <section
      className="network-profile-result"
      data-testid="network-profile-result"
      aria-live="polite"
    >
      <div className="network-profile-result-heading">
        <div>
          <span>
            {label(
              locale,
              previewData ? "profile.preview_title" : "profile.updated_title",
            )}
          </span>
          <strong>{data.network_name}</strong>
        </div>
        <Check size={16} />
      </div>

      {previewData ? (
        <div className="profile-result-status">
          <span>
            {tr(locale, "profile.revision", {
              revision: i18n().formatInteger(
                locale,
                previewData.current_revision,
              ),
            })}
          </span>
          <span>
            {tr(locale, "profile.revision", {
              revision: i18n().formatInteger(
                locale,
                previewData.candidate_revision,
              ),
            })}
          </span>
          <span>
            {label(
              locale,
              previewData.can_apply
                ? "profile.can_apply"
                : "profile.cannot_apply",
            )}
          </span>
        </div>
      ) : updateData ? (
        <div className="profile-result-status">
          <span>
            {tr(locale, "profile.revision", {
              revision: i18n().formatInteger(
                locale,
                updateData.previous_revision,
              ),
            })}
          </span>
          <span>
            {tr(locale, "profile.revision", {
              revision: i18n().formatInteger(locale, updateData.revision),
            })}
          </span>
          <span>
            {tr(locale, "profile.audit", {
              action: updateData.audit_action,
            })}
          </span>
        </div>
      ) : null}

      {previewData?.conflict ? (
        <div className="inline-notice warning">
          <ShieldAlert size={15} />
          <span>
            {tr(locale, "profile.conflict", {
              current: i18n().formatInteger(
                locale,
                previewData.current_revision,
              ),
              expected: i18n().formatInteger(
                locale,
                previewData.expected_revision,
              ),
            })}
          </span>
        </div>
      ) : null}

      <ProfileProjectionGrid
        projections={data.projections}
        locale={locale}
        signedProfile={
          updateData !== null ||
          Boolean(data.projections.public_card.currently_published)
        }
      />

      <section className="profile-withheld">
        <AlertTriangle size={14} />
        <div>
          <strong>{label(locale, "profile.withheld")}</strong>
          {profileList(
            data.projections.public_card.withheld_categories,
            locale,
          )}
        </div>
      </section>

      {previewData ? (
        <section className="profile-result-section">
          <h4>{label(locale, "profile.diff")}</h4>
          {previewData.diff.length === 0 ? (
            <p className="profile-muted">
              {label(locale, "profile.no_changes")}
            </p>
          ) : (
            <ul className="profile-diff-list">
              {previewData.diff.map((entry) => (
                <li key={entry.path}>
                  <code>{entry.path}</code>
                  <div>
                    <span>{label(locale, "configuration.before")}</span>
                    <strong>
                      {entry.before ?? label(locale, "common.none")}
                    </strong>
                  </div>
                  <div>
                    <span>{label(locale, "configuration.after")}</span>
                    <strong>
                      {entry.after ?? label(locale, "common.none")}
                    </strong>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      ) : updateData ? (
        <section className="profile-result-section">
          <h4>{label(locale, "configuration.history.changed_paths")}</h4>
          {updateData.changed_paths.length === 0 ? (
            <p className="profile-muted">
              {label(locale, "profile.no_changes")}
            </p>
          ) : (
            <ul className="profile-path-list">
              {updateData.changed_paths.map((path) => (
                <li key={path}>
                  <code>{path}</code>
                </li>
              ))}
            </ul>
          )}
        </section>
      ) : null}

      <ProfileWarnings outcome={outcome} locale={locale} />
    </section>
  );
}

function joinPreviewValues(
  preview: NodeNetworkJoinPreview,
  exitContributionAcknowledged: boolean,
): ActionValues {
  return {
    target: "",
    network_id: preview.network_id,
    network_name: preview.network_name,
    preview_digest: preview.preview_digest,
    network_policy_revision: String(preview.network_policy_revision),
    privacy_policy_revision: String(preview.privacy_policy_revision),
    terms_hash: preview.terms_hash,
    start: true,
    ...(exitContributionAcknowledged
      ? { exit_contribution_acknowledged: "true" }
      : {}),
  };
}

function invitationPreviewValues(
  preview: InvitationPreview,
  source: ActionValues,
  exitContributionAcknowledged: boolean,
): ActionValues {
  const link = parseInvitationLink(
    String(source.invitation_link ?? source.target ?? ""),
  );
  return {
    network_id: preview.network_id,
    coordinator_url:
      link?.coordinator_url ?? String(source.coordinator_url ?? ""),
    code: link?.code ?? String(source.code ?? ""),
    invitation_id: preview.invitation_id,
    expected_invitation_revision: String(preview.invitation_revision),
    preview_digest: preview.preview_digest,
    terms_hash: preview.terms_hash,
    acknowledged_at_unix_ms: String(Date.now()),
    ...(exitContributionAcknowledged
      ? { exit_contribution_acknowledged: "true" }
      : {}),
  };
}

function invitationShareLink(
  issued: IssuedInvitation,
  coordinatorUrl: string | null | undefined,
): string | null {
  if (!coordinatorUrl) return null;
  try {
    const coordinator = new URL(coordinatorUrl);
    if (
      !["ws:", "wss:"].includes(coordinator.protocol) ||
      !coordinator.hostname ||
      coordinator.username ||
      coordinator.password
    ) {
      return null;
    }
    const link = new URL("fk://invite");
    link.searchParams.set("network_id", issued.status.invitation.network_id);
    link.searchParams.set("coordinator_url", coordinatorUrl);
    link.searchParams.set("code", issued.code);
    return link.toString();
  } catch {
    return null;
  }
}

function invitationLinkFromValues(values: ActionValues): string | null {
  if (typeof values.invitation_link === "string" && values.invitation_link.trim()) {
    return values.invitation_link.trim();
  }
  const coordinatorUrl = String(values.coordinator_url ?? "").trim();
  const networkId = String(values.network_id ?? "").trim();
  const code = String(values.code ?? "").trim();
  if (!networkId || !coordinatorUrl || !code) return null;
  try {
    const coordinator = new URL(coordinatorUrl);
    if (
      !["ws:", "wss:"].includes(coordinator.protocol) ||
      !coordinator.hostname ||
      coordinator.username ||
      coordinator.password
    ) {
      return null;
    }
    const link = new URL("fk://invite");
    link.searchParams.set("network_id", networkId);
    link.searchParams.set("coordinator_url", coordinatorUrl);
    link.searchParams.set("code", code);
    return link.toString();
  } catch {
    return null;
  }
}

function invitationStateKey(state: InvitationState): string {
  return `invitations.state.${state}`;
}

function invitationRoleLabel(
  role: InvitationStatusView["invitation"]["role"],
  locale: Locale,
): string {
  return label(locale, `join_request.role.${role}`);
}

function capabilityList(
  capabilities: InvitationStatusView["invitation"]["capabilities"],
  locale: Locale,
): string {
  return joinList(
    (capabilities ?? []).map((capability) =>
      label(locale, `capability.${capability}`),
    ),
    locale,
  );
}

function invitationOutcomeSummary(
  outcome: NodeCommandOutcome,
  locale: Locale,
): string | null {
  switch (outcome.status) {
    case "invitation_created":
      return label(locale, "invitations.created_notice");
    case "invitations":
      return tr(locale, "invitations.loaded_notice", {
        count: i18n().formatInteger(locale, outcome.data.length),
      });
    case "invitation_status":
      return label(locale, "invitations.status_notice");
    case "invitation_revoked":
      return label(locale, "invitations.revoked_notice");
    case "invitation_preview":
      return label(locale, "invitations.preview_notice");
    case "invitation_redeemed":
      return tr(locale, "invitations.redeemed_notice", {
        role: invitationRoleLabel(outcome.data.role, locale),
      });
    default:
      return null;
  }
}

function InvitationCodeCard({
  issued,
  invitationLink,
  locale,
}: {
  issued: IssuedInvitation;
  invitationLink: string | null;
  locale: Locale;
}) {
  const [copyNotice, setCopyNotice] = useState("");
  const { invitation, remaining_uses } = issued.status;
  async function copyLink(): Promise<void> {
    if (!invitationLink) return;
    try {
      await navigator.clipboard.writeText(invitationLink);
      setCopyNotice(label(locale, "invitations.link_copied"));
    } catch {
      setCopyNotice(label(locale, "invitations.link_copy_failed"));
    }
  }
  return (
    <section
      className="network-profile-result invitation-code-result"
      data-testid="invitation-created"
      aria-live="polite"
    >
      <div className="network-profile-result-heading">
        <div>
          <span>{label(locale, "invitations.issued_title")}</span>
          <strong>
            {label(locale, invitationStateKey(issued.status.state))}
          </strong>
        </div>
        <Check size={16} />
      </div>
      {invitationLink ? (
        <label className="form-field invitation-link-field">
          <span className="sr-only">{label(locale, "invitations.link")}</span>
          <input
            type="text"
            value={invitationLink}
            readOnly
            data-testid="invitation-link"
            aria-label={label(locale, "invitations.link")}
          />
        </label>
      ) : (
        <p className="form-error" role="alert">
          {label(locale, "invitations.share_link_unavailable")}
        </p>
      )}
      <button
        className="secondary-button"
        type="button"
        disabled={!invitationLink}
        onClick={() => void copyLink()}
      >
        <Copy size={14} />
        {label(locale, "invitations.copy_link")}
      </button>
      {copyNotice ? (
        <p className="profile-muted" role="status">
          {copyNotice}
        </p>
      ) : null}
      <InvitationMetadata
        invitation={invitation}
        remainingUses={remaining_uses}
        locale={locale}
      />
    </section>
  );
}

function InvitationMetadata({
  invitation,
  remainingUses,
  locale,
}: {
  invitation: InvitationStatusView["invitation"];
  remainingUses: number;
  locale: Locale;
}) {
  return (
    <dl className="profile-definition-list invitation-metadata">
      <div>
        <dt>{label(locale, "invitations.role")}</dt>
        <dd>{invitationRoleLabel(invitation.role, locale)}</dd>
      </div>
      <div>
        <dt>{label(locale, "invitations.capabilities")}</dt>
        <dd>{capabilityList(invitation.capabilities, locale)}</dd>
      </div>
      <div>
        <dt>{label(locale, "invitations.used")}</dt>
        <dd>
          {invitation.max_uses === 0
            ? i18n().formatInteger(locale, invitation.used_count)
            : tr(locale, "invitations.used_count", {
                used: i18n().formatInteger(locale, invitation.used_count),
                max: i18n().formatInteger(locale, invitation.max_uses),
              })}
        </dd>
      </div>
      <div>
        <dt>{label(locale, "invitations.remaining_uses")}</dt>
        <dd>{invitation.max_uses === 0
          ? label(locale, "invitations.unlimited_uses")
          : i18n().formatInteger(locale, remainingUses)}</dd>
      </div>
      <div>
        <dt>{label(locale, "invitations.expires_at")}</dt>
        <dd>{invitationExpiry(locale, invitation.expires_at_unix_ms)}</dd>
      </div>
    </dl>
  );
}

function invitationExpiry(locale: Locale, expiry: number): string {
  return expiry === 0
    ? label(locale, "invitations.no_expiry")
    : i18n().formatTimestamp(locale, expiry);
}

function InvitationStatusCard({
  status,
  locale,
  refreshedAtUnixMs,
}: {
  status: InvitationStatusView;
  locale: Locale;
  refreshedAtUnixMs?: number;
}) {
  return (
    <section
      className="network-profile-result"
      data-testid="invitation-status"
      aria-live="polite"
    >
      <div className="network-profile-result-heading">
        <div>
          <span>{label(locale, "invitations.status_title")}</span>
          <strong>{label(locale, invitationStateKey(status.state))}</strong>
        </div>
        {status.state === "active" ? (
          <Check size={16} />
        ) : (
          <ShieldAlert size={16} />
        )}
      </div>
      <InvitationMetadata
        invitation={status.invitation}
        remainingUses={status.remaining_uses}
        locale={locale}
      />
      {refreshedAtUnixMs ? (
        <p className="profile-muted">
          {tr(locale, "invitations.refreshed_at", {
            time: i18n().formatTimestamp(locale, refreshedAtUnixMs),
          })}
        </p>
      ) : null}
      <p className="profile-muted">
        {label(locale, "invitations.privacy_boundary")}
      </p>
    </section>
  );
}

function joinList(
  values: string[],
  locale: Locale,
  emptyKey = "common.none",
): string {
  return values.length > 0
    ? values.join(label(locale, "common.list_separator"))
    : label(locale, emptyKey);
}

function normalizeExitContributionMode(
  mode: ExitContributionMode | null | undefined,
  obligation: ExitContributionObligation | null | undefined,
): ExitContributionMode {
  return mode ?? (obligation === "required" ? "required_on_join" : "disabled");
}

function exitContributionModeLabelKey(mode: ExitContributionMode): string {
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

function joinRequestExitLabelKey(mode: ExitContributionMode): string {
  switch (mode) {
    case "autonomous":
      return "join_requests.exit.autonomous";
    case "required_on_join":
      return "join_requests.exit.required";
    case "approval_required":
      return "join_requests.exit.approval_required";
    case "disabled":
      return "join_requests.exit.not_required";
  }
}

function invitationExitLabelKey(mode: ExitContributionMode): string {
  switch (mode) {
    case "autonomous":
      return "invitations.terms.exit_autonomous";
    case "required_on_join":
      return "invitations.terms.exit_required";
    case "approval_required":
      return "invitations.terms.exit_approval_required";
    case "disabled":
      return "invitations.terms.exit_not_required";
  }
}

function ExitContributionDisclosure({
  locale,
  mode,
  scope,
  purposeKey = "join.exit.disclosure.purpose",
  bandwidthKey = "join.exit.disclosure.bandwidth",
  trafficKey = "join.exit.disclosure.traffic",
  loggingKey = "join.exit.disclosure.logging",
  operationalImpactKey = "join.exit.disclosure.operational_impact",
  disableKey = "join.exit.disclosure.disable",
  localSupported,
  localEnabled,
  canJoinWithoutLocalExit,
}: {
  locale: Locale;
  mode: ExitContributionMode;
  scope: NodeNetworkJoinPreview["exit_contribution_scope"];
  purposeKey?: string;
  bandwidthKey?: string;
  trafficKey?: string;
  loggingKey?: string;
  operationalImpactKey?: string;
  disableKey?: string;
  localSupported: boolean;
  localEnabled: boolean;
  canJoinWithoutLocalExit: boolean;
}) {
  const required = mode === "required_on_join";
  const contributionAvailable = mode !== "disabled";
  return (
    <section
      className={`exit-contribution-disclosure ${required ? "required" : ""}`}
      data-testid="exit-contribution-disclosure"
    >
      <h4>{label(locale, "join.exit_contribution")}</h4>
      <p>
        <strong>{label(locale, exitContributionModeLabelKey(mode))}</strong>
      </p>
      {contributionAvailable ? (
        <>
          <p>{label(locale, purposeKey)}</p>
          <p>{label(locale, bandwidthKey)}</p>
          <p>{label(locale, trafficKey)}</p>
          <p>{label(locale, loggingKey)}</p>
          <p>{label(locale, operationalImpactKey)}</p>
          <p>{label(locale, disableKey)}</p>
          {required ? <p>{label(locale, `join.exit.scope.${scope}`)}</p> : null}
        </>
      ) : null}
      <p>
        {label(
          locale,
          localSupported
            ? "join.exit.local_supported"
            : "join.exit.local_unsupported",
        )}
      </p>
      <p>
        {label(
          locale,
          localEnabled
            ? "join.exit.local_enabled"
            : "join.exit.local_not_enabled",
        )}
      </p>
      <p>
        {label(
          locale,
          canJoinWithoutLocalExit
            ? "join.exit.can_join_without_local_exit"
            : "join.exit.cannot_join_without_local_exit",
        )}
      </p>
    </section>
  );
}

function JoinPreviewCard({
  preview,
  locale,
  exitContributionChecked,
  pending,
  blockedReason,
  onExitContributionCheckedChange,
  onPreviewAgain,
  onConfirm,
}: {
  preview: NodeNetworkJoinPreview;
  locale: Locale;
  exitContributionChecked: boolean;
  pending: boolean;
  blockedReason: string;
  onExitContributionCheckedChange(checked: boolean): void;
  onPreviewAgain(): void;
  onConfirm(): void;
}) {
  const canConfirm =
    preview.can_join &&
    (!preview.join_requires_exit_consent || exitContributionChecked) &&
    !pending &&
    !blockedReason;
  return (
    <section
      className="network-profile-result join-preview-result"
      data-testid="network-join-preview"
      aria-live="polite"
    >
      <div className="network-profile-result-heading">
        <div>
          <span>{label(locale, "join.preview_title")}</span>
          <strong>{preview.network_name}</strong>
        </div>
        {preview.can_join ? <Check size={16} /> : <ShieldAlert size={16} />}
      </div>
      <div className="profile-result-status">
        <span>
          {label(
            locale,
            preview.can_join ? "join.can_join" : "join.cannot_join",
          )}
        </span>
        {preview.already_member ? (
          <span>{label(locale, "join.already_member")}</span>
        ) : null}
        <span>{label(locale, `choice.join_mode.${preview.join_mode}`)}</span>
        <span>{label(locale, `choice.visibility.${preview.visibility}`)}</span>
      </div>
      {!preview.can_join ? (
        <div className="inline-notice danger">
          <ShieldAlert size={15} />
          <span>
            {label(
              locale,
              preview.blocked_reason_key || "join.error.unavailable",
            )}
          </span>
        </div>
      ) : null}
      {blockedReason ? (
        <div className="inline-notice warning">
          <ShieldAlert size={15} />
          <span>{blockedReason}</span>
        </div>
      ) : null}
      <dl className="profile-definition-list join-preview-details">
        <div>
          <dt>{label(locale, "join.members")}</dt>
          <dd>
            {tr(locale, "join.member_count", {
              count: i18n().formatInteger(locale, preview.member_count),
              limit:
                preview.member_limit == null
                  ? label(locale, "common.unlimited")
                  : i18n().formatInteger(locale, preview.member_limit),
            })}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "join.exit_contribution")}</dt>
          <dd>
            {label(
              locale,
              exitContributionModeLabelKey(preview.exit_contribution_mode),
            )}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "join.privacy_changes")}</dt>
          <dd>{joinList(preview.privacy_changes, locale)}</dd>
        </div>
        <div>
          <dt>{label(locale, "join.capabilities")}</dt>
          <dd>
            {joinList(
              preview.capability_summary.map((capability) =>
                label(locale, `capability.${capability}`),
              ),
              locale,
            )}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "join.local_capabilities")}</dt>
          <dd>
            {joinList(
              preview.locally_contributed_capabilities.map((capability) =>
                label(locale, `capability.${capability}`),
              ),
              locale,
              "join.local_capabilities_none",
            )}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "join.contribution_policy")}</dt>
          <dd>{label(locale, preview.contribution_policy_key)}</dd>
        </div>
      </dl>
      <div className="profile-signature-meta">
        <span>
          {tr(locale, "join.issued_at", {
            time: i18n().formatTimestamp(locale, preview.issued_at_unix_ms),
          })}
        </span>
        <span>
          {tr(locale, "join.expires_at", {
            time: i18n().formatTimestamp(locale, preview.expires_at_unix_ms),
          })}
        </span>
      </div>
      <div className="inline-notice">
        <ShieldAlert size={15} />
        <span>{label(locale, "join.local_revocable")}</span>
      </div>
      <ExitContributionDisclosure
        locale={locale}
        mode={preview.exit_contribution_mode}
        scope={preview.exit_contribution_scope}
        purposeKey={preview.exit_contribution_purpose_key}
        bandwidthKey={preview.exit_contribution_bandwidth_impact_key}
        trafficKey={preview.exit_contribution_traffic_impact_key}
        loggingKey={preview.exit_contribution_logging_boundary_key}
        operationalImpactKey={preview.exit_contribution_operational_impact_key}
        disableKey={preview.exit_contribution_disable_key}
        localSupported={preview.local_exit_available}
        localEnabled={preview.local_exit_enabled}
        canJoinWithoutLocalExit={preview.can_join_without_local_exit}
      />
      {preview.join_requires_exit_consent ? (
        <label className="check-field join-terms-check">
          <input
            type="checkbox"
            checked={exitContributionChecked}
            disabled={pending || !preview.can_join}
            onChange={(event) =>
              onExitContributionCheckedChange(event.target.checked)
            }
          />
          <span>{label(locale, "join.exit.consent")}</span>
        </label>
      ) : null}
      <div className="recovery-actions">
        <button
          className="secondary-button"
          type="button"
          disabled={pending}
          onClick={onPreviewAgain}
        >
          {label(locale, "join.preview_again")}
        </button>
        <button
          className="primary-button"
          type="button"
          disabled={!canConfirm}
          onClick={onConfirm}
        >
          {pending
            ? label(locale, "common.operation_in_progress")
            : label(locale, "join.confirm")}
        </button>
      </div>
    </section>
  );
}

function InvitationListCard({
  invitations,
  loadedAtUnixMs,
  locale,
  statusAction,
  revokeAction,
  statusBlockedReason,
  revokeBlockedReason,
  isActionPending,
  onSubmit,
  onOutcome,
}: {
  invitations: InvitationStatusView[];
  loadedAtUnixMs: number;
  locale: Locale;
  statusAction?: NodeUiAction;
  revokeAction?: NodeUiAction;
  statusBlockedReason: string;
  revokeBlockedReason: string;
  isActionPending?: ActionPanelProps["isActionPending"];
  onSubmit(
    action: NodeUiAction,
    values: ActionValues,
    onOperation: (operation: NodeOperationSnapshot) => void,
  ): Promise<ActionSubmission>;
  onOutcome(outcome: NodeCommandOutcome): void;
}) {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const [revokeTarget, setRevokeTarget] = useState<InvitationStatusView | null>(
    null,
  );
  const revokeActionLabel = label(
    locale,
    revokeAction?.label_key ?? "invitations.revoke",
  );

  async function refreshInvitation(
    status: InvitationStatusView,
  ): Promise<void> {
    if (!statusAction || busy || statusBlockedReason) return;
    setBusy(true);
    setFailure("");
    try {
      const submission = await onSubmit(
        statusAction,
        {
          network_id: status.invitation.network_id,
          invitation_id: status.invitation.invitation_id,
        },
        () => {},
      );
      if (submission.outcome?.status === "rejected") {
        setFailure(outcomeSummary(submission.outcome, locale));
      } else if (submission.outcome) {
        onOutcome(submission.outcome);
      } else if (submission.operation) {
        setFailure(operationFailureSummary(submission.operation, locale));
      } else {
        setFailure(label(locale, "common.operation_failed_generic"));
      }
    } catch (error) {
      setFailure(actionFailureMessage(error, locale));
    } finally {
      setBusy(false);
    }
  }

  async function revokeInvitation(): Promise<void> {
    if (!revokeAction || !revokeTarget || busy || revokeBlockedReason) return;
    setBusy(true);
    setFailure("");
    try {
      const submission = await onSubmit(
        revokeAction,
        {
          network_id: revokeTarget.invitation.network_id,
          invitation_id: revokeTarget.invitation.invitation_id,
          expected_revision: String(revokeTarget.invitation.revision),
        },
        () => {},
      );
      if (submission.outcome?.status === "rejected") {
        setFailure(outcomeSummary(submission.outcome, locale));
      } else if (submission.outcome) {
        onOutcome(submission.outcome);
        setRevokeTarget(null);
      } else if (submission.operation) {
        setFailure(operationFailureSummary(submission.operation, locale));
      } else {
        setFailure(label(locale, "common.operation_failed_generic"));
      }
    } catch (error) {
      setFailure(actionFailureMessage(error, locale));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <section
        className="network-profile-result"
        data-testid="invitation-list"
        aria-live="polite"
      >
        <div className="network-profile-result-heading">
          <div>
            <span>{label(locale, "invitations.list_title")}</span>
            <strong>
              {tr(locale, "invitations.count", {
                count: i18n().formatInteger(locale, invitations.length),
              })}
            </strong>
          </div>
          <ShieldAlert size={16} />
        </div>
        <p className="profile-muted">
          {tr(locale, "invitations.refreshed_at", {
            time: i18n().formatTimestamp(locale, loadedAtUnixMs),
          })}
        </p>
        <p className="profile-muted">
          {label(locale, "invitations.privacy_boundary")}
        </p>
        {failure ? (
          <p className="form-error" role="alert">
            {failure}
          </p>
        ) : null}
        {statusBlockedReason || revokeBlockedReason ? (
          <div className="inline-notice warning">
            <ShieldAlert size={15} />
            <span>{statusBlockedReason || revokeBlockedReason}</span>
          </div>
        ) : null}
        {invitations.length === 0 ? (
          <p className="profile-muted" data-testid="invitation-empty">
            {label(locale, "invitations.empty")}
          </p>
        ) : (
          <ul className="profile-warning-list invitation-list">
            {invitations.map((status) => (
              <li key={status.invitation.invitation_id}>
                <ShieldAlert size={14} />
                <div>
                  <strong>
                    {label(locale, invitationStateKey(status.state))}
                  </strong>
                  <InvitationMetadata
                    invitation={status.invitation}
                    remainingUses={status.remaining_uses}
                    locale={locale}
                  />
                  <div className="invitation-row-actions">
                    <button
                      className="secondary-button"
                      type="button"
                      disabled={
                        busy || Boolean(statusBlockedReason) || !statusAction
                      }
                      onClick={() => void refreshInvitation(status)}
                    >
                      {busy && statusAction && isActionPending?.(statusAction)
                        ? label(locale, "common.operation_in_progress")
                        : label(locale, "invitations.status_refresh")}
                    </button>
                    <button
                      className="danger-button"
                      type="button"
                      disabled={
                        busy ||
                        Boolean(revokeBlockedReason) ||
                        !revokeAction ||
                        status.state !== "active"
                      }
                      onClick={() => setRevokeTarget(status)}
                    >
                      {label(locale, "invitations.revoke")}
                    </button>
                  </div>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
      <Dialog.Root
        open={revokeTarget !== null}
        onOpenChange={(open) => {
          if (!open) setRevokeTarget(null);
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content
            className="dialog-content confirm-dialog"
            data-testid="action-confirmation"
          >
            <div className="dialog-heading">
              <div className="dialog-icon danger">
                <AlertTriangle size={20} />
              </div>
              <div>
                <Dialog.Title>
                  {label(locale, "confirm.revoke_invitation.title")}
                </Dialog.Title>
                <Dialog.Description>
                  {label(locale, "confirm.revoke_invitation.consequence")}
                </Dialog.Description>
                <p className="dialog-secondary-copy">
                  {label(locale, "confirm.reauthentication_required")}
                </p>
              </div>
            </div>
            {failure ? (
              <p className="form-error" role="alert">
                {failure}
              </p>
            ) : null}
            <div className="dialog-actions">
              <Dialog.Close asChild>
                <button className="secondary-button" type="button">
                  {label(locale, "common.cancel")}
                </button>
              </Dialog.Close>
              <button
                className="danger-button"
                type="button"
                disabled={busy || Boolean(revokeBlockedReason)}
                onClick={() => void revokeInvitation()}
              >
                {busy
                  ? label(locale, "common.operation_in_progress")
                  : tr(locale, "common.confirm_action", {
                      action: revokeActionLabel,
                    })}
              </button>
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  );
}

function invitationHasExpired(expiresAt: number, now: number): boolean {
  return expiresAt !== 0 && now >= expiresAt;
}

function useInvitationExpired(expiresAt: number): boolean {
  const [checkedAt, setCheckedAt] = useState(Date.now);
  useEffect(() => {
    if (expiresAt === 0) return;
    let timer: number | undefined;
    function check() {
      window.clearTimeout(timer);
      const now = Date.now();
      setCheckedAt(now);
      if (now < expiresAt) timer = window.setTimeout(check, Math.min(expiresAt - now, 2_147_483_647));
    }
    const delay = Math.max(0, expiresAt - Date.now());
    timer = window.setTimeout(check, Math.min(delay, 2_147_483_647));
    document.addEventListener("visibilitychange", check);
    window.addEventListener("focus", check);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", check);
      window.removeEventListener("focus", check);
    };
  }, [expiresAt]);
  return invitationHasExpired(expiresAt, checkedAt);
}

function InvitationPreviewCard({
  preview,
  locale,
  exitContributionChecked,
  localExitAvailable,
  localExitEnabled,
  pending,
  blockedReason,
  sourceValues,
  onExitContributionCheckedChange,
  onRetryPreview,
  onBackToEdit,
  onConfirm,
}: {
  preview: InvitationPreview;
  locale: Locale;
  exitContributionChecked: boolean;
  localExitAvailable: boolean;
  localExitEnabled: boolean;
  pending: boolean;
  blockedReason: string;
  sourceValues: ActionValues;
  onExitContributionCheckedChange(checked: boolean): void;
  onRetryPreview(): void;
  onBackToEdit(): void;
  onConfirm(values: ActionValues): void;
}) {
  const expired = useInvitationExpired(preview.expires_at_unix_ms);
  const state = preview.state === "active" && expired ? "expired" : preview.state;
  if (state !== "active") {
    return (
      <section
        className="network-profile-result join-preview-result"
        data-testid="invitation-preview"
        aria-live="polite"
      >
        <div className="network-profile-result-heading">
          <strong>{preview.network_name}</strong>
        </div>
        <div className="inline-notice danger">
          <ShieldAlert size={15} />
          <span>{label(locale, `invitation.error.${state}`)}</span>
        </div>
        <div className="recovery-actions">
          {state === "expired" && <button className="secondary-button" type="button" disabled={pending} onClick={onRetryPreview}>
            {label(locale, "invitations.preview_again")}
          </button>}
          <button className="secondary-button" type="button" onClick={onBackToEdit}>
            {label(locale, "invitations.replace_link")}
          </button>
        </div>
      </section>
    );
  }

  const exitMode = normalizeExitContributionMode(
    preview.terms.exit_contribution_mode,
    preview.terms.exit_contribution,
  );
  const exitRequired = exitMode === "required_on_join";
  const previewAcceptable =
    preview.can_accept &&
    preview.remaining_uses > 0 &&
    !preview.creates_permanent_membership &&
    (!exitRequired || localExitAvailable);
  const canConfirm =
    previewAcceptable &&
    (!exitRequired || exitContributionChecked) &&
    !pending &&
    !blockedReason;
  const permissionDetails = preview.permission_changes.filter(
    (entry) => !/^(role|capability)\./.test(entry),
  );
  return (
    <section
      className="network-profile-result join-preview-result"
      data-testid="invitation-preview"
      aria-live="polite"
    >
      <div className="network-profile-result-heading">
        <div>
          <span>{label(locale, "invitations.preview_title")}</span>
          <strong>{preview.network_name}</strong>
        </div>
        {previewAcceptable ? <Check size={16} /> : <ShieldAlert size={16} />}
      </div>
      <div className="profile-result-status">
        <span>
          {label(
            locale,
            previewAcceptable
              ? "invitations.can_accept"
              : "invitations.cannot_accept",
          )}
        </span>
        <span>{label(locale, invitationStateKey(preview.state))}</span>
      </div>
      {previewAcceptable ? null : (
        <div className="inline-notice danger">
          <ShieldAlert size={15} />
          <span>
            {preview.denial_key
              ? label(locale, preview.denial_key)
              : label(locale, "invitations.denied")}
          </span>
        </div>
      )}
      {blockedReason ? (
        <div className="inline-notice warning">
          <ShieldAlert size={15} />
          <span>{blockedReason}</span>
        </div>
      ) : null}
      <dl className="profile-definition-list invitation-preview-details">
        <div>
          <dt>{label(locale, "invitations.role")}</dt>
          <dd>{invitationRoleLabel(preview.role, locale)}</dd>
        </div>
        {preview.capabilities.length > 0 ? (
          <div>
            <dt>{label(locale, "invitations.capabilities")}</dt>
            <dd>{capabilityList(preview.capabilities, locale)}</dd>
          </div>
        ) : null}
        {permissionDetails.length > 0 ? (
          <div>
            <dt>{label(locale, "invitations.permission_changes")}</dt>
            <dd>{joinList(permissionDetails, locale)}</dd>
          </div>
        ) : null}
        {!exitRequired ? (
          <div>
            <dt>{label(locale, "join.exit_contribution")}</dt>
            <dd>{label(locale, invitationExitLabelKey(exitMode))}</dd>
          </div>
        ) : null}
        <div>
          <dt>{label(locale, "invitations.expires_at")}</dt>
          <dd>{invitationExpiry(locale, preview.expires_at_unix_ms)}</dd>
        </div>
      </dl>
      {exitRequired ? (
        <ExitContributionDisclosure
          locale={locale}
          mode={exitMode}
          scope={preview.terms.exit_contribution_scope ?? "not_applicable"}
          localSupported={localExitAvailable}
          localEnabled={localExitEnabled}
          canJoinWithoutLocalExit={false}
        />
      ) : null}
      {exitRequired ? (
        <label className="check-field join-terms-check">
          <input
            type="checkbox"
            checked={exitContributionChecked}
            disabled={pending || !previewAcceptable}
            onChange={(event) =>
              onExitContributionCheckedChange(event.target.checked)
            }
          />
          <span>{label(locale, "join.exit.consent")}</span>
        </label>
      ) : null}
      <div className="recovery-actions">
        {!previewAcceptable ? (
          <button
            className="secondary-button"
            type="button"
            disabled={pending}
            onClick={onBackToEdit}
          >
            {label(locale, "invitations.back_to_edit")}
          </button>
        ) : null}
        <button
          className="secondary-button"
          type="button"
          disabled={pending}
          onClick={onRetryPreview}
        >
          {label(locale, "invitations.preview_again")}
        </button>
        <button
          className="primary-button"
          type="button"
          disabled={!canConfirm}
          onClick={() =>
            onConfirm(
              invitationPreviewValues(preview, sourceValues, exitRequired),
            )
          }
        >
          {pending
            ? label(locale, "common.operation_in_progress")
            : label(locale, "invitations.accept")}
        </button>
      </div>
    </section>
  );
}

export function OperationStatusCard({
  operation,
  locale,
  onCancel,
  onRetry,
  followUpNeeded = false,
}: {
  operation: NodeOperationSnapshot;
  locale: Locale;
  onCancel(operationId: string): Promise<void>;
  onRetry?: () => Promise<void>;
  followUpNeeded?: boolean;
}) {
  const [cancelPending, setCancelPending] = useState(false);
  const [cancelFailure, setCancelFailure] = useState("");
  const [retryPending, setRetryPending] = useState(false);
  const [retryFailure, setRetryFailure] = useState("");

  async function cancel(): Promise<void> {
    if (cancelPending) return;
    setCancelPending(true);
    setCancelFailure("");
    try {
      await onCancel(operation.operation_id);
    } catch {
      setCancelFailure(label(locale, "common.operation_failed_generic"));
    } finally {
      setCancelPending(false);
    }
  }

  async function retry(): Promise<void> {
    if (!onRetry || retryPending) return;
    setRetryPending(true);
    setRetryFailure("");
    try {
      await onRetry();
    } catch {
      setRetryFailure(label(locale, "common.operation_failed_generic"));
    } finally {
      setRetryPending(false);
    }
  }

  const showCancel =
    operation.cancellable && !operationStateIsTerminal(operation.state);
  const showRetry =
    Boolean(onRetry) && (followUpNeeded ||
      (operationStateIsTerminal(operation.state) && operation.error?.retryable === true));

  return (
    <section className="operation-status" data-testid="operation-status">
      <div className="operation-status-heading">
        <div>
          <span>{label(locale, "operation.title")}</span>
          <strong>{label(locale, `operation.state.${operation.state}`)}</strong>
        </div>
        <div className="operation-status-actions">
          {showRetry ? (
            <button
              className="secondary-button"
              type="button"
              disabled={retryPending}
              onClick={() => void retry()}
            >
              {retryPending
                ? label(locale, "operation.retrying")
                : label(locale, followUpNeeded ? "operation.check_again" : "operation.retry")}
            </button>
          ) : null}
          {showCancel ? (
            <button
              className="secondary-button"
              type="button"
              disabled={cancelPending}
              onClick={() => void cancel()}
            >
              {cancelPending
                ? label(locale, "operation.cancelling")
                : label(locale, "operation.cancel")}
            </button>
          ) : null}
        </div>
      </div>
      {followUpNeeded && <p className="operation-error" role="status">{label(locale, "operation.progress_unavailable")}</p>}
      {operation.error ? (
        <div className="operation-error" role="alert">
          <p>{label(locale, "common.operation_failed_generic")}</p>
        </div>
      ) : null}
      {cancelFailure ? (
        <div className="inline-notice warning" role="alert">
          <AlertTriangle size={15} />
          <span>{cancelFailure}</span>
        </div>
      ) : null}
      {retryFailure ? (
        <div className="inline-notice warning" role="alert">
          <AlertTriangle size={15} />
          <span>{retryFailure}</span>
        </div>
      ) : null}
    </section>
  );
}

const joinRequestSoonToExpireMs = 24 * 60 * 60 * 1000;

function joinRequestIsReviewable(request: JoinRequest): boolean {
  return request.state === "pending" || request.state === "needs_information";
}

type JoinRequestReviewDialogState = {
  action: JoinRequestReviewAction;
  batch: boolean;
  requests: JoinRequest[];
};

function JoinRequestRisk({
  request,
  locale,
  loadedAtUnixMs,
}: {
  request: JoinRequest;
  locale: Locale;
  loadedAtUnixMs: number;
}) {
  const grant = request.grant_preview;
  const exitMode = normalizeExitContributionMode(
    grant.exit_contribution_mode,
    grant.exit_contribution,
  );
  const capabilities =
    grant.capabilities && grant.capabilities.length > 0
      ? grant.capabilities
          .map((capability) => label(locale, `capability.${capability}`))
          .join(" · ")
      : label(locale, "common.none");
  return (
    <section className="join-request-risk" data-testid="join-request-risk">
      <div className="join-request-risk-heading">
        <ShieldAlert size={15} />
        <strong>{label(locale, "join_requests.risk")}</strong>
      </div>
      <dl className="join-request-risk-list">
        <div>
          <dt>{label(locale, "join_requests.role")}</dt>
          <dd>{label(locale, `join_request.role.${grant.role}`)}</dd>
        </div>
        <div>
          <dt>{label(locale, "join_requests.capabilities")}</dt>
          <dd>{capabilities}</dd>
        </div>
        <div>
          <dt>{label(locale, "join_requests.exit")}</dt>
          <dd>{label(locale, joinRequestExitLabelKey(exitMode))}</dd>
        </div>
        <div>
          <dt>{label(locale, "join_requests.file_access")}</dt>
          <dd>
            {label(
              locale,
              grant.file_access
                ? "join_requests.file_access.granted"
                : "join_requests.file_access.not_granted",
            )}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "join_requests.data_plane")}</dt>
          <dd>
            {label(
              locale,
              grant.grants_data_plane_access
                ? "join_requests.data_plane.granted"
                : "join_requests.data_plane.not_granted",
            )}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "join_requests.expires_at")}</dt>
          <dd>{i18n().formatTimestamp(locale, request.expires_at_unix_ms)}</dd>
        </div>
      </dl>
      {request.expires_at_unix_ms <=
      loadedAtUnixMs + joinRequestSoonToExpireMs ? (
        <p className="join-request-expiry-warning">
          <AlertTriangle size={14} />
          <span>{label(locale, "join_requests.expiring_soon")}</span>
        </p>
      ) : null}
    </section>
  );
}

function JoinRequestListCard({
  result,
  locale,
  loadedAtUnixMs,
  reviewAction,
  batchReviewAction,
  reviewBlockedReason,
  batchReviewBlockedReason,
  isActionPending,
  onSubmit,
  onReviewed,
}: {
  result: NodeJoinRequestListResult;
  locale: Locale;
  loadedAtUnixMs: number;
  reviewAction?: NodeUiAction;
  batchReviewAction?: NodeUiAction;
  reviewBlockedReason: string;
  batchReviewBlockedReason: string;
  isActionPending?: ActionPanelProps["isActionPending"];
  onSubmit: ActionPanelProps["onSubmit"];
  onReviewed(ack: NodeJoinRequestReviewAck): void;
}) {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [dialog, setDialog] = useState<JoinRequestReviewDialogState | null>(
    null,
  );
  const [note, setNote] = useState("");
  const [reviewErrors, setReviewErrors] = useState<string[]>([]);
  const [reviewFailure, setReviewFailure] = useState("");
  const [reviewFeedback, setReviewFeedback] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const reviewableRequests = result.requests.filter(joinRequestIsReviewable);
  const selectedRequests = reviewableRequests.filter((request) =>
    selectedIds.includes(request.request_id),
  );
  const reviewPending = Boolean(reviewAction && isActionPending?.(reviewAction));
  const batchReviewPending =
    Boolean(batchReviewAction && isActionPending?.(batchReviewAction));
  const pending = reviewPending || batchReviewPending || submitting;

  function toggleRequest(requestId: string): void {
    setSelectedIds((current) =>
      current.includes(requestId)
        ? current.filter((id) => id !== requestId)
        : [...current, requestId],
    );
  }

  function openReview(
    requests: JoinRequest[],
    action: JoinRequestReviewAction,
    batch: boolean,
  ): void {
    const blockedReason = batch
      ? batchReviewBlockedReason
      : reviewBlockedReason;
    if (blockedReason || pending || requests.length === 0) return;
    setDialog({ requests, action, batch });
    setNote("");
    setReviewErrors([]);
    setReviewFailure("");
    setReviewFeedback("");
  }

  async function submitReview(): Promise<void> {
    if (!dialog || pending) return;
    const blockedReason = dialog.batch
      ? batchReviewBlockedReason
      : reviewBlockedReason;
    if (blockedReason) return;
    const action = dialog.batch ? batchReviewAction : reviewAction;
    if (!action) {
      setReviewFailure(label(locale, "join_requests.actions_unavailable"));
      return;
    }
    const values: ActionValues = dialog.batch
      ? {
          network_id: result.network_id,
          reviews: JSON.stringify(
            dialog.requests.map((request) => ({
              request_id: request.request_id,
              expected_revision: request.revision,
              action: dialog.action,
              ...(dialog.action === "approve" || !note ? {} : { note }),
            })),
          ),
        }
      : {
          network_id: result.network_id,
          request_id: dialog.requests[0].request_id,
          expected_revision: String(dialog.requests[0].revision),
          action: dialog.action,
          ...(dialog.action === "approve" ? {} : { note }),
        };
    const validation = validateActionValues(action, values, locale);
    if (validation.length > 0) {
      setReviewErrors(validation);
      return;
    }

    setSubmitting(true);
    setReviewErrors([]);
    setReviewFailure("");
    try {
      const submission = await onSubmit(action, values, () => {});
      if (submission.outcome?.status === "rejected") {
        setReviewFailure(outcomeSummary(submission.outcome, locale));
      } else if (submission.outcome?.status === "join_requests_reviewed") {
        onReviewed(submission.outcome.data);
        setReviewFeedback(
          tr(locale, "join_requests.review_succeeded", {
            count: String(submission.outcome.data.reviews.length),
          }),
        );
        setSelectedIds((current) =>
          current.filter(
            (id) =>
              !submission.outcome?.status ||
              submission.outcome.status !== "join_requests_reviewed" ||
              !submission.outcome.data.reviews.some(
                (review) => review.request_id === id,
              ),
          ),
        );
        setDialog(null);
      } else if (submission.operation) {
        setReviewFailure(operationFailureSummary(submission.operation, locale));
      } else {
        setReviewFailure(label(locale, "common.operation_failed_generic"));
      }
    } catch (error) {
      setReviewFailure(actionFailureMessage(error, locale));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
      <section
        className="join-request-list"
        data-testid="join-request-list"
        aria-label={label(locale, "join_requests.title")}
      >
        <div className="join-request-list-heading">
          <div>
            <span>{label(locale, "join_requests.title")}</span>
            <strong>
              {tr(locale, "join_requests.count", {
                count: String(result.requests.length),
              })}
            </strong>
          </div>
          <code>{result.network_id}</code>
        </div>
        <p className="join-request-privacy">
          {label(locale, "join_requests.privacy_boundary")}
        </p>
        {reviewFeedback ? (
          <p className="join-request-review-feedback" role="status">
            <Check size={15} />
            <span>{reviewFeedback}</span>
          </p>
        ) : null}
        {reviewBlockedReason || batchReviewBlockedReason ? (
          <p className="join-request-review-blocked">
            {reviewBlockedReason || batchReviewBlockedReason}
          </p>
        ) : null}
        {reviewableRequests.length > 1 && reviewAction && batchReviewAction ? (
          <div
            className="join-request-selection-bar"
            data-testid="join-request-selection-bar"
          >
            <label className="join-request-select-all">
              <input
                type="checkbox"
                checked={selectedRequests.length === reviewableRequests.length}
                onChange={(event) =>
                  setSelectedIds(
                    event.target.checked
                      ? reviewableRequests.map((request) => request.request_id)
                      : [],
                  )
                }
              />
              <span>{label(locale, "join_requests.select_all")}</span>
            </label>
            <span className="join-request-selected-count">
              {tr(locale, "join_requests.selected_count", {
                count: String(selectedRequests.length),
              })}
            </span>
            <div className="join-request-batch-actions">
              {(["approve", "reject", "request_information"] as const).map(
                (reviewActionValue) => (
                  <button
                    key={reviewActionValue}
                    type="button"
                    className="secondary-button join-request-action-button"
                    disabled={
                      pending ||
                      Boolean(batchReviewBlockedReason) ||
                      selectedRequests.length === 0
                    }
                    onClick={() =>
                      openReview(selectedRequests, reviewActionValue, true)
                    }
                  >
                    {label(locale, `join_requests.batch.${reviewActionValue}`)}
                  </button>
                ),
              )}
            </div>
          </div>
        ) : null}
        {result.requests.length === 0 ? (
          <p className="join-request-empty" data-testid="join-request-empty">
            {label(locale, "join_requests.empty")}
          </p>
        ) : (
          <div className="join-request-items">
            {result.requests.map((request) => {
              const visibility =
                request.reason_visibility ?? "owners_and_administrators";
              const reviewable = joinRequestIsReviewable(request);
              return (
                <article
                  className="join-request-item"
                  data-testid="join-request-item"
                  key={request.request_id}
                >
                  <header className="join-request-item-heading">
                    <div>
                      <span>{label(locale, "join_requests.applicant")}</span>
                      <strong>
                        {request.applicant.display_name ??
                          request.applicant.node_id}
                      </strong>
                    </div>
                    <div className="join-request-status-chips">
                      <span>
                        {label(locale, `join_request.state.${request.state}`)}
                      </span>
                      <span>
                        {label(locale, "join_requests.revision")}:{" "}
                        {request.revision}
                      </span>
                      {reviewable && reviewAction ? (
                        <label className="join-request-row-select">
                          <input
                            type="checkbox"
                            aria-label={tr(
                              locale,
                              "join_requests.select_request",
                              {
                                applicant:
                                  request.applicant.display_name ??
                                  request.applicant.node_id,
                              },
                            )}
                            checked={selectedIds.includes(request.request_id)}
                            onChange={() => toggleRequest(request.request_id)}
                          />
                          <span>{label(locale, "join_requests.select")}</span>
                        </label>
                      ) : null}
                    </div>
                  </header>
                  <dl className="join-request-applicant">
                    <div>
                      <dt>{label(locale, "join_requests.node_id")}</dt>
                      <dd>
                        <code>{request.applicant.node_id}</code>
                      </dd>
                    </div>
                    <div>
                      <dt>{label(locale, "join_requests.fingerprint")}</dt>
                      <dd>
                        <code>{request.applicant.public_key_fingerprint}</code>
                      </dd>
                    </div>
                    <div>
                      <dt>{label(locale, "join_requests.request_id")}</dt>
                      <dd>
                        <code>{request.request_id}</code>
                      </dd>
                    </div>
                  </dl>
                  <section className="join-request-reason">
                    <h4>{label(locale, "join_requests.reason")}</h4>
                    <blockquote>
                      {request.reason ??
                        label(locale, "join_requests.reason_redacted")}
                    </blockquote>
                    <p>
                      {label(
                        locale,
                        `join_requests.reason_visibility.${visibility}`,
                      )}
                    </p>
                  </section>
                  {request.information_request ? (
                    <p className="join-request-information">
                      <strong>
                        {label(locale, "join_requests.information_request")}
                      </strong>{" "}
                      {request.information_request}
                    </p>
                  ) : null}
                  <JoinRequestRisk
                    request={request}
                    locale={locale}
                    loadedAtUnixMs={loadedAtUnixMs}
                  />
                  {reviewable && reviewAction ? (
                    <div
                      className="join-request-row-actions"
                      aria-label={label(locale, "join_requests.review_actions")}
                    >
                      {(
                        ["approve", "reject", "request_information"] as const
                      ).map((reviewActionValue) => (
                        <button
                          key={reviewActionValue}
                          type="button"
                          className="secondary-button join-request-action-button"
                          disabled={pending || Boolean(reviewBlockedReason)}
                          onClick={() =>
                            openReview([request], reviewActionValue, false)
                          }
                        >
                          {label(
                            locale,
                            `choice.join_request_review.${reviewActionValue}`,
                          )}
                        </button>
                      ))}
                    </div>
                  ) : null}
                </article>
              );
            })}
          </div>
        )}
      </section>
      <Dialog.Root
        open={Boolean(dialog)}
        onOpenChange={(open) => {
          if (!open && !submitting) {
            setDialog(null);
            setReviewErrors([]);
            setReviewFailure("");
          }
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content
            className="dialog-content join-request-review-dialog"
            data-testid="join-request-review-dialog"
          >
            <Dialog.Title>
              {dialog?.batch
                ? tr(locale, "join_requests.batch_dialog_title", {
                    count: String(dialog.requests.length),
                  })
                : label(locale, "join_requests.review_dialog_title")}
            </Dialog.Title>
            <Dialog.Description>
              {label(
                locale,
                dialog?.batch
                  ? "confirm.batch_review_join_requests.consequence"
                  : "confirm.review_join_request.consequence",
              )}
            </Dialog.Description>
            <div className="join-request-review-targets">
              <span>{label(locale, "join_requests.review_targets")}</span>
              <ul>
                {dialog?.requests.map((request) => (
                  <li key={request.request_id}>
                    <strong>
                      {request.applicant.display_name ??
                        request.applicant.node_id}
                    </strong>
                    <span>
                      {label(
                        locale,
                        `choice.join_request_review.${dialog.action}`,
                      )}
                      {" · "}
                      {label(locale, "join_requests.revision")}{" "}
                      {request.revision}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
            <p className="join-request-revision-notice">
              {label(locale, "join_requests.revision_pinned")}
            </p>
            {dialog ? (
              <section
                className="join-request-review-grants"
                aria-label={label(locale, "join_requests.grant_impact")}
              >
                <h3>{label(locale, "join_requests.grant_impact")}</h3>
                {dialog.requests.map((request) => (
                  <div
                    className="join-request-review-grant"
                    data-testid="join-request-review-grant"
                    key={request.request_id}
                  >
                    <strong>
                      {request.applicant.display_name ??
                        request.applicant.node_id}
                    </strong>
                    <JoinRequestRisk
                      request={request}
                      locale={locale}
                      loadedAtUnixMs={loadedAtUnixMs}
                    />
                  </div>
                ))}
              </section>
            ) : null}
            {dialog?.action !== "approve" ? (
              <div className="form-field">
                <ReasonSelect name={label(locale, "field.join_request_note")} locale={locale} kind="review"
                  value={note} required={dialog?.action === "request_information"} onChange={setNote} />
                <small>
                  {label(
                    locale,
                    dialog?.action === "request_information"
                      ? "join_requests.note_required"
                      : "join_requests.note_optional",
                  )}
                </small>
              </div>
            ) : null}
            {reviewErrors.length > 0 ? (
              <ul className="form-errors" role="alert">
                {reviewErrors.map((error) => (
                  <li key={error}>{error}</li>
                ))}
              </ul>
            ) : null}
            {reviewFailure ? (
              <p className="form-error" role="alert">
                {reviewFailure}
              </p>
            ) : null}
            <div className="dialog-actions">
              <Dialog.Close asChild>
                <button
                  className="secondary-button"
                  type="button"
                  disabled={submitting}
                >
                  {label(locale, "common.cancel")}
                </button>
              </Dialog.Close>
              <button
                className={
                  dialog?.action === "reject"
                    ? "danger-button"
                    : "primary-button"
                }
                type="button"
                disabled={
                  pending ||
                  Boolean(reviewBlockedReason || batchReviewBlockedReason)
                }
                onClick={() => void submitReview()}
              >
                {submitting
                  ? label(locale, "common.operation_in_progress")
                  : label(locale, "join_requests.confirm_review")}
              </button>
            </div>
            <Dialog.Close asChild>
              <button
                className="icon-button dialog-close"
                type="button"
                aria-label={label(locale, "common.close")}
              >
                <X size={17} />
              </button>
            </Dialog.Close>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  );
}

function localExitState(
  snapshot: NodeSnapshot,
  networkId: string,
  networkName: string,
): { supported: boolean; enabled: boolean } {
  const membershipName = snapshot.memberships?.find(
    (membership) => membership.network_id === networkId,
  )?.network_name;
  const resolvedName = membershipName ?? networkName;
  return {
    supported: snapshot.exit_node_capabilities?.supported === true,
    enabled: snapshot.networks.some(
      (network) =>
        network.name === resolvedName && network.roles.includes("exit_node"),
    ),
  };
}

function coordinatorGovernanceReasonText(
  reason: ReturnType<typeof coordinatorGovernanceFreezeReason>,
  locale: Locale,
): string {
  return reason ? label(locale, `coordinator_governance.reason.${reason}`) : "";
}

function adminRecoveryStateLabel(
  state: AdminRecoveryStatusView["state"],
  locale: Locale,
): string {
  return label(locale, `admin_recovery.state.${state}`);
}

function adminRecoveryDenialLabel(
  denialKey: string | null | undefined,
  locale: Locale,
): string {
  if (!denialKey) return label(locale, "common.none");
  const localized = label(locale, denialKey);
  return localized === denialKey ? denialKey : localized;
}

function adminRecoveryYesNo(value: boolean, locale: Locale): string {
  return label(locale, value ? "common.yes" : "common.no");
}

function AdminRecoveryStatusCard({
  status,
  locale,
  refreshedAtUnixMs,
}: {
  status: AdminRecoveryStatusView;
  locale: Locale;
  refreshedAtUnixMs?: number;
}) {
  return (
    <section
      className="network-profile-result"
      data-testid="admin-recovery-status"
      aria-live="polite"
    >
      <div className="network-profile-result-heading">
        <div>
          <span>{label(locale, "admin_recovery.status_title")}</span>
          <strong>{adminRecoveryStateLabel(status.state, locale)}</strong>
        </div>
        {status.can_execute ? (
          <ShieldCheck size={16} />
        ) : (
          <ShieldAlert size={16} />
        )}
      </div>
      <dl className="profile-definition-list">
        <div>
          <dt>{label(locale, "field.admin_recovery_request_id")}</dt>
          <dd>
            <code>{status.request_id}</code>
          </dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.network_id")}</dt>
          <dd>
            <code>{status.network_id}</code>
          </dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.impact.owner_before")}</dt>
          <dd>
            <code>{status.impact.owner_before}</code>
          </dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.impact.owner_after")}</dt>
          <dd>
            <code>{status.impact.owner_after}</code>
          </dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.impact.administrators_added")}</dt>
          <dd>
            {profileList(status.impact.administrators_added, locale)}
          </dd>
        </div>
        <div>
          <dt>
            {label(locale, "admin_recovery.impact.administrators_removed")}
          </dt>
          <dd>
            {profileList(status.impact.administrators_removed, locale)}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.impact.members_added")}</dt>
          <dd>{profileList(status.impact.members_added, locale)}</dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.impact.members_removed")}</dt>
          <dd>{profileList(status.impact.members_removed, locale)}</dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.initiator")}</dt>
          <dd>
            <code>{status.initiator}</code>
          </dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.participants")}</dt>
          <dd>{profileList(status.participants, locale)}</dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.signatures")}</dt>
          <dd>
            {tr(locale, "admin_recovery.signature_count", {
              count: i18n().formatInteger(locale, status.signature_count),
              required: i18n().formatInteger(
                locale,
                status.required_signatures,
              ),
            })}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.issued_at")}</dt>
          <dd>
            {i18n().formatTimestamp(locale, status.issued_at_unix_ms)}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.expires_at")}</dt>
          <dd>
            {i18n().formatTimestamp(locale, status.expires_at_unix_ms)}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.revocation.old_sessions")}</dt>
          <dd>
            {adminRecoveryYesNo(status.revocation.old_sessions, locale)}
          </dd>
        </div>
        <div>
          <dt>
            {label(locale, "admin_recovery.revocation.pending_invitations")}
          </dt>
          <dd>
            {adminRecoveryYesNo(
              status.revocation.pending_invitations,
              locale,
            )}
          </dd>
        </div>
        <div>
          <dt>
            {label(locale, "admin_recovery.revocation.unconfirmed_writes")}
          </dt>
          <dd>
            {adminRecoveryYesNo(
              status.revocation.unconfirmed_writes,
              locale,
            )}
          </dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.can_execute")}</dt>
          <dd>{adminRecoveryYesNo(status.can_execute, locale)}</dd>
        </div>
        <div>
          <dt>{label(locale, "admin_recovery.denial")}</dt>
          <dd>{adminRecoveryDenialLabel(status.denial_key, locale)}</dd>
        </div>
      </dl>
      {refreshedAtUnixMs ? (
        <p className="profile-muted">
          {tr(locale, "admin_recovery.refreshed_at", {
            time: i18n().formatTimestamp(locale, refreshedAtUnixMs),
          })}
        </p>
      ) : null}
    </section>
  );
}

function AdminRecoveryListCard({
  items,
  locale,
  loadedAtUnixMs,
}: {
  items: AdminRecoveryStatusView[];
  locale: Locale;
  loadedAtUnixMs: number;
}) {
  return (
    <section
      className="network-profile-result"
      data-testid="admin-recovery-list"
      aria-live="polite"
    >
      <div className="network-profile-result-heading">
        <div>
          <span>{label(locale, "admin_recovery.list_title")}</span>
          <strong>
            {tr(locale, "admin_recovery.list_count", {
              count: i18n().formatInteger(locale, items.length),
            })}
          </strong>
        </div>
        <ListChecks size={16} />
      </div>
      <p className="profile-muted">
        {tr(locale, "admin_recovery.loaded_at", {
          time: i18n().formatTimestamp(locale, loadedAtUnixMs),
        })}
      </p>
      {items.length === 0 ? (
        <p className="profile-muted">{label(locale, "admin_recovery.empty")}</p>
      ) : (
        <div className="admin-recovery-list">
          {items.map((status) => (
            <AdminRecoveryStatusCard
              key={status.request_id}
              status={status}
              locale={locale}
            />
          ))}
        </div>
      )}
    </section>
  );
}

const NETWORK_LIST_ACTIONS = new Set([
  "list_network_members",
  "list_invitations",
  "list_join_requests",
]);

function ActionConfirmation({
  action,
  locale,
  targetName,
  blockedReason,
  onClose,
  onConfirm,
  returnFocus,
}: {
  action: NodeUiAction;
  locale: Locale;
  targetName?: string;
  blockedReason: string;
  onClose(): void;
  onConfirm(): void;
  returnFocus?(): void;
}) {
  const actionLabel = label(locale, action.label_key);
  return (
    <Dialog.Root open onOpenChange={(open) => { if (!open) onClose(); }}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content
          onCloseAutoFocus={(event) => {
            if (!returnFocus) return;
            event.preventDefault();
            returnFocus();
          }}
          className="dialog-content confirm-dialog"
          data-testid="action-confirmation"
        >
          <div className="dialog-heading">
            <div
              className={
                action.confirmation?.destructive
                  ? "dialog-icon danger"
                  : "dialog-icon"
              }
            >
              <AlertTriangle size={20} />
            </div>
            <div>
              <Dialog.Title>
                {label(
                  locale,
                  action.confirmation?.title_key ??
                    "common.confirm_action_again",
                )}
              </Dialog.Title>
              <Dialog.Description>
                {label(
                  locale,
                  action.confirmation?.consequence_key ??
                    "common.confirmation_required",
                )}
              </Dialog.Description>
              {action.confirmation?.recent_authentication_required ? (
                <p className="dialog-secondary-copy">
                  {label(locale, "confirm.reauthentication_required")}
                </p>
              ) : null}
            </div>
          </div>
          {targetName ? <p className="dialog-secondary-copy">{tr(locale, "network.action_target", { network: targetName })}</p> : null}
          {blockedReason ? (
            <small className="control-reason" role="status">
              {blockedReason}
            </small>
          ) : null}
          <div className="dialog-actions">
            <Dialog.Close asChild>
              <button className="secondary-button" type="button">
                {label(locale, "common.cancel")}
              </button>
            </Dialog.Close>
            <button
              className={
                action.confirmation?.destructive
                  ? "danger-button"
                  : "primary-button"
              }
              type="button"
              disabled={Boolean(blockedReason)}
              onClick={onConfirm}
            >
              {tr(locale, "common.confirm_action", {
                action: actionLabel,
              })}
            </button>
          </div>
          <Dialog.Close asChild>
            <button
              className="icon-button dialog-close"
              type="button"
              aria-label={label(locale, "common.close")}
            >
              <X size={17} />
            </button>
          </Dialog.Close>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function ActionCard({
  action,
  snapshot,
  selectedNetwork,
  locale,
  pending,
  interactionBlocked,
  governanceBlockedReason,
  requested,
  requestedValues,
  lockedValues,
  joinAction,
  joinPending,
  previewJoinAction,
  statusInvitationAction,
  revokeInvitationAction,
  redeemInvitationAction,
  redeemInvitationPending,
  previewInvitationAction,
  isActionPending,
  reviewJoinRequestAction,
  batchReviewJoinRequestsAction,
  previewMemberRemovalAction,
  changeMemberLifecycleAction,
  networkMembersAction,
  adminRecoveryStatusAction,
  open,
  showHeader = true,
  onOpen,
  onClose,
  onRequestedActionOpened,
  onSubmit,
}: {
  action: NodeUiAction;
  snapshot: NodeSnapshot;
  selectedNetwork: string;
  locale: Locale;
  pending: boolean;
  interactionBlocked: PageStateKind | null;
  governanceBlockedReason: string;
  requested: boolean;
  requestedValues?: ActionValues;
  lockedValues?: ActionValues;
  joinAction?: NodeUiAction;
  joinPending: boolean;
  previewJoinAction?: NodeUiAction;
  statusInvitationAction?: NodeUiAction;
  revokeInvitationAction?: NodeUiAction;
  redeemInvitationAction?: NodeUiAction;
  redeemInvitationPending: boolean;
  previewInvitationAction?: NodeUiAction;
  isActionPending?: ActionPanelProps["isActionPending"];
  reviewJoinRequestAction?: NodeUiAction;
  batchReviewJoinRequestsAction?: NodeUiAction;
  previewMemberRemovalAction?: NodeUiAction;
  changeMemberLifecycleAction?: NodeUiAction;
  networkMembersAction?: NodeUiAction;
  adminRecoveryStatusAction?: NodeUiAction;
  open: boolean;
  showHeader?: boolean;
  onOpen(): void;
  onClose(): void;
  onRequestedActionOpened(): void;
  onSubmit(
    action: NodeUiAction,
    values: ActionValues,
    onOperation: (operation: NodeOperationSnapshot) => void,
  ): Promise<ActionSubmission>;
}) {
  const id = useId();
  const setOpen = (next: boolean): void => {
    if (next) onOpen();
    else onClose();
  };
  const [confirming, setConfirming] = useState(false);
  const formSubmitRef = useRef<HTMLButtonElement>(null);
  const profileResultRef = useRef<HTMLDivElement>(null);
  const [values, setValues] = useState<ActionValues>(() => ({
    ...initialActionValues(action, snapshot, selectedNetwork),
    ...requestedValues,
    ...lockedValues,
    ...(action.id === "preview_invitation" &&
    requestedValues &&
    !requestedValues.invitation_link
      ? { invitation_link: invitationLinkFromValues(requestedValues) ?? "" }
      : {}),
  }));
  const [contextualList] = useState(() => NETWORK_LIST_ACTIONS.has(action.id) && Boolean(requestedValues?.network_id));
  const startedContextualList = useRef(false);
  const [errors, setErrors] = useState<string[]>([]);
  const [result, setResult] = useState("");
  const [profileOutcome, setProfileOutcome] =
    useState<NetworkProfileOutcome | null>(null);
  const [joinPreview, setJoinPreview] = useState<NodeNetworkJoinPreview | null>(
    null,
  );
  const [joinRequests, setJoinRequests] = useState<{
    result: NodeJoinRequestListResult;
    loadedAtUnixMs: number;
  } | null>(null);
  const [networkMembers, setNetworkMembers] =
    useState<NetworkMemberDirectory | null>(null);
  const [adminRecoveryStatus, setAdminRecoveryStatus] = useState<{
    status: AdminRecoveryStatusView;
    refreshedAtUnixMs: number;
  } | null>(null);
  const [adminRecoveries, setAdminRecoveries] = useState<{
    items: AdminRecoveryStatusView[];
    loadedAtUnixMs: number;
  } | null>(null);
  const [joinExitConfirmed, setJoinExitConfirmed] = useState(false);
  const [issuedInvitation, setIssuedInvitation] =
    useState<IssuedInvitation | null>(null);
  const [invitations, setInvitations] = useState<{
    items: InvitationStatusView[];
    loadedAtUnixMs: number;
  } | null>(null);
  const [invitationStatus, setInvitationStatus] = useState<{
    status: InvitationStatusView;
    refreshedAtUnixMs: number;
  } | null>(null);
  const [invitationPreview, setInvitationPreview] =
    useState<InvitationPreview | null>(null);
  const [invitationAccepted, setInvitationAccepted] = useState(false);
  const [invitationExitConfirmed, setInvitationExitConfirmed] = useState(false);
  const [failure, setFailure] = useState("");
  const editedFields = useRef(new Set<string>());
  const pageBlocked = interactionBlocked
    ? pageStateDefinition(interactionBlocked)
    : null;
  const executionBlocked = executionBlockReason(
    action,
    snapshot,
    selectedNetwork,
  );
  const actionGovernanceFreezeReason = coordinatorGovernanceFreezeReasonForAction(
    action,
    snapshot,
    selectedNetwork,
    values,
  );
  const actionGovernanceBlockedReason = coordinatorGovernanceReasonText(
    actionGovernanceFreezeReason,
    locale,
  );
  const governanceBlocked = Boolean(actionGovernanceBlockedReason);
  const candidatesUnavailable = action.id === "update_coordinator_candidates" && !values.expected_revision;
  const blocked = Boolean(pageBlocked || executionBlocked || governanceBlocked || candidatesUnavailable);
  const confirmBlockedReason = pending
    ? label(locale, "common.control_pending")
    : pageBlocked
      ? label(locale, pageBlocked.titleKey)
      : executionBlocked
        ? blockReasonText(executionBlocked, locale)
        : governanceBlocked
          ? actionGovernanceBlockedReason
          : candidatesUnavailable
            ? label(locale, "coordinator.form.unavailable")
            : "";
  const joinBlockedReason = !joinAction
    ? label(locale, "join.action_unavailable")
    : executionBlockReason(joinAction, snapshot, selectedNetwork)
      ? blockReasonText(
          executionBlockReason(joinAction, snapshot, selectedNetwork),
          locale,
        )
      : "";
  function joinRequestReviewBlockedReason(reviewAction?: NodeUiAction): string {
    if (pageBlocked) return label(locale, pageBlocked.titleKey);
    if (governanceBlockedReason) return governanceBlockedReason;
    if (!reviewAction)
      return label(locale, "join_requests.actions_unavailable");
    const reason = executionBlockReason(
      reviewAction,
      snapshot,
      selectedNetwork,
    );
    return reason ? blockReasonText(reason, locale) : "";
  }
  const reviewBlockedReason = joinRequestReviewBlockedReason(
    reviewJoinRequestAction,
  );
  const batchReviewBlockedReason = joinRequestReviewBlockedReason(
    batchReviewJoinRequestsAction,
  );
  function invitationActionBlockedReason(
    target: NodeUiAction | undefined,
    governanceWrite: boolean,
  ): string {
    if (pageBlocked) return label(locale, pageBlocked.titleKey);
    if (governanceWrite && governanceBlockedReason)
      return governanceBlockedReason;
    if (!target) return label(locale, "invitations.actions_unavailable");
    const reason = executionBlockReason(target, snapshot, selectedNetwork);
    return reason ? blockReasonText(reason, locale) : "";
  }
  const invitationStatusBlockedReason = invitationActionBlockedReason(
    statusInvitationAction,
    false,
  );
  const invitationRevokeBlockedReason = invitationActionBlockedReason(
    revokeInvitationAction,
    true,
  );
  const invitationRedeemBlockedReason = invitationActionBlockedReason(
    redeemInvitationAction,
    true,
  );
  const previousSelectedNetwork = useRef(selectedNetwork);
  const actionLabel = label(locale, action.label_key);
  const joinTarget = String(values.target ?? "").trim();
  const joiningByInvitation = action.id === "join_network" && isInvitationLinkInput(joinTarget);
  const linkOnlyJoin = action.id === "join_network" && (!joinTarget || joiningByInvitation);
  const editingProfile = action.id === "preview_network_profile" || action.id === "update_network_profile";
  const visibleFields = action.fields.filter((field) =>
    !Object.hasOwn(lockedValues ?? {}, field.id) &&
    (!(editingProfile || action.id === "update_coordinator_candidates") || field.id !== "expected_revision") &&
    (!editingProfile || field.id !== "exit_selection_policy_json") &&
    (!linkOnlyJoin || field.id === "target") &&
    (action.id !== "preview_invitation" || !["network_id", "coordinator_url", "code"].includes(field.id)) &&
    (!["create_network", "preview_network_profile", "update_network_profile"].includes(action.id) || field.id !== "exit_contribution"),
  );
  function isAdvancedField({ id }: NodeUiField): boolean {
    if (action.id === "create_network")
      return !["name", "purpose", "join_mode", "auto_connect"].includes(id);
    return (action.id === "create_invitation" && ["max_uses", "expires_in_ms"].includes(id)) ||
      ["exit_selection_policy_json", "expected_revision", "effective_from_unix_ms"].includes(id);
  }
  const basicFields = visibleFields.filter((field) => !isAdvancedField(field));
  const advancedFields = visibleFields.filter(isAdvancedField);

  function renderField(field: NodeUiField): JSX.Element {
    if (action.id === "update_coordinator_candidates") {
      const networkName = String(values.network_name || selectedNetwork);
      if (field.id === "candidates_json") {
        const { id } = networkContext(snapshot, networkName);
        const members = (snapshot.topology?.nodes ?? []).filter((node) =>
          node.networks.some((network) => network.network_id === id),
        );
        return <CoordinatorCandidatesField key={field.id} locale={locale}
          value={String(values[field.id] ?? "[]")}
          options={members.map(({ node_id, display_name }) => ({ value: node_id, text: display_name || node_id }))}
          onChange={(value) => setValues((current) => ({ ...current, [field.id]: value }))} />;
      }
      if (field.id === "effective_from_unix_ms" || field.id === "expires_at_unix_ms") {
        const timestamp = Number(values[field.id]);
        const date = timestamp > 0 && Number.isFinite(timestamp) ? new Date(timestamp) : null;
        const localTime = date && Number.isFinite(date.getTime())
          ? new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
          : "";
        return (
          <label className="form-field" key={field.id}>
            <span>{label(locale, field.label_key)}</span>
            <input type="datetime-local" value={localTime} required={field.required}
              onChange={(event) => {
                const input = event.currentTarget.value;
                setValues((current) => ({ ...current, [field.id]: input ? String(Date.parse(input)) : "" }));
              }} />
          </label>
        );
      }
    }
    let options: FormOption[] | undefined;
    if (action.id === "create_invitation") {
      if (field.id === "network_id") {
        options = invitationNetworkOptions(snapshot);
      } else if (field.id === "max_uses") {
        options = [0, 1, 3, 5, 10, 25, 50, 100].map((count) => ({
          value: String(count),
          text: count === 0
            ? label(locale, "invitations.unlimited_uses")
            : i18n().formatInteger(locale, count),
        }));
      } else if (field.id === "expires_in_ms") {
        options = [
          { value: "0", text: label(locale, "invitations.no_expiry") },
          ...[1, 24, 24 * 7, 24 * 30].map((hours) => ({
            value: String(hours * 60 * 60 * 1000),
            text: label(locale, `invitations.expiry_hours.${hours}`),
          })),
        ];
      } else if (field.id === "capabilities") {
        const capabilities = snapshot.network_profiles?.find(
          (profile) => profile.network_id === values.network_id,
        )?.capability_declarations ?? [];
        const selected = String(values.capabilities ?? "").split(",");
        return (
          <fieldset key={field.id} className="invitation-capability-fields">
            <legend>{label(locale, "invitations.capabilities")}</legend>
            {capabilities.length ? capabilities.map((capability) => (
              <label key={capability} className="check-field">
                <input
                  type="checkbox"
                  checked={selected.includes(capability)}
                  onChange={(event) => {
                    const checked = event.target.checked;
                    setValues((current) => ({
                      ...current,
                      capabilities: capabilities.filter((kind) =>
                        kind === capability ? checked : selected.includes(kind),
                      ).join(","),
                    }));
                  }}
                />
                <span>{label(locale, `capability.${capability}`)}</span>
              </label>
            )) : <small>{label(locale, "common.none")}</small>}
          </fieldset>
        );
      }
    }
    if (!options && field.id === "network_name") {
      options = knownNetworkNames(snapshot).map((name) => ({ value: name, text: name }));
    } else if (!options && field.id === "network_id") {
      const targets = knownNetworkNames(snapshot).flatMap((name) => {
        const { id } = networkContext(snapshot, name);
        return id ? [{ value: id, text: name }] : [];
      });
      options = targets;
    }
    const networkName = String(values.network_name || selectedNetwork);
    const networkId = String(values.network_id || networkContext(snapshot, networkName).id || "");
    if (field.input === "node_id") {
      const members = (snapshot.topology?.nodes ?? []).filter((node) =>
        node.networks.some(({ network_id }) => network_id === networkId),
      );
      options = members.map(({ node_id, display_name }) => ({ value: node_id, text: display_name ?? node_id }));
    } else if (field.input === "peer_target") {
      const peers = (snapshot.peers ?? []).filter(({ network_name }) => network_name === networkName);
      options = peers.map(({ peer_id, virtual_ipv4, virtual_ipv6 }) => ({
        value: virtual_ipv4 || virtual_ipv6 || peer_id, text: virtual_ipv4 || virtual_ipv6 || peer_id,
      }));
    }
    if (field.input === "icon") {
      options = ["network", "home.router_2", "users", "server", "globe"].map((value) => ({
        value, text: label(locale, `form.network_icon.${value}`),
      }));
    } else if (field.input === "language" || field.input === "region") {
      const type = field.input === "language" ? "language" : "region";
      const names = new Intl.DisplayNames(locale, { type, fallback: "none" });
      const codes = type === "language" ? ["und", "zh-CN", "zh-TW", "en", "ja", "ko", "de", "es", "fr", "pt", "ru", "ar", "hi"] :
        Array.from({ length: 26 * 26 }, (_, index) => String.fromCharCode(65 + Math.floor(index / 26), 65 + index % 26))
          .filter((code) => names.of(code));
      options = codes.map((value) => ({ value, text: names.of(value) ?? value }))
        .sort((left, right) => left.text.localeCompare(right.text, locale));
    }
    if (options && !options.some(({ value }) => value === "") && (!field.required || !values[field.id])) {
      options = [{ value: "", text: label(locale, field.required ? "form.choose" : "common.none") }, ...options];
    }
    return (
      <FieldControl
        key={field.id}
        field={action.id === "join_network" && field.id === "target"
          ? { ...field, label_key: "join.link" }
          : action.id === "create_invitation" && field.id === "expires_in_ms"
            ? { ...field, label_key: "invitations.expiry_duration" }
            : field}
        locale={locale}
        snapshot={snapshot}
        options={options}
        value={values[field.id] ?? ""}
        onChange={(value) => {
          editedFields.current.add(field.id);
          if (field.id === "network_name" && (editingProfile || action.id === "update_coordinator_candidates")) {
            setValues({ ...initialActionValues(action, snapshot, String(value)), network_name: value });
            setProfileOutcome(null);
            setResult("");
            setErrors([]);
            setFailure("");
            return;
          }
          setValues((current) => ({
            ...current,
            [field.id]: value,
            ...(action.id === "create_invitation" && field.id === "network_id" ? { capabilities: "" } : {}),
            ...(field.id === "network_id" && Object.hasOwn(current, "target_node_id") ? { target_node_id: "" } : {}),
            ...(field.id === "network_name" && action.id === "probe_peer" ? { target: "" } : {}),
          }));
          if (action.id === "join_network" && field.id === "target") {
            setErrors([]);
            setFailure("");
          }
        }}
      />
    );
  }


  useEffect(() => {
    if (previousSelectedNetwork.current === selectedNetwork) return;
    previousSelectedNetwork.current = selectedNetwork;
    setConfirming(false);
    setValues({ ...initialActionValues(action, snapshot, selectedNetwork), ...lockedValues });
    setErrors([]);
    setFailure("");
    setProfileOutcome(null);
    setJoinPreview(null);
    setJoinRequests(null);
    setNetworkMembers(null);
    setAdminRecoveryStatus(null);
    setAdminRecoveries(null);
    setJoinExitConfirmed(false);
    setIssuedInvitation(null);
    setInvitations(null);
    setInvitationStatus(null);
    setInvitationPreview(null);
    setInvitationExitConfirmed(false);
  }, [action, lockedValues, selectedNetwork, snapshot]);

  useEffect(() => {
    if (requested) onRequestedActionOpened();
  }, [onRequestedActionOpened, requested]);

  useEffect(() => {
    if (profileOutcome) profileResultRef.current?.focus();
  }, [profileOutcome]);

  function applyInvitationOutcome(outcome: NodeCommandOutcome): void {
    if (outcome.status === "invitation_created") {
      setIssuedInvitation(outcome.data);
      setInvitationStatus({
        status: outcome.data.status,
        refreshedAtUnixMs: Date.now(),
      });
      return;
    }
    if (outcome.status === "invitations") {
      setInvitations({
        items: outcome.data,
        loadedAtUnixMs: Date.now(),
      });
      return;
    }
    if (
      outcome.status === "invitation_status" ||
      outcome.status === "invitation_revoked"
    ) {
      setInvitationStatus({
        status: outcome.data,
        refreshedAtUnixMs: Date.now(),
      });
      setInvitations((current) => {
        if (!current) return current;
        const updated = current.items.map((status) =>
          status.invitation.invitation_id ===
          outcome.data.invitation.invitation_id
            ? outcome.data
            : status,
        );
        return { ...current, items: updated };
      });
      return;
    }
    if (outcome.status === "invitation_preview") {
      setInvitationPreview(outcome.data);
      setInvitationExitConfirmed(false);
      return;
    }
    if (outcome.status === "invitation_redeemed") {
      setInvitationPreview(null);
      setInvitationExitConfirmed(false);
    }
  }

  function applyAdminRecoveryOutcome(outcome: NodeCommandOutcome): boolean {
    if (outcome.status === "admin_recovery_status") {
      setAdminRecoveryStatus({
        status: outcome.data,
        refreshedAtUnixMs: Date.now(),
      });
      setAdminRecoveries((current) => {
        if (!current) return current;
        return {
          ...current,
          items: current.items.map((status) =>
            status.request_id === outcome.data.request_id
              ? outcome.data
              : status,
          ),
        };
      });
      return true;
    }
    if (outcome.status === "admin_recoveries") {
      setAdminRecoveries({
        items: outcome.data,
        loadedAtUnixMs: Date.now(),
      });
      return true;
    }
    return false;
  }

  async function refreshAdminRecoveryStatus(
    networkName: string,
    requestId: string,
    showSummary: boolean,
  ): Promise<AdminRecoveryStatusView | null> {
    if (!adminRecoveryStatusAction) {
      setFailure(label(locale, "admin_recovery.error.status_unavailable"));
      return null;
    }
    try {
      const submission = await onSubmit(
        adminRecoveryStatusAction,
        { network_name: networkName, request_id: requestId },
        () => {},
      );
      if (submission.outcome?.status === "admin_recovery_status") {
        if (submission.outcome.data.request_id !== requestId) {
          setFailure(label(locale, "admin_recovery.error.request_mismatch"));
          return null;
        }
        applyAdminRecoveryOutcome(submission.outcome);
        if (showSummary) {
          setResult(outcomeSummary(submission.outcome, locale));
        }
        return submission.outcome.data;
      }
      if (submission.outcome?.status === "rejected") {
        setFailure(outcomeSummary(submission.outcome, locale));
        return null;
      }
      if (submission.operation) {
        setFailure(operationFailureSummary(submission.operation, locale));
        return null;
      }
      setFailure(label(locale, "admin_recovery.error.status_unavailable"));
      return null;
    } catch (error) {
      setFailure(actionFailureMessage(error, locale));
      return null;
    }
  }

  async function executeAdminRecovery(): Promise<void> {
    const networkName = String(values.network_name ?? "").trim();
    const requestId = String(values.request_id ?? "").trim();
    setErrors([]);
    setFailure("");
    setResult("");

    // Execute is never optimistic and is never retried by the client. A fresh
    // server status is mandatory before issuing this irreversible command.
    const preflight = await refreshAdminRecoveryStatus(
      networkName,
      requestId,
      false,
    );
    if (!preflight) return;
    if (preflight.request_id !== requestId) {
      setFailure(label(locale, "admin_recovery.error.request_mismatch"));
      return;
    }
    if (preflight.state !== "pending") {
      setFailure(
        adminRecoveryDenialLabel(preflight.denial_key, locale),
      );
      return;
    }
    if (!preflight.can_execute) {
      setFailure(
        adminRecoveryDenialLabel(
          preflight.denial_key ??
            "admin_recovery.error.threshold_not_met",
          locale,
        ),
      );
      return;
    }

    try {
      const submission = await onSubmit(action, values, () => {});
      if (submission.outcome?.status === "rejected") {
        applyAdminRecoveryOutcome(submission.outcome);
        setFailure(outcomeSummary(submission.outcome, locale));
        return;
      }
      if (submission.outcome?.status === "admin_recovery_status") {
        applyAdminRecoveryOutcome(submission.outcome);
        setResult(outcomeSummary(submission.outcome, locale));
        setOpen(true);
        return;
      }
      if (submission.outcome) {
        setResult(outcomeSummary(submission.outcome, locale));
        setOpen(true);
        return;
      }

      // The execute response was lost or ambiguous. Query server truth only:
      // replaying an irreversible execute command is forbidden here.
      setFailure(label(locale, "admin_recovery.error.outcome_unknown"));
      await refreshAdminRecoveryStatus(networkName, requestId, false);
    } catch {
      setFailure(label(locale, "admin_recovery.error.outcome_unknown"));
      await refreshAdminRecoveryStatus(networkName, requestId, false);
    }
  }

  async function submit(): Promise<void> {
    const validation = validateActionValues(action, values, locale);
    if (validation.length > 0) {
      setErrors(validation);
      return;
    }
    setErrors([]);
    setFailure("");
    setResult("");
    setProfileOutcome(null);
    if (action.id === "execute_admin_recovery") {
      await executeAdminRecovery();
      return;
    }
    try {
      const submission = await onSubmit(action, values, () => {});
      if (submission.outcome?.status === "rejected") {
        setFailure(
          action.id === "list_network_members" &&
            submission.outcome.data.code === "permission_denied"
            ? label(locale, "member_directory.error.permission_denied")
            : outcomeSummary(submission.outcome, locale),
        );
      } else if (submission.outcome) {
        setResult(
          invitationOutcomeSummary(submission.outcome, locale) ??
            outcomeSummary(submission.outcome, locale),
        );
        applyInvitationOutcome(submission.outcome);
        applyAdminRecoveryOutcome(submission.outcome);
        if (
          submission.outcome.status === "network_profile_preview" ||
          submission.outcome.status === "network_profile_updated"
        ) {
          setProfileOutcome(submission.outcome);
        }
        if (submission.outcome.status === "network_profile_updated") {
          const revision = submission.outcome.data.signed_profile.document.revision;
          setValues((current) => ({ ...current, expected_revision: String(revision) }));
        }
        if (submission.outcome.status === "network_join_preview") {
          setJoinPreview(submission.outcome.data);
                setJoinExitConfirmed(false);
          setOpen(true);
        } else if (submission.outcome.status === "join_requests") {
          setJoinRequests({
            result: submission.outcome.data,
            loadedAtUnixMs: Date.now(),
          });
          setNetworkMembers(null);
          setOpen(true);
        } else if (submission.outcome.status === "network_members") {
          setNetworkMembers(submission.outcome.data);
          setJoinRequests(null);
          setOpen(true);
        } else if (
          submission.outcome.status === "admin_recovery_status" ||
          submission.outcome.status === "admin_recoveries"
        ) {
          setOpen(true);
        } else if (
          !submission.outcome.status.startsWith("invitation_") &&
          submission.outcome.status !== "invitations" &&
          submission.outcome.status !== "network_profile_preview" &&
          submission.outcome.status !== "network_profile_updated" &&
          submission.outcome.status !== "member_removal_preview" &&
          submission.outcome.status !== "member_lifecycle_changed"
        ) {
          if (
            submission.outcome.status === "network_joined" ||
            submission.outcome.status === "network_left"
          ) {
            setJoinPreview(null);
                    setJoinExitConfirmed(false);
          }
          setOpen(false);
        }
      } else if (submission.operation) {
        setFailure(operationFailureSummary(submission.operation, locale));
      } else {
        setFailure(label(locale, "common.operation_failed_generic"));
      }
    } catch (error) {
      setFailure(actionFailureMessage(error, locale));
    }
  }

  const loadContextualList = useEffectEvent(() => { void submit(); });
  useEffect(() => {
    if (!open || !contextualList || blocked || pending || startedContextualList.current) return;
    startedContextualList.current = true;
    loadContextualList();
  }, [open, contextualList, blocked, pending]);

  async function confirmJoin(): Promise<void> {
    if (
      !joinPreview ||
      !joinAction ||
      joinPreview.join_requires_exit_consent && !joinExitConfirmed
    ) {
      return;
    }
    setErrors([]);
    setFailure("");
    setResult("");
    try {
      const submission = await onSubmit(
        joinAction,
        {
          ...joinPreviewValues(
            joinPreview,
            joinPreview.join_requires_exit_consent && joinExitConfirmed,
          ),
          acknowledged_at_unix_ms: String(Date.now()),
        },
        () => {},
      );
      if (submission.outcome?.status === "rejected") {
        setFailure(outcomeSummary(submission.outcome, locale));
      } else if (submission.outcome) {
        setResult(outcomeSummary(submission.outcome, locale));
        if (submission.outcome.status === "network_joined") {
          setJoinPreview(null);
                setJoinExitConfirmed(false);
          setOpen(false);
        }
      } else if (submission.operation) {
        setFailure(operationFailureSummary(submission.operation, locale));
      } else {
        setFailure(label(locale, "common.operation_failed_generic"));
      }
    } catch (error) {
      setFailure(actionFailureMessage(error, locale));
    }
  }

  async function previewJoinAgain(): Promise<void> {
    if (!joinPreview || !previewJoinAction) {
      setFailure(label(locale, "join.action_unavailable"));
      return;
    }
    setErrors([]);
    setFailure("");
    setResult("");
    try {
      const submission = await onSubmit(
        previewJoinAction,
        { network_id: joinPreview.network_id },
        () => {},
      );
      if (submission.outcome?.status === "rejected") {
        setFailure(outcomeSummary(submission.outcome, locale));
      } else if (submission.outcome?.status === "network_join_preview") {
        setJoinPreview(submission.outcome.data);
            setJoinExitConfirmed(false);
        setOpen(true);
      } else if (submission.operation) {
        setFailure(operationFailureSummary(submission.operation, locale));
      } else {
        setFailure(label(locale, "common.operation_failed_generic"));
      }
    } catch (error) {
      setFailure(actionFailureMessage(error, locale));
    }
  }

  async function confirmInvitation(confirmValues: ActionValues): Promise<void> {
    const invitationExitMode = invitationPreview
      ? normalizeExitContributionMode(
          invitationPreview.terms.exit_contribution_mode,
          invitationPreview.terms.exit_contribution,
        )
      : "disabled";
    if (
      !invitationPreview ||
      invitationPreview.state !== "active" ||
      invitationHasExpired(invitationPreview.expires_at_unix_ms, Date.now()) ||
      !redeemInvitationAction ||
      invitationExitMode === "required_on_join" && !invitationExitConfirmed ||
      invitationRedeemBlockedReason ||
      redeemInvitationPending
    ) {
      return;
    }
    setErrors([]);
    setFailure("");
    setResult("");
    try {
      const submission = await onSubmit(
        redeemInvitationAction,
        confirmValues,
        () => {},
      );
      if (submission.outcome?.status === "rejected") {
        setFailure(outcomeSummary(submission.outcome, locale));
        if (
          submission.outcome.data.message_key === "invitation.error.expired"
        ) {
          setInvitationPreview({ ...invitationPreview, state: "expired", can_accept: false });
          setFailure("");
        } else if (
          submission.outcome.data.message_key === "invitation.error.connection_failed" ||
          submission.outcome.data.message_key === "invitation.error.join_config"
        ) {
          setInvitationPreview(null);
          setInvitationExitConfirmed(false);
          setInvitationAccepted(true);
        }
      } else if (submission.outcome) {
        setResult(
          invitationOutcomeSummary(submission.outcome, locale) ??
            outcomeSummary(submission.outcome, locale),
        );
        applyInvitationOutcome(submission.outcome);
        if (submission.outcome.status === "invitation_redeemed") {
          setOpen(false);
        }
      } else if (submission.operation) {
        setFailure(operationFailureSummary(submission.operation, locale));
      } else {
        setFailure(label(locale, "common.operation_failed_generic"));
      }
    } catch (error) {
      setFailure(actionFailureMessage(error, locale));
    }
  }

  async function retryInvitationPreview(): Promise<void> {
    const retryAction =
      action.id === "join_network" ? joinAction : previewInvitationAction;
    if (!retryAction) {
      setFailure(label(locale, "invitations.actions_unavailable"));
      return;
    }
    setErrors([]);
    setFailure("");
    setResult("");
    try {
      const submission = await onSubmit(
        retryAction,
        values,
        () => {},
      );
      if (submission.outcome?.status === "rejected") {
        setFailure(outcomeSummary(submission.outcome, locale));
      } else if (submission.outcome?.status === "invitation_preview") {
        applyInvitationOutcome(submission.outcome);
      } else if (submission.operation) {
        setFailure(operationFailureSummary(submission.operation, locale));
      } else {
        setFailure(label(locale, "common.operation_failed_generic"));
      }
    } catch (error) {
      setFailure(actionFailureMessage(error, locale));
    }
  }

  function returnToInvitationEdit(): void {
    setInvitationPreview(null);
    setInvitationExitConfirmed(false);
    setFailure("");
    setResult("");
    setOpen(true);
  }

  function handleJoinRequestsReviewed(ack: NodeJoinRequestReviewAck): void {
    setJoinRequests((current) => {
      if (!current) return current;
      const reviewed = new Map(
        ack.reviews.map((review) => [review.request_id, review]),
      );
      return {
        ...current,
        result: {
          ...current.result,
          requests: current.result.requests.map((request) => {
            const result = reviewed.get(request.request_id);
            return result
              ? {
                  ...request,
                  state: result.state,
                  revision: result.revision,
                }
              : request;
          }),
        },
      };
    });
  }

  function handleLifecycleChanged(change: MemberLifecycleChange): void {
    if (!networkMembersAction) return;
    void onSubmit(
      networkMembersAction,
      { network_id: change.network_id },
      () => {},
    )
      .then((submission) => {
        if (submission.outcome?.status === "network_members") {
          setNetworkMembers(submission.outcome.data);
          setResult(outcomeSummary(submission.outcome, locale));
        }
      })
      .catch(() => {
        // The next directory refresh keeps server truth; a failed refresh must
        // not close or corrupt the governance result already shown.
      });
  }

  function handleSubmit(event: FormEvent): void {
    event.preventDefault();
    if (blocked || pending) return;
    if (action.confirmation) {
      const validation = validateActionValues(action, values, locale);
      setErrors(validation);
      if (validation.length > 0) return;
      setConfirming(true);
      return;
    }
    void submit();
  }

  return (
    <article
      data-testid={`action-card-${action.id}`}
      className={
        action.backend_status === "unavailable"
          ? "action-card unavailable"
          : "action-card"
      }
    >
      {showHeader ? (
        <button
          type="button"
          className="action-card-head"
          aria-expanded={open}
          onClick={() => {
            if (open) {
              onClose();
            } else {
              setJoinRequests(null);
              setNetworkMembers(null);
              onOpen();
            }
          }}
        >
          <span>{label(locale, action.label_key)}</span>
          <ChevronRight
            className={open ? "action-chevron open" : "action-chevron"}
            size={16}
          />
        </button>
      ) : null}
      {result && !invitationPreview && !contextualList ? (
        <p className="form-success" role="status">
          {result}
        </p>
      ) : null}
      {profileOutcome ? (
        <div ref={profileResultRef} tabIndex={-1} role="group" aria-label={result}>
          <NetworkProfileResultCard outcome={profileOutcome} locale={locale} />
        </div>
      ) : null}
      {joinPreview ? (
        <JoinPreviewCard
          preview={joinPreview}
          locale={locale}
          exitContributionChecked={joinExitConfirmed}
          pending={joinPending}
          blockedReason={joinBlockedReason}
          onExitContributionCheckedChange={setJoinExitConfirmed}
          onPreviewAgain={() => void previewJoinAgain()}
          onConfirm={() => void confirmJoin()}
        />
      ) : null}
      {networkMembers && action.id === "list_network_members" ? (
        <MemberDirectoryCard
          directory={networkMembers}
          locale={locale}
          previewRemovalAction={previewMemberRemovalAction}
          changeLifecycleAction={changeMemberLifecycleAction}
          isActionPending={isActionPending}
          governanceBlockedReason={governanceBlockedReason}
          onSubmit={onSubmit}
          onLifecycleChanged={handleLifecycleChanged}
        />
      ) : null}
      {adminRecoveryStatus &&
      (action.id === "submit_admin_recovery" ||
        action.id === "get_admin_recovery_status" ||
        action.id === "revoke_admin_recovery" ||
        action.id === "execute_admin_recovery") ? (
        <AdminRecoveryStatusCard
          status={adminRecoveryStatus.status}
          refreshedAtUnixMs={adminRecoveryStatus.refreshedAtUnixMs}
          locale={locale}
        />
      ) : null}
      {adminRecoveries && action.id === "list_admin_recoveries" ? (
        <AdminRecoveryListCard
          items={adminRecoveries.items}
          loadedAtUnixMs={adminRecoveries.loadedAtUnixMs}
          locale={locale}
        />
      ) : null}
      {joinRequests ? (
        <JoinRequestListCard
          key={`${joinRequests.result.network_id}:${joinRequests.loadedAtUnixMs}`}
          result={joinRequests.result}
          locale={locale}
          loadedAtUnixMs={joinRequests.loadedAtUnixMs}
          reviewAction={reviewJoinRequestAction}
          batchReviewAction={batchReviewJoinRequestsAction}
          reviewBlockedReason={reviewBlockedReason}
          batchReviewBlockedReason={batchReviewBlockedReason}
          isActionPending={isActionPending}
          onSubmit={onSubmit}
          onReviewed={handleJoinRequestsReviewed}
        />
      ) : null}
      {issuedInvitation && action.id === "create_invitation" ? (
        (() => {
          const networkId = issuedInvitation.status.invitation.network_id;
          const networkName =
            snapshot.memberships?.find(
              (membership) => membership.network_id === networkId,
            )?.network_name ??
            snapshot.network_profiles?.find(
              (profile) => profile.network_id === networkId,
            )?.name ??
            selectedNetwork;
          const coordinatorUrl = snapshot.embedded_services?.find(
            (service) => service.network_name === networkName,
          )?.public_coordinator_url;
          return (
            <InvitationCodeCard
              issued={issuedInvitation}
              invitationLink={invitationShareLink(
                issuedInvitation,
                coordinatorUrl,
              )}
              locale={locale}
            />
          );
        })()
      ) : null}
      {invitations && action.id === "list_invitations" ? (
        <InvitationListCard
          invitations={invitations.items}
          loadedAtUnixMs={invitations.loadedAtUnixMs}
          locale={locale}
          statusAction={statusInvitationAction}
          revokeAction={revokeInvitationAction}
          statusBlockedReason={invitationStatusBlockedReason}
          revokeBlockedReason={invitationRevokeBlockedReason}
          isActionPending={isActionPending}
          onSubmit={onSubmit}
          onOutcome={applyInvitationOutcome}
        />
      ) : null}
      {invitationStatus &&
      (action.id === "get_invitation_status" ||
        action.id === "revoke_invitation") ? (
        <InvitationStatusCard
          status={invitationStatus.status}
          refreshedAtUnixMs={invitationStatus.refreshedAtUnixMs}
          locale={locale}
        />
      ) : null}
      {invitationPreview &&
      (action.id === "preview_invitation" || action.id === "join_network") ? (
        <InvitationPreviewCard
          key={invitationPreview.expires_at_unix_ms}
          preview={invitationPreview}
          locale={locale}
          exitContributionChecked={invitationExitConfirmed}
          localExitAvailable={
            localExitState(
              snapshot,
              invitationPreview.network_id,
              invitationPreview.network_name,
            ).supported
          }
          localExitEnabled={
            localExitState(
              snapshot,
              invitationPreview.network_id,
              invitationPreview.network_name,
            ).enabled
          }
          pending={redeemInvitationPending}
          blockedReason={invitationRedeemBlockedReason}
          sourceValues={values}
          onExitContributionCheckedChange={setInvitationExitConfirmed}
          onRetryPreview={() => void retryInvitationPreview()}
          onBackToEdit={returnToInvitationEdit}
          onConfirm={(confirmValues) => void confirmInvitation(confirmValues)}
        />
      ) : null}
      {(invitationPreview || invitationAccepted) && failure ? (
        <p className="form-error" role="alert">{failure}</p>
      ) : null}
      {open && contextualList ? (
        <div className="contextual-list-controls">
          {failure || errors.length || blocked ? (
            <p className="form-error" role="alert">{failure || errors.join(" · ") || confirmBlockedReason}</p>
          ) : null}
          {pending ? <span role="status">{label(locale, "common.operation_in_progress")}</span> : (
            <button type="button" className="secondary-button" disabled={Boolean(blocked || pending)}
              onClick={() => void submit()}>
              <RefreshCw size={16} aria-hidden="true" /> {label(locale, "common.refresh")}
            </button>
          )}
        </div>
      ) : null}
      {open && !contextualList && !invitationPreview && !invitationAccepted ? (
        <form className="action-form" onSubmit={handleSubmit} onInvalidCapture={(event) => {
          let details = (event.target as HTMLElement).closest("details");
          while (details) {
            details.open = true;
            details = details.parentElement?.closest("details") ?? null;
          }
        }}>
          {blocked ? (
            <div className="inline-notice warning">
              <ShieldAlert size={15} />
              <span>{confirmBlockedReason}</span>
            </div>
          ) : null}
          <div className="action-form-fields">
            {action.id === "preview_invitation" ? (
              <label className="form-field" htmlFor={`${id}-invitation-link`}>
                <span>{label(locale, "invitations.link")}</span>
                <input
                  id={`${id}-invitation-link`}
                  type="text"
                  value={String(values.invitation_link ?? "")}
                  required
                  autoComplete="off"
                  onChange={(event) => {
                    editedFields.current.add("invitation_link");
                    setValues((current) => ({
                      ...current,
                      invitation_link: event.target.value,
                    }));
                  }}
                />
              </label>
            ) : null}
            {basicFields.map(renderField)}
            {advancedFields.length ? (
              <AdvancedFields locale={locale}>
                <div className="form-grid">{advancedFields.map(renderField)}</div>
              </AdvancedFields>
            ) : null}
          </div>
          {errors.length > 0 ? (
            <ul className="form-errors" role="alert">
              {errors.map((error) => (
                <li key={error}>{error}</li>
              ))}
            </ul>
          ) : null}
          {failure ? (
            <p className="form-error" role="alert">
              {failure}
            </p>
          ) : null}
          {pending ? (
            <small className="control-reason" role="status">
              {label(locale, "common.control_pending")}
            </small>
          ) : null}
          <button
            className="primary-button"
            ref={formSubmitRef}
            type="submit"
            disabled={blocked || pending}
          >
            {pending
              ? label(locale, "common.operation_in_progress")
              : joiningByInvitation
                ? label(locale, "action.preview_invitation")
                : actionLabel}
          </button>
        </form>
      ) : null}

      {confirming ? (
        <ActionConfirmation
          action={action}
          locale={locale}
          targetName={lockedValues ? selectedNetwork : undefined}
          blockedReason={confirmBlockedReason}
          onClose={() => setConfirming(false)}
          onConfirm={() => {
            setConfirming(false);
            void submit();
          }}
          returnFocus={() => formSubmitRef.current?.focus()}
        />
      ) : null}
    </article>
  );
}

export function ActionPanel(props: ActionPanelProps) {
  const { actions, locale, isActionPending = () => false, onSubmit } = props;
  const governanceFreezeReason = coordinatorGovernanceFreezeReason(
    props.snapshot,
    props.selectedNetwork,
  );
  const governanceBlockedReason = coordinatorGovernanceReasonText(
    governanceFreezeReason,
    locale,
  );
  const governanceFreezeNotice = governanceFreezeReason ? (
    <div
      className="inline-notice danger"
      role="status"
      data-testid="coordinator-governance-frozen"
    >
      <ShieldAlert size={15} />
      <div>
        <strong>{label(locale, "coordinator_governance.frozen.title")}</strong>
        <span>{governanceBlockedReason}</span>
        <small>{label(locale, "coordinator_governance.frozen.recovery")}</small>
      </div>
    </div>
  ) : null;
  const [query, setQuery] = useState("");
  const [menuOpen, setMenuOpen] = useState(false);
  const [openActionId, setOpenActionId] = useState<string | null>(null);
  const [requestedCardKeys, setRequestedCardKeys] = useState<
    Record<string, number>
  >({});
  const [confirmation, setConfirmation] = useState<{
    actionId: string;
    values: ActionValues;
    opener: HTMLElement | null;
  } | null>(null);
  const [feedback, setFeedback] = useState<{ message: string; failed: boolean } | null>(null);
  const directInFlight = useRef(new Set<string>());
  const handledRequest = useRef<ActionPanelProps["requestedAction"]>(null);
  const commandSurfaceRef = useRef<HTMLDivElement>(null);
  const workspaceOpener = useRef<HTMLElement | null>(null);
  const groupHeadingId = useId();
  const menuId = useId();
  const hasIntegratedJoinReview = actions.some(
    (action) => action.id === "list_join_requests",
  );
  const renderedActions = actions.filter((action) => {
    if (action.id === "change_member_lifecycle") {
      // The directory supplies the selected member and the revision of that record.
      return false;
    }
    return !hasIntegratedJoinReview || (
      action.id !== "review_join_request" && action.id !== "batch_review_join_requests"
    );
  });
  const hasGovernanceBlockedAction = renderedActions.some((action) =>
    actionRequiresCoordinatorGovernance(action) &&
    !executionBlockReason(action, props.snapshot, props.selectedNetwork),
  );
  const visibleGovernanceFreezeNotice = props.showToolbar !== false &&
    !props.interactionBlocked && hasGovernanceBlockedAction
    ? governanceFreezeNotice
    : null;
  const commandPageId = props.pageId ?? inferCommandPageId(renderedActions);
  const primaryCandidate = commandPrimaryAction(
    commandPageId,
    renderedActions,
    props.snapshot,
  );
  const primaryAction =
    primaryCandidate && (props.pageId === "networks" || !actionBlockReason(primaryCandidate))
      ? primaryCandidate
      : undefined;
  const quickActions = (QUICK_ACTION_IDS[commandPageId] ?? []).flatMap(
    (actionId) => {
      if (actionId === primaryAction?.id) return [];
      const action = renderedActions.find(
        (candidate) => candidate.id === actionId,
      );
      return action && !actionBlockReason(action) ? [action] : [];
    },
  );
  const requested = props.requestedAction;
  const requestedEntry = renderedActions.find((action) => action.id === requested?.actionId);
  const requestedAction = requestedEntry && actionMode(requestedEntry) === "workspace"
    ? requested : null;
  const effectiveOpenActionId = requestedAction?.actionId ?? openActionId;
  const openAction = effectiveOpenActionId
    ? renderedActions.find((action) => action.id === effectiveOpenActionId)
    : undefined;
  const confirmAction = renderedActions.find((action) => action.id === confirmation?.actionId);

  function lockedActionValues(action: NodeUiAction): ActionValues | undefined {
    return props.networkTarget ? networkActionTarget(action, props.networkTarget) : undefined;
  }

  function actionMode(action: NodeUiAction): "workspace" | "confirm" | "direct" {
    if (action.id === "refresh_discovery_index" && props.snapshot.discovery_index?.index_url) {
      return "direct";
    }
    const locked = lockedActionValues(action);
    if (
      NETWORK_LIST_ACTIONS.has(action.id) || action.id === "preview_invitation" ||
      action.fields.some((field) => !Object.hasOwn(locked ?? {}, field.id))
    ) return "workspace";
    return action.confirmation ? "confirm" : "direct";
  }

  function governanceBlockReasonForAction(action: NodeUiAction): string {
    const values = {
      ...initialActionValues(action, props.snapshot, props.selectedNetwork),
      ...(props.networkTarget
        ? networkActionTarget(action, props.networkTarget)
        : {}),
    };
    return coordinatorGovernanceReasonText(
      coordinatorGovernanceFreezeReasonForAction(
        action,
        props.snapshot,
        props.selectedNetwork,
        values,
      ),
      locale,
    );
  }

  function actionBlockReason(action: NodeUiAction): string {
    if (props.interactionBlocked) {
      return label(
        locale,
        pageStateDefinition(props.interactionBlocked).titleKey,
      );
    }
    const executionBlocked = executionBlockReason(
      action,
      props.snapshot,
      props.selectedNetwork,
    );
    if (executionBlocked) return blockReasonText(executionBlocked, locale);
    const actionGovernanceBlockedReason =
      governanceBlockReasonForAction(action);
    if (actionGovernanceBlockedReason) return actionGovernanceBlockedReason;
    return "";
  }

  function closeWorkspace(): void {
    setOpenActionId(null);
    if (requestedAction) props.onRequestedActionOpened();
  }

  function openWorkspace(action: NodeUiAction): void {
    setOpenActionId(action.id);
    setMenuOpen(false);
    setQuery("");
  }

  function busyReason(action: NodeUiAction): string {
    return actionBlockReason(action) || (isActionPending(action)
      ? label(locale, "common.control_pending") : "");
  }

  async function execute(action: NodeUiAction, values: ActionValues): Promise<void> {
    if (busyReason(action) || directInFlight.current.has(action.id)) return;
    directInFlight.current.add(action.id);
    setFeedback(null);
    try {
      const { outcome, operation } = await onSubmit(action, values, () => {});
      const message = outcome ? outcomeSummary(outcome, locale) : operation
        ? operationFailureSummary(operation, locale)
        : label(locale, "common.operation_failed_generic");
      setFeedback({ message, failed: !outcome || outcome.status === "rejected" });
    } catch (error) {
      setFeedback({ message: actionFailureMessage(error, locale), failed: true });
    } finally {
      directInFlight.current.delete(action.id);
    }
  }

  function activate(action: NodeUiAction, requestedValues?: ActionValues, opener?: HTMLElement): void {
    if (actionMode(action) === "workspace") {
      workspaceOpener.current = opener ?? null;
      openWorkspace(action);
      return;
    }
    setMenuOpen(false);
    setQuery("");
    closeWorkspace();
    const blocked = busyReason(action);
    if (blocked) {
      setFeedback({ message: blocked, failed: true });
      return;
    }
    const values = {
      ...requestedValues,
      ...lockedActionValues(action),
      ...(action.id === "rotate_node_identity" && {
        expected_fingerprint: props.snapshot.identity?.public_key_fingerprint ?? "",
      }),
    };
    if (actionMode(action) === "confirm") {
      setConfirmation({ actionId: action.id, values, opener: opener ?? null });
    } else {
      void execute(action, values);
    }
  }

  // A shortcut may navigate first. Apply the destination's permission and scope checks.
  const activateRequest = useEffectEvent((request: NonNullable<typeof requested>, action: NodeUiAction) => {
    props.onRequestedActionOpened();
    const opener = document.activeElement;
    activate(action, request.values, opener instanceof HTMLElement ? opener : undefined);
  });
  useEffect(() => {
    if (!requested || !requestedEntry || requestedAction || handledRequest.current === requested) return;
    handledRequest.current = requested;
    activateRequest(requested, requestedEntry);
  }, [requested, requestedAction, requestedEntry]);

  useEffect(() => {
    if (!menuOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      if (!commandSurfaceRef.current?.contains(event.target as Node)) {
        setMenuOpen(false);
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => document.removeEventListener("pointerdown", onPointerDown);
  }, [menuOpen]);

  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !event.defaultPrevented) setMenuOpen(false);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [menuOpen]);

  function renderAction(action: NodeUiAction) {
    const requestId =
      props.requestedAction?.actionId === action.id
        ? (props.requestedAction.requestId ?? requestedCardKeys[action.id])
        : requestedCardKeys[action.id];
    const requestedValues = props.requestedAction?.actionId === action.id
      ? props.requestedAction.values : undefined;
    const networkId = NETWORK_LIST_ACTIONS.has(action.id)
      ? (requestedValues?.network_id ?? resolveNetworkMembershipId(props.snapshot.memberships, props.selectedNetwork))
      : null;
    const cardKey = `${action.id}:${requestId ?? ""}:${networkId ?? ""}`;
    return (
      <ActionCard
        key={cardKey}
        action={action}
        snapshot={props.snapshot}
        selectedNetwork={props.selectedNetwork}
        locale={locale}
        pending={isActionPending(action)}
        interactionBlocked={props.interactionBlocked}
        governanceBlockedReason={governanceBlockedReason}
        requested={props.requestedAction?.actionId === action.id}
        requestedValues={networkId ? { ...requestedValues, network_id: networkId } : requestedValues}
        lockedValues={lockedActionValues(action)}
        open={effectiveOpenActionId === action.id}
        showHeader={false}
        onOpen={() => setOpenActionId(action.id)}
        onClose={closeWorkspace}
        joinAction={actions.find(
          (candidate) => candidate.id === "join_network",
        )}
        joinPending={actions.some((candidate) => candidate.id === "join_network" && isActionPending(candidate))}
        previewJoinAction={actions.find(
          (candidate) => candidate.id === "preview_join_network",
        )}
        statusInvitationAction={actions.find(
          (candidate) => candidate.id === "get_invitation_status",
        )}
        revokeInvitationAction={actions.find(
          (candidate) => candidate.id === "revoke_invitation",
        )}
        redeemInvitationAction={actions.find(
          (candidate) => candidate.id === "redeem_invitation",
        )}
        redeemInvitationPending={actions.some((candidate) => candidate.id === "redeem_invitation" && isActionPending(candidate))}
        previewInvitationAction={actions.find(
          (candidate) => candidate.id === "preview_invitation",
        )}
        isActionPending={isActionPending}
        reviewJoinRequestAction={actions.find(
          (candidate) => candidate.id === "review_join_request",
        )}
        batchReviewJoinRequestsAction={actions.find(
          (candidate) => candidate.id === "batch_review_join_requests",
        )}
        previewMemberRemovalAction={actions.find(
          (candidate) => candidate.id === "preview_member_removal",
        )}
        changeMemberLifecycleAction={actions.find(
          (candidate) => candidate.id === "change_member_lifecycle",
        )}
        networkMembersAction={actions.find(
          (candidate) => candidate.id === "list_network_members",
        )}
        adminRecoveryStatusAction={actions.find(
          (candidate) => candidate.id === "get_admin_recovery_status",
        )}
        onRequestedActionOpened={() => {
          setOpenActionId(action.id);
          if (props.requestedAction?.requestId) {
            const requestId = props.requestedAction.requestId;
            setRequestedCardKeys((current) => ({
              ...current,
              [action.id]: requestId,
            }));
          }
          props.onRequestedActionOpened();
        }}
        onSubmit={onSubmit}
      />
    );
  }

  const normalizedQuery = query.trim().toLocaleLowerCase(locale);
  const matchingActions = normalizedQuery
    ? renderedActions.filter((action) =>
        [
          label(locale, action.label_key),
          label(locale, action.group_label_key),
        ].some((text) =>
          text.toLocaleLowerCase(locale).includes(normalizedQuery),
        ),
      )
    : renderedActions;
  const menuGroups = props.actionGroups.flatMap((group) => {
    const groupActions = matchingActions.filter(
      (action) => action.group === group,
    );
    return groupActions.length
      ? [
          {
            group,
            heading: label(locale, groupActions[0].group_label_key),
            actions: groupActions,
          },
        ]
      : [];
  });
  const knownGroups = new Set(props.actionGroups);
  const uncategorized = matchingActions.filter(
    (action) => !knownGroups.has(action.group),
  );

  function commandButton(
    action: NodeUiAction,
    className: string,
    iconOnly = false,
  ): JSX.Element {
    const blockedReason = actionBlockReason(action);
    const mode = actionMode(action);
    return (
      <button
        key={action.id}
        type="button"
        className={className}
        disabled={Boolean(blockedReason || isActionPending(action))}
        title={blockedReason || (iconOnly ? label(locale, action.label_key) : undefined)}
        aria-label={iconOnly ? label(locale, action.label_key) : undefined}
        aria-haspopup={mode === "direct" ? undefined : "dialog"}
        aria-busy={isActionPending(action) || undefined}
        onClick={(event) => activate(action, undefined, event.currentTarget)}
      >
        {iconOnly ? commandActionIcon(action.id) : null}
        {iconOnly ? null : <span>{label(locale, action.label_key)}</span>}
        {!iconOnly && mode === "workspace" ? <ChevronRight size={15} aria-hidden="true" /> : null}
      </button>
    );
  }

  function menuItem(action: NodeUiAction, editIndex = false): JSX.Element {
    const blockedReason = actionBlockReason(action);
    const disabled = Boolean(blockedReason || isActionPending(action));
    const opensDialog = editIndex || actionMode(action) !== "direct";
    return (
      <button
        type="button"
        role="menuitem"
        className="page-command-menu-item"
        key={editIndex ? `${action.id}-edit` : action.id}
        disabled={disabled}
        aria-disabled={disabled}
        aria-haspopup={opensDialog ? "dialog" : undefined}
        title={blockedReason || undefined}
        onClick={(event) => editIndex ? openWorkspace(action) : activate(action, undefined, event.currentTarget)}
      >
        <span className="page-command-menu-icon">
          {commandActionIcon(action.id)}
        </span>
        <span className="page-command-menu-copy">
          <strong>{label(locale, editIndex ? "discovery.action.refresh_custom" : action.label_key)}</strong>
          {blockedReason ? <small>{blockedReason}</small> : null}
        </span>
      </button>
    );
  }

  function menuItems(action: NodeUiAction): JSX.Element[] {
    return action.id === "refresh_discovery_index" && actionMode(action) === "direct"
      ? [menuItem(action), menuItem(action, true)] : [menuItem(action)];
  }

  const surface = (
    <div
      className="page-command-surface"
      ref={commandSurfaceRef}
      aria-label={label(locale, "common.actions_panel_title")}
      data-testid="page-command-surface"
    >
      {props.showToolbar !== false && renderedActions.length > 0 ? (
        <div className="page-command-toolbar" role="toolbar">
          {primaryAction && !openAction
            ? commandButton(
                primaryAction,
                "primary-button page-command-primary",
              )
            : null}
          {quickActions.map((action) =>
            commandButton(action, "icon-button page-command-icon", true),
          )}
          {props.pageId !== "networks" || !primaryAction || renderedActions.length > 1 ? (
            <button
              type="button"
              className="icon-button page-command-more"
              aria-label={label(locale, "common.more_actions")}
              aria-expanded={menuOpen}
              aria-controls={menuId}
              onClick={() => setMenuOpen((current) => !current)}
            >
              <MoreHorizontal size={17} />
            </button>
          ) : null}
        </div>
      ) : null}
      {visibleGovernanceFreezeNotice}
      {feedback ? (
        <div className={`page-command-feedback ${feedback.failed ? "form-error" : "form-success"}`} role={feedback.failed ? "alert" : "status"}>
          <span>{feedback.message}</span>
          <button type="button" className="icon-button" aria-label={label(locale, "common.close")} onClick={() => setFeedback(null)}>
            <X size={14} aria-hidden="true" />
          </button>
        </div>
      ) : null}
      {props.operation ? (
        <OperationStatusCard
          operation={props.operation}
          locale={locale}
          onCancel={props.onCancel}
          onRetry={props.onRetryOperation
            ? () => props.onRetryOperation!(props.operation!.operation_id)
            : undefined}
        />
      ) : null}
      {menuOpen ? (
        <div
          className="page-command-menu"
          id={menuId}
          role="menu"
          aria-label={label(locale, "common.actions_panel_title")}
        >
          <label className="action-search">
            <Search size={15} aria-hidden="true" />
            <input
              type="search"
              value={query}
              aria-label={label(locale, "common.actions_search_placeholder")}
              placeholder={label(locale, "common.actions_search_placeholder")}
              onChange={(event) => setQuery(event.target.value)}
            />
            {query ? (
              <button
                type="button"
                className="icon-button"
                aria-label={label(locale, "common.actions_search_clear")}
                onClick={() => setQuery("")}
              >
                <X size={14} />
              </button>
            ) : null}
          </label>
          {matchingActions.length === 0 ? (
            <p className="empty-copy" role="status">
              {label(locale, "common.actions_no_results")}
            </p>
          ) : (
            <div className="page-command-menu-groups">
              {menuGroups.map((group) => (
                <section
                  key={group.group}
                  className="page-command-menu-group"
                  aria-labelledby={`${groupHeadingId}-${group.group}`}
                >
                  <h2 id={`${groupHeadingId}-${group.group}`}>
                    {group.heading}
                  </h2>
                  {group.actions.flatMap(menuItems)}
                </section>
              ))}
              {uncategorized.length ? (
                <section
                  className="page-command-menu-group"
                  aria-labelledby={`${groupHeadingId}-other`}
                >
                  <h2 id={`${groupHeadingId}-other`}>
                    {label(locale, "common.actions_unavailable_heading")}
                  </h2>
                  {uncategorized.flatMap(menuItems)}
                </section>
              ) : null}
            </div>
          )}
        </div>
      ) : null}
    </div>
  );

  return (
    <>
      {surface}
      {confirmAction && confirmation ? (
        <ActionConfirmation
          action={confirmAction}
          locale={locale}
          targetName={props.networkTarget?.name}
          blockedReason={busyReason(confirmAction)}
          onClose={() => setConfirmation(null)}
          onConfirm={() => {
            setConfirmation(null);
            void execute(confirmAction, confirmation.values);
          }}
          returnFocus={() => {
            if (confirmation.opener?.isConnected) confirmation.opener.focus();
            else commandSurfaceRef.current?.querySelector<HTMLButtonElement>(".page-command-more")?.focus();
          }}
        />
      ) : null}
      {openAction ? (
        <Dialog.Root open onOpenChange={(open) => { if (!open) closeWorkspace(); }}>
          <Dialog.Portal>
            <Dialog.Overlay className="action-workspace-overlay" />
            <Dialog.Content
              className="action-workspace"
              aria-modal="true"
              aria-describedby={undefined}
              onOpenAutoFocus={() => {
                if (!workspaceOpener.current && document.activeElement instanceof HTMLElement) {
                  workspaceOpener.current = document.activeElement;
                }
              }}
              onCloseAutoFocus={(event) => {
                event.preventDefault();
                const opener = workspaceOpener.current;
                workspaceOpener.current = null;
                if (opener?.isConnected && opener !== document.body) opener.focus();
                else commandSurfaceRef.current?.querySelector<HTMLButtonElement>(".page-command-more")?.focus();
              }}
            >
              <header className="action-workspace-heading">
                <div>
                  <span>{label(locale, openAction.group_label_key)}{props.networkTarget ? ` · ${props.networkTarget.name}` : ""}</span>
                  <Dialog.Title>{label(locale, openAction.label_key)}</Dialog.Title>
                </div>
                <Dialog.Close asChild>
                  <button type="button" className="icon-button" aria-label={label(locale, "common.close")}>
                    <X size={17} />
                  </button>
                </Dialog.Close>
              </header>
              <div className="action-workspace-body">{renderAction(openAction)}</div>
            </Dialog.Content>
          </Dialog.Portal>
        </Dialog.Root>
      ) : null}
    </>
  );
}
