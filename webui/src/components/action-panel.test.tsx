import {
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18nCatalog from "../../../crates/common/assets/i18n.json";
import manifestFixture from "../../../contracts/typescript/fixtures/node-manifest.json";
import productFixture from "../../../contracts/typescript/fixtures/product-visual-snapshot.json";
import type {
  CoordinatorCandidateStatus,
  CoordinatorEmergencyState,
  InvitationPreview,
  MemberLifecycleChange,
  MemberRemovalPreview,
  InvitationStatusView,
  IssuedInvitation,
  JoinRequest,
  NetworkMemberDirectory,
  NetworkProfileProjections,
  NetworkPublicProfileDocument,
  NodeCommandOutcome,
  NodeNetworkJoinPreview,
  NodeOperationSnapshot,
  NodeSnapshot,
  NodeUiAction,
  NodeUiManifest,
} from "../../../contracts/typescript/node-contract-v1";
import { buildCommand, type ActionValues } from "../contract/invariants";
import type { PageStateKind } from "../state-matrix";
import { installTestI18nRuntime } from "../test/runtime";
import { ActionPanel, type ActionSubmission } from "./action-panel";

const manifest = manifestFixture as NodeUiManifest;
const actionGroups = manifest.action_groups;
const fixtureSnapshot = productFixture.snapshot as NodeSnapshot;
const snapshot: NodeSnapshot = {
  ...fixtureSnapshot,
  embedded_services: (fixtureSnapshot.embedded_services ?? []).map((service) => ({
    ...service,
    public_coordinator_url: "ws://coordinator.example.test:29666",
    coordinator_candidates: {
      network_id: `net_${service.network_name}`,
      generated_at_unix_ms: 1_700_000_000_000,
      config_state: "current",
      candidates: [],
      config: null,
      current_leader: null,
      latest_term: null,
      control_plane: {
        state: "available",
        governance_writable: true,
        reason_code: "coordinator.control_plane.available",
        quorum: {
          received_votes: 2,
          required_votes: 2,
          participant_count: 3,
        },
      },
      emergency: "none",
    },
  })),
};

function manifestAction(id: string): NodeUiAction {
  const action = manifest.pages
    .flatMap((page) => page.actions)
    .find((candidate) => candidate.id === id);
  if (!action) throw new Error(`manifest action not found: ${id}`);
  return action;
}

type CoordinatorGovernanceFixtureStatus =
  | CoordinatorEmergencyState
  | "status_missing"
  | "control_plane_not_writable"
  | "emergency_leader_active";

function coordinatorGovernanceSnapshot(
  status: CoordinatorGovernanceFixtureStatus,
): NodeSnapshot {
  const service = {
    network_name: "home",
    status: "running" as const,
  };
  if (status === "status_missing") {
    return { ...snapshot, embedded_services: [service] };
  }
  const emergency: CoordinatorEmergencyState =
    status === "no_candidates_configured" ||
    status === "configuration_pending" ||
    status === "configuration_expired" ||
    status === "all_candidates_unavailable"
      ? status
      : "none";
  const coordinatorStatus: CoordinatorCandidateStatus = {
    network_id: "net_stable_home",
    generated_at_unix_ms: 1_700_000_000_000,
    config_state:
      status === "configuration_pending"
        ? "pending"
        : status === "configuration_expired"
          ? "expired"
          : status === "no_candidates_configured"
            ? "missing"
            : "current",
    candidates: [],
    config: null,
    current_leader: null,
    latest_term: null,
    control_plane: {
      state: status === "control_plane_not_writable" ? "read_only" : "available",
      governance_writable: status === "none",
      reason_code:
        status === "control_plane_not_writable"
          ? "coordinator.control_plane.no_leader"
          : "coordinator.control_plane.available",
      quorum: {
        received_votes: 2,
        required_votes: 2,
        participant_count: 3,
      },
    },
    emergency,
    emergency_leader:
      status === "emergency_leader_active"
        ? {
            network_id: "net_stable_home",
            leader: "node_emergency",
            emergency_epoch: 3,
            candidate_config_revision: 7,
            unavailable_candidates: ["node_candidate"],
            issued_at_unix_ms: 1_700_000_000_000,
            expires_at_unix_ms: 1_700_000_030_000,
            hard_expires_at_unix_ms: 1_700_000_300_000,
            state: "active",
            remaining_ms: 20_000,
            runtime_coordination_allowed: true,
            governance_writable: false,
            data_plane_allowed: true,
            health_checks_allowed: true,
            allowed_writes: [],
          }
        : null,
  };
  return {
    ...snapshot,
    embedded_services: [
      { ...service, coordinator_candidates: coordinatorStatus },
    ],
  };
}
const restart = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "restart_node") as NodeUiAction;
const rotate = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "rotate_node_identity") as NodeUiAction;
const previewProfile = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "preview_network_profile") as NodeUiAction;
const updateProfile = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "update_network_profile") as NodeUiAction;
const previewJoin = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "preview_join_network") as NodeUiAction;
const joinNetwork = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "join_network") as NodeUiAction;
const leaveNetwork = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "leave_network") as NodeUiAction;
const exitNodeActions = manifest.pages.find(
  (page) => page.id === "exit_node",
)!.actions;
const setLocalExitCapability = exitNodeActions.find(
  (action) => action.id === "set_local_exit_capability",
) as NodeUiAction;
const setExitNodeRole = exitNodeActions.find(
  (action) => action.id === "set_exit_node_role",
) as NodeUiAction;
const listJoinRequests = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "list_join_requests") as NodeUiAction;
const listNetworkMembers = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "list_network_members") as NodeUiAction;
const reviewJoinRequest = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "review_join_request") as NodeUiAction;
const batchReviewJoinRequests = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "batch_review_join_requests") as NodeUiAction;
const submitJoinRequest = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "submit_join_request") as NodeUiAction;
const createInvitation = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "create_invitation") as NodeUiAction;
const listInvitations = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "list_invitations") as NodeUiAction;
const getInvitationStatus = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "get_invitation_status") as NodeUiAction;
const revokeInvitation = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "revoke_invitation") as NodeUiAction;
const previewInvitation = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "preview_invitation") as NodeUiAction;
const redeemInvitation = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "redeem_invitation") as NodeUiAction;
const getCoordinatorCandidates = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "get_coordinator_candidates") as NodeUiAction;
const publishCoordinatorDeclaration = manifest.pages
  .flatMap((page) => page.actions)
  .find((action) => action.id === "publish_coordinator_candidate_declaration") as NodeUiAction;
const joinRequestReviewActions = [
  listJoinRequests,
  reviewJoinRequest,
  batchReviewJoinRequests,
];
const currentFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const nextFingerprint = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const editedFingerprint = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
const memberDirectory: NetworkMemberDirectory = {
  network_id: "net_stable_home",
  generated_at_unix_ms: 1_700_000_100_000,
  viewer_role: "owner",
  can_manage_members: true,
  members: [
    {
      node_id: "node-000",
      display_name: "Alpha owner",
      identity_fingerprint: currentFingerprint,
      role: "owner",
      groups: ["owner"],
      capabilities: ["coordinator", "file"],
      status: "active",
      lifecycle_state: "active",
      revision: 3,
      access_epoch: 2,
      presence: {
        state: "online",
        source: "live_session",
        observed_at_unix_ms: 1_700_000_095_000,
      },
      joined_at_unix_ms: 1_700_000_000_000,
    },
  ],
};
const identitySnapshot: NodeSnapshot = {
  ...snapshot,
  identity: {
    node_id: "node-current",
    display_name: "Current node",
    public_key_fingerprint: currentFingerprint,
    created_at_unix_ms: 1_700_000_000_000,
  },
};

const invitationCode = `fkinv_${"A".repeat(43)}`;
const invitationNetworkId = "net_stable_home";
const invitationCoordinatorUrl = "wss://coordinator.example.test/signaling";
const invitationLink = new URL("fk://invite");
invitationLink.searchParams.set("network_id", invitationNetworkId);
invitationLink.searchParams.set(
  "coordinator_url",
  invitationCoordinatorUrl,
);
invitationLink.searchParams.set("code", invitationCode);
const invitationId = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const invitationCreatedAt = 1_700_000_000_000;
const invitationStatus: InvitationStatusView = {
  invitation: {
    invitation_id: invitationId,
    network_id: invitationNetworkId,
    created_by: "node-owner",
    role: "member",
    capabilities: ["file"],
    max_uses: 2,
    used_count: 0,
    created_at_unix_ms: invitationCreatedAt,
    expires_at_unix_ms: invitationCreatedAt + 3_600_000,
    revision: 3,
  },
  state: "active",
  remaining_uses: 2,
};
const issuedInvitation: IssuedInvitation = {
  code: invitationCode,
  status: invitationStatus,
};
const invitationPreview: InvitationPreview = {
  invitation_id: invitationId,
  invitation_revision: 3,
  network_id: invitationNetworkId,
  network_name: "home",
  network_revision: 8,
  role: "member",
  capabilities: ["file"],
  remaining_uses: 2,
  expires_at_unix_ms: invitationCreatedAt + 3_600_000,
  state: "active",
  terms: {
    network_policy_revision: 4,
    privacy_policy_revision: 3,
    exit_contribution: "not_required",
    member_limit: 16,
  },
  terms_hash: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
  preview_digest: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
  permission_changes: ["role.member", "capability.file", "File access is limited to shared folders"],
  creates_permanent_membership: false,
  requires_recent_reauthentication: true,
  can_accept: true,
  denial_key: null,
};

const publicProfile: NetworkPublicProfileDocument = {
  schema_version: 1,
  network_id: "net_stable_home",
  public_key: "network-public-key",
  owner: "node-owner",
  name: "home",
  purpose: "Family devices across two homes",
  icon: "home.router_2",
  language: "zh-CN",
  region: "CN",
  tags: ["family", "smart-home"],
  capability_declarations: ["relay"],
  visibility: "unlisted",
  join_mode: "invite_only",
  revision: 4,
  issued_at_unix_ms: 1_700_000_000_000,
  expires_at_unix_ms: 1_700_086_400_000,
};

const profileProjections: NetworkProfileProjections = {
  public_card: {
    candidate: publicProfile,
    currently_published: {
      document: { ...publicProfile, revision: 3 },
      signature: "signature",
    },
    withheld_categories: [
      "member_identity",
      "address",
      "topology",
      "activity",
      "invitation",
      "private_key",
    ],
  },
  member_view: {
    profile: publicProfile,
    member_count: 3,
    administrator_count: 1,
  },
  administrator_view: {
    profile: publicProfile,
    member_count: 3,
    administrator_count: 1,
    revision: 4,
    policy_revision: 2,
  },
  local_secret: {
    identity_present: true,
    secret_material_included: false,
    public_key_fingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    storage: "identity-keychain",
  },
};

const profileSnapshot: NodeSnapshot = {
  ...snapshot,
  network_profiles: [
    {
      name: "home",
      network_id: "net_stable_home",
      purpose: publicProfile.purpose,
      icon: publicProfile.icon,
      language: publicProfile.language,
      region: publicProfile.region,
      tags: publicProfile.tags,
      capability_declarations: publicProfile.capability_declarations,
      visibility: publicProfile.visibility,
      join_mode: publicProfile.join_mode,
      exit_contribution: "not_required",
      exit_contribution_scope: "not_applicable",
      exit_contribution_mode: "disabled",
      revision: publicProfile.revision,
      policy_revision: 2,
      signed_profile: {
        schema_version: 1,
        issued_at_unix_ms: publicProfile.issued_at_unix_ms,
        expires_at_unix_ms: publicProfile.expires_at_unix_ms,
      },
    },
  ],
};

const joinPreview: NodeNetworkJoinPreview = {
  network_id: "network-family",
  network_name: "family",
  public_key: "network-public-key",
  owner: "owner-family",
  administrators: ["admin-one", "admin-two"],
  discovery_revision: 7,
  network_policy_revision: 4,
  privacy_policy_revision: 3,
  join_mode: "open",
  visibility: "public",
  capability_summary: ["relay"],
  endpoints: [
    { host: "relay.example.test", port: 443, transport: "websocket" },
  ],
  member_count: 8,
  member_limit: 16,
  exit_contribution: "required",
  exit_contribution_scope: "joining_members",
  exit_contribution_mode: "required_on_join",
  exit_contribution_purpose_key: "join.exit.disclosure.purpose",
  exit_contribution_bandwidth_impact_key: "join.exit.disclosure.bandwidth",
  exit_contribution_traffic_impact_key: "join.exit.disclosure.traffic",
  exit_contribution_logging_boundary_key: "join.exit.disclosure.logging",
  exit_contribution_operational_impact_key:
    "join.exit.disclosure.operational_impact",
  exit_contribution_disable_key: "join.exit.disclosure.disable",
  local_exit_available: true,
  local_exit_enabled: false,
  can_join_without_local_exit: false,
  join_requires_exit_consent: true,
  privacy_changes: ["Operators can observe connection metadata"],
  already_member: false,
  can_join: true,
  blocked_reason_key: null,
  terms_hash: "terms-hash-family",
  preview_digest: "preview-digest-family",
  issued_at_unix_ms: 1_700_000_000_000,
  expires_at_unix_ms: 1_700_086_400_000,
  locally_contributed_capabilities: [],
  contribution_policy_key: "join.contribution.local_control",
};

const joinPreviewOutcome = {
  status: "network_join_preview" as const,
  data: joinPreview,
};

const joinedOutcome = {
  status: "network_joined" as const,
  data: {
    config_saved: true,
    idempotent: false,
    membership: {
      network_id: "network-family",
      network_name: "family",
      node_id: "node-current",
      role: "member",
      state: "accepted",
      local_policy_revision: 1,
      acknowledged_at_unix_ms: 1_700_000_000_123,
      created_at_unix_ms: 1_700_000_000_000,
      updated_at_unix_ms: 1_700_000_000_123,
    },
    snapshot,
    started: true,
  },
};

const joinRequest: JoinRequest = {
  schema_version: 1,
  request_id: `join_${"A".repeat(43)}`,
  network_id: "net_stable_home",
  applicant: {
    node_id: `node_${"B".repeat(43)}`,
    display_name: "Branch office router",
    public_key_fingerprint: "SHA256:branch-office-public-key",
  },
  reason: "Connect the branch office devices to the family network.",
  reason_visibility: "owners_and_administrators",
  state: "pending",
  revision: 3,
  terms: {
    network_policy_revision: 4,
    privacy_policy_revision: 2,
    exit_contribution: "required",
    member_limit: 16,
  },
  grant_preview: {
    role: "member",
    capabilities: ["relay", "file"],
    exit_contribution: "required",
    file_access: true,
    grants_data_plane_access: true,
  },
  created_at_unix_ms: 1_700_000_000_000,
  updated_at_unix_ms: 1_700_000_100_000,
  expires_at_unix_ms: Date.now() + 12 * 60 * 60 * 1_000,
  reason_retention_until_unix_ms: 1_703_000_000_000,
};

const joinRequestsOutcome = {
  status: "join_requests" as const,
  data: {
    network_id: "net_stable_home",
    requests: [joinRequest],
  },
};

const profileWarnings = [
  {
    code: "capability_not_observed" as const,
    field: "capability_declarations",
    capability: "relay" as const,
    message: "Relay capability has not been observed",
  },
  {
    code: "profile_expired" as const,
    field: "expires_at_unix_ms",
    message: "The published profile has expired",
  },
];

const profilePreviewOutcome = {
  status: "network_profile_preview" as const,
  data: {
    network_name: "home",
    expected_revision: 3,
    current_revision: 4,
    candidate_revision: 5,
    conflict: true,
    can_apply: false,
    projections: profileProjections,
    diff: [
      { path: "purpose", before: "Old purpose", after: publicProfile.purpose },
      { path: "tags", before: null, after: "family,smart-home" },
    ],
    warnings: profileWarnings,
  },
};

const profileUpdateOutcome = {
  status: "network_profile_updated" as const,
  data: {
    network_name: "home",
    revision: 5,
    previous_revision: 4,
    applied_at_unix_ms: 1_700_000_100_000,
    changed_paths: ["purpose", "tags"],
    signed_profile: {
      document: { ...publicProfile, revision: 5 },
      signature: "signature",
    },
    projections: {
      ...profileProjections,
      public_card: {
        ...profileProjections.public_card,
        candidate: { ...publicProfile, revision: 5 },
      },
    },
    warnings: profileWarnings,
    audit_action: "network.profile.update",
  },
};

function actionButtonName(action: NodeUiAction): string {
  return `translated:${action.label_key}`;
}

function actionSubmitButton(action: NodeUiAction): HTMLElement {
  return within(screen.getByTestId(`action-card-${action.id}`))
    .getAllByRole("button", { name: actionButtonName(action) })
    .find((button) => !button.hasAttribute("aria-expanded"))!;
}

async function openCommandMenu(
  user: ReturnType<typeof userEvent.setup>,
): Promise<HTMLElement> {
  const menuButton = screen.getByRole("button", {
    name: "translated:common.more_actions",
  });
  if (menuButton.getAttribute("aria-expanded") !== "true") {
    await user.click(menuButton);
  }
  return screen.getByRole("menu");
}

async function commandMenuItem(
  user: ReturnType<typeof userEvent.setup>,
  action: NodeUiAction,
): Promise<HTMLElement> {
  const menu = await openCommandMenu(user);
  return waitFor(() => {
    const item = within(menu)
      .getAllByRole("menuitem")
      .find((candidate) =>
        candidate.textContent?.includes(actionButtonName(action)),
      );
    if (!item) throw new Error(`action menu item not found: ${action.id}`);
    return item;
  });
}

async function openAction(
  user: ReturnType<typeof userEvent.setup>,
  action: NodeUiAction,
): Promise<HTMLElement> {
  await user.click(await commandMenuItem(user, action));
  return screen.findByTestId(`action-card-${action.id}`);
}

const confirmationButtonName = "translated:common.confirm_action";

function renderPanel(
  interactionBlocked: PageStateKind | null,
  onSubmit = vi.fn(async (): Promise<ActionSubmission> => ({
    outcome: { status: "completed", data: {} } as unknown as NodeCommandOutcome,
  })),
) {
  return render(
    <ActionPanel
      actions={[restart]}
      actionGroups={actionGroups}
      snapshot={snapshot}
      selectedNetwork=""
      locale="zh-CN"
      pendingAction={null}
      interactionBlocked={interactionBlocked}
      requestedAction={null}
      operation={null}
      onRequestedActionOpened={() => {}}
      onCancel={vi.fn(async () => {})}
      onSubmit={onSubmit}
    />,
  );
}

beforeEach(() => {
  installTestI18nRuntime();
});

afterEach(() => {
  cleanup();
});

describe("action panel command lifecycle gates", () => {
  it("disables Start node while running and explains the state gate", async () => {
    const user = userEvent.setup();
    const runtimeActions = manifest.pages.find(
      (page) => page.id === "node_runtime",
    )!.actions;
    render(
      <ActionPanel
        actions={runtimeActions}
        actionGroups={actionGroups}
        pageId="node_runtime"
        snapshot={snapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: { status: "completed", data: {} } as NodeCommandOutcome,
        }))}
      />,
    );

    await user.click(
      screen.getByRole("button", {
        name: "translated:common.more_actions",
      }),
    );
    const startLabel = screen.getByText("translated:action.start_node");
    const startItem = startLabel.closest("button");
    expect(startItem).toBeDisabled();
    expect(startItem).toHaveTextContent("translated:blocked.node_not_stopped");

    await user.click(startItem!);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("action-card-start_node"),
    ).not.toBeInTheDocument();
  });
});

describe("action panel Exit confirmations", () => {
  it("requires confirmation before changing the local Exit capability", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(async (): Promise<ActionSubmission> => ({
      outcome: {
        status: "completed",
        data: {},
      } as unknown as NodeCommandOutcome,
    }));
    render(
      <ActionPanel
        actions={[setLocalExitCapability]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("set_local_exit_capability"));
    const enabled = screen.getByRole("checkbox", {
      name: "translated:field.enabled",
    });
    expect(enabled).not.toBeChecked();
    await user.click(enabled);
    await user.click(actionSubmitButton(setLocalExitCapability));

    expect(onSubmit).not.toHaveBeenCalled();
    const dialog = await screen.findByTestId("action-confirmation");
    expect(dialog).toHaveTextContent(
      "translated:confirm.set_local_exit_capability.title",
    );
    expect(dialog).toHaveTextContent(
      "translated:confirm.set_local_exit_capability.consequence",
    );
    await user.click(
      within(dialog).getByRole("button", {
        name: confirmationButtonName,
      }),
    );

    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    expect(onSubmit).toHaveBeenCalledWith(
      setLocalExitCapability,
      { enabled: true },
      expect.any(Function),
    );
  });

  it("confirms the selected network and role before enabling Exit", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(async (): Promise<ActionSubmission> => ({
      outcome: {
        status: "completed",
        data: {},
      } as unknown as NodeCommandOutcome,
    }));
    render(
      <ActionPanel
        actions={[setExitNodeRole]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("set_exit_node_role"));
    expect(screen.getByLabelText("translated:field.network_name")).toHaveValue(
      "home",
    );
    expect(screen.getByLabelText("translated:field.role")).toHaveValue(
      "exit_node",
    );
    const enabled = screen.getByRole("checkbox", {
      name: "translated:field.enabled",
    });
    expect(enabled).not.toBeChecked();
    await user.click(enabled);
    await user.click(actionSubmitButton(setExitNodeRole));

    expect(onSubmit).not.toHaveBeenCalled();
    const dialog = await screen.findByTestId("action-confirmation");
    expect(dialog).toHaveTextContent(
      "translated:confirm.set_exit_node_role.title",
    );
    expect(dialog).toHaveTextContent(
      "translated:confirm.set_exit_node_role.consequence",
    );
    await user.click(
      within(dialog).getByRole("button", {
        name: confirmationButtonName,
      }),
    );

    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    expect(onSubmit).toHaveBeenCalledWith(
      setExitNodeRole,
      { network_name: "home", role: "exit_node", enabled: true },
      expect.any(Function),
    );
  });
});

describe("action panel interaction gate", () => {
  it("disables an open confirmation and explains a newly blocked page", async () => {
    const user = userEvent.setup();
    const view = renderPanel(null);

    await user.click(await commandMenuItem(user, restart));
    expect(screen.queryByTestId("action-card-restart_node")).not.toBeInTheDocument();

    const dialog = await screen.findByTestId("action-confirmation");
    const confirm = within(dialog).getByRole("button", {
      name: confirmationButtonName,
    });
    expect(confirm).toBeEnabled();
    expect(
      within(dialog).getByText("translated:confirm.reauthentication_required"),
    ).toBeInTheDocument();

    view.rerender(
      <ActionPanel
        actions={[restart]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked="stale"
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: { status: "completed", data: {} } as NodeCommandOutcome,
        }))}
      />,
    );

    expect(confirm).toBeDisabled();
    expect(within(dialog).getByRole("status")).toHaveTextContent(
      "translated:state.stale.title",
    );
  });
});

describe("action panel Coordinator governance gate", () => {
  const governanceWriteActions = [
    "change_member_lifecycle",
    "create_invitation",
    "update_coordinator_candidates",
    "apply_configuration",
    "rotate_node_identity",
  ].map(manifestAction);

  it("does not add governance noise to an empty action panel", () => {
    render(
      <ActionPanel
        actions={[]}
        actionGroups={actionGroups}
        snapshot={coordinatorGovernanceSnapshot("status_missing")}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: { status: "completed", data: {} } as NodeCommandOutcome,
        }))}
      />,
    );

    const surface = screen.getByTestId("page-command-surface");
    expect(surface).toBeEmptyDOMElement();
    expect(within(surface).queryByRole("button")).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("coordinator-governance-frozen"),
    ).not.toBeInTheDocument();
  });

  it("does not show a coordinator warning when the node failure already blocks network creation", () => {
    const original = coordinatorGovernanceSnapshot("no_candidates_configured");
    render(
      <ActionPanel
        actions={[manifestAction("create_network")]}
        actionGroups={actionGroups}
        snapshot={{ ...original, lifecycle: { ...original.lifecycle, phase: "failed" } }}
        selectedNetwork="home"
        locale="en"
        pageId="networks"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn()}
      />,
    );

    expect(screen.getByRole("button", { name: "translated:action.create_network" })).toBeDisabled();
    expect(screen.queryByTestId("coordinator-governance-frozen")).not.toBeInTheDocument();
  });

  it.each<CoordinatorGovernanceFixtureStatus>([
    "status_missing",
    "no_candidates_configured",
    "configuration_pending",
    "configuration_expired",
    "all_candidates_unavailable",
    "control_plane_not_writable",
    "emergency_leader_active",
  ])("fails closed for %s while keeping recovery reads available", async (status) => {
    const user = userEvent.setup();
    render(
      <ActionPanel
        actions={[
          ...governanceWriteActions,
          getCoordinatorCandidates,
          publishCoordinatorDeclaration,
        ]}
        actionGroups={actionGroups}
        snapshot={coordinatorGovernanceSnapshot(status)}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: { status: "completed", data: {} } as NodeCommandOutcome,
        }))}
      />,
    );

    expect(screen.getByTestId("coordinator-governance-frozen")).toHaveTextContent(
      `translated:coordinator_governance.reason.${status}`,
    );
    for (const action of governanceWriteActions) {
      const item = await commandMenuItem(user, action);
      expect(item).toBeDisabled();
      expect(item).toHaveTextContent(
        `translated:coordinator_governance.reason.${status}`,
      );
    }
    for (const action of [
      getCoordinatorCandidates,
      publishCoordinatorDeclaration,
    ]) {
      await openAction(user, action);
      expect(actionSubmitButton(action)).toBeEnabled();
      await user.keyboard("{Escape}");
    }
  });

  it("restores governance writes after the Coordinator reports none", async () => {
    const user = userEvent.setup();
    const view = render(
      <ActionPanel
        actions={[createInvitation]}
        actionGroups={actionGroups}
        snapshot={coordinatorGovernanceSnapshot("configuration_pending")}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: { status: "completed", data: {} } as NodeCommandOutcome,
        }))}
      />,
    );

    const frozenItem = await commandMenuItem(user, createInvitation);
    expect(frozenItem).toBeDisabled();
    expect(frozenItem).toHaveTextContent(
      "translated:coordinator_governance.reason.configuration_pending",
    );

    view.rerender(
      <ActionPanel
        actions={[createInvitation]}
        actionGroups={actionGroups}
        snapshot={coordinatorGovernanceSnapshot("none")}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: { status: "completed", data: {} } as NodeCommandOutcome,
        }))}
      />,
    );

    await waitFor(() => expect(frozenItem).toBeEnabled());
    await user.click(frozenItem);
    await waitFor(() =>
      expect(actionSubmitButton(createInvitation)).toBeEnabled(),
    );
    expect(
      screen.queryByTestId("coordinator-governance-frozen"),
    ).not.toBeInTheDocument();
  });

  it("disables embedded join request review while frozen", async () => {
    render(
      <ActionPanel
        actions={joinRequestReviewActions}
        actionGroups={actionGroups}
        snapshot={coordinatorGovernanceSnapshot("configuration_pending")}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={{
          actionId: "list_join_requests",
          values: { network_id: "net_stable_home" },
        }}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: joinRequestsOutcome as NodeCommandOutcome,
        }))}
      />,
    );

    const list = await screen.findByTestId("join-request-list");
    for (const labelKey of [
      "choice.join_request_review.approve",
      "choice.join_request_review.reject",
      "choice.join_request_review.request_information",
    ]) {
      expect(
        within(list).getByRole("button", { name: `translated:${labelKey}` }),
      ).toBeDisabled();
    }
  });

  it("keeps invitation status refresh usable while disabling revoke", async () => {
    render(
      <ActionPanel
        actions={[listInvitations, getInvitationStatus, revokeInvitation]}
        actionGroups={actionGroups}
        snapshot={coordinatorGovernanceSnapshot("configuration_expired")}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={{
          actionId: "list_invitations",
          values: { network_id: invitationNetworkId },
        }}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: {
            status: "invitations",
            data: [invitationStatus],
          } as NodeCommandOutcome,
        }))}
      />,
    );

    expect(screen.queryByLabelText("translated:field.network_id")).not.toBeInTheDocument();
    const list = await screen.findByTestId("invitation-list");
    expect(
      within(list).getByRole("button", {
        name: "translated:invitations.status_refresh",
      }),
    ).toBeEnabled();
    expect(
      within(list).getByRole("button", {
        name: "translated:invitations.revoke",
      }),
    ).toBeDisabled();
  });

  it("keeps invitation preview usable while disabling redemption", async () => {
    const user = userEvent.setup();
    vi.spyOn(Date, "now").mockReturnValue(1_700_000_000_123);
    render(
      <ActionPanel
        actions={[previewInvitation, redeemInvitation]}
        actionGroups={actionGroups}
        snapshot={coordinatorGovernanceSnapshot("all_candidates_unavailable")}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={{
          actionId: "preview_invitation",
          values: {
            network_id: invitationNetworkId,
            coordinator_url: "wss://coordinator.example.test/signaling",
            code: invitationCode,
          },
        }}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: {
            status: "invitation_preview",
            data: invitationPreview,
          } as NodeCommandOutcome,
        }))}
      />,
    );

    await user.click(actionSubmitButton(previewInvitation));
    const confirmation = await screen.findByTestId("action-confirmation");
    await user.click(
      within(confirmation).getByRole("button", {
        name: confirmationButtonName,
      }),
    );
    const preview = await screen.findByTestId("invitation-preview");
    expect(preview).not.toHaveTextContent(invitationPreview.preview_digest);
    expect(preview).not.toHaveTextContent("wss://coordinator.example.test");
    expect(preview).toHaveTextContent(
      "translated:coordinator_governance.reason.all_candidates_unavailable",
    );
    expect(
      within(preview).getByRole("button", {
        name: "translated:invitations.preview_again",
      }),
    ).toBeEnabled();
    expect(
      within(preview).getByRole("button", {
        name: "translated:invitations.accept",
      }),
    ).toBeDisabled();
  });
});

describe("action panel field synchronization", () => {
  it("adopts a refreshed fingerprint until the owner edits the field", async () => {
    const user = userEvent.setup();
    const view = render(
      <ActionPanel
        actions={[rotate]}
        actionGroups={actionGroups}
        snapshot={identitySnapshot}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: { status: "completed", data: {} } as NodeCommandOutcome,
        }))}
      />,
    );

    await openAction(user, manifestAction("rotate_node_identity"));
    const input = screen.getByRole("textbox", {
      name: "translated:field.expected_fingerprint",
    });
    expect(input).toHaveValue(currentFingerprint);

    view.rerender(
      <ActionPanel
        actions={[rotate]}
        actionGroups={actionGroups}
        snapshot={{
          ...identitySnapshot,
          identity: {
            ...identitySnapshot.identity!,
            public_key_fingerprint: nextFingerprint,
          },
        }}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: { status: "completed", data: {} } as NodeCommandOutcome,
        }))}
      />,
    );
    expect(input).toHaveValue(nextFingerprint);

    await user.clear(input);
    await user.type(input, editedFingerprint);
    view.rerender(
      <ActionPanel
        actions={[rotate]}
        actionGroups={actionGroups}
        snapshot={identitySnapshot}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: { status: "completed", data: {} } as NodeCommandOutcome,
        }))}
      />,
    );
    expect(input).toHaveValue(editedFingerprint);
  });
});

describe("action panel selected network synchronization", () => {
  it("updates network defaults without remounting the action card", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(async (): Promise<ActionSubmission> => ({
      outcome: { status: "completed", data: {} } as NodeCommandOutcome,
    }));
    const view = render(
      <ActionPanel
        actions={[leaveNetwork]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("leave_network"));
    const input = screen.getByLabelText("translated:field.network_name");
    expect(input).toHaveValue("home");

    view.rerender(
      <ActionPanel
        actions={[leaveNetwork]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork="studio"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await waitFor(() => expect(input).toHaveValue("studio"));
    expect(screen.getByLabelText("translated:field.network_name")).toBe(input);
  });
});

describe("action panel operation status", () => {
  it("keeps internal diagnostics out of the status and still allows retry", async () => {
    const user = userEvent.setup();
    const onRetry = vi.fn(async () => {});
    const operation = {
      operation_id: "op-diagnostic-42",
      state: "failed",
      stage: "cleanup",
      attempt: 2,
      max_attempts: 3,
      cancellable: false,
      cancel_blocked_reason: "operation.cancel.not_supported",
      error: {
        code: "tun.route_conflict",
        message_key: "error.tun_route_conflict",
        retryable: true,
        recovery: {
          kind: "retry",
          hint_key: "recovery.retry_after_route_check",
        },
      },
    } as NodeOperationSnapshot;

    render(
      <ActionPanel
        actions={[]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={operation}
        onRetryOperation={onRetry}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({ operation }))}
      />,
    );

    const status = screen.getByTestId("operation-status");
    expect(status).toHaveTextContent("translated:operation.state.failed");
    expect(status).toHaveTextContent(
      "translated:common.operation_failed_generic",
    );
    for (const detail of [
      "cleanup",
      "translated:operation.attempt",
      "translated:operation.cancellable_no",
      "tun.route_conflict",
      "translated:error.tun_route_conflict",
      "translated:recovery.retry_after_route_check",
      "op-diagnostic-42",
    ]) {
      expect(status).not.toHaveTextContent(detail);
    }
    expect(
      within(status).queryByRole("button", {
        name: "translated:operation.copy_diagnostic_id",
      }),
    ).not.toBeInTheDocument();

    await user.click(
      within(status).getByRole("button", {
        name: "translated:operation.retry",
      }),
    );
    expect(onRetry).toHaveBeenCalledOnce();
  });

  it("only offers cancellation for a non-terminal cancellable operation", async () => {
    const user = userEvent.setup();
    const onCancel = vi.fn(async () => {});
    const operation = {
      operation_id: "op-cancellable",
      state: "running",
      stage: "probing",
      attempt: 1,
      max_attempts: 1,
      cancellable: true,
    } as NodeOperationSnapshot;

    const view = render(
      <ActionPanel
        actions={[restart]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={operation}
        onRequestedActionOpened={() => {}}
        onCancel={onCancel}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({ operation }))}
      />,
    );

    const status = screen.getByTestId("operation-status");
    await user.click(
      within(status).getByRole("button", {
        name: "translated:operation.cancel",
      }),
    );
    expect(onCancel).toHaveBeenCalledWith("op-cancellable");

    view.rerender(
      <ActionPanel
        actions={[restart]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={{ ...operation, state: "cancelled" }}
        onRequestedActionOpened={() => {}}
        onCancel={onCancel}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({ operation }))}
      />,
    );
    expect(
      screen.queryByRole("button", { name: "translated:operation.cancel" }),
    ).not.toBeInTheDocument();
  });

  it("surfaces a localized cancellation failure without replacing the operation error", async () => {
    if (!window.FuckIPV6I18n) throw new Error("i18n runtime is missing");
    window.FuckIPV6I18n.tr = (_locale, key, params) =>
      `translated:${key}:${JSON.stringify(params ?? {})}`;
    const user = userEvent.setup();
    const operation = {
      operation_id: "op-cancel-failed",
      state: "running",
      stage: "probing",
      attempt: 1,
      max_attempts: 1,
      cancellable: true,
      error: {
        code: "node.diagnostic_progress",
        message_key: "diagnostic.state.failed",
        retryable: false,
      },
    } as NodeOperationSnapshot;

    render(
      <ActionPanel
        actions={[restart]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={operation}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {
          throw new Error("cancel conflict");
        })}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({ operation }))}
      />,
    );

    await user.click(
      within(screen.getByTestId("operation-status")).getByRole("button", {
        name: "translated:operation.cancel",
      }),
    );

    const status = screen.getByTestId("operation-status");
    await waitFor(() => {
      expect(status.querySelector(".inline-notice")).toHaveTextContent(
        "translated:common.operation_failed_generic",
      );
    });
    expect(status).toHaveTextContent(
      "translated:common.operation_failed_generic",
    );
    expect(status).not.toHaveTextContent("cancel conflict");
    expect(status).not.toHaveTextContent("op-cancel-failed");
  });

  it("renders the four profile projections, diff, warnings and conflict", async () => {
    const user = userEvent.setup();
    render(
      <ActionPanel
        actions={[previewProfile]}
        actionGroups={actionGroups}
        snapshot={profileSnapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: profilePreviewOutcome as NodeCommandOutcome,
        }))}
      />,
    );

    await openAction(user, manifestAction("preview_network_profile"));
    await user.click(actionSubmitButton(previewProfile));

    const result = await screen.findByTestId("network-profile-result");
    expect(result).toHaveTextContent("translated:profile.preview_title");
    for (const projection of [
      "public_card",
      "member_view",
      "admin_view",
      "local_secret",
    ]) {
      expect(result).toHaveTextContent(`translated:profile.${projection}`);
    }
    expect(result).toHaveTextContent("translated:profile.withheld");
    expect(result).toHaveTextContent("member_identity");
    expect(result).toHaveTextContent("translated:profile.conflict");
    expect(result).toHaveTextContent("translated:profile.cannot_apply");
    expect(result).toHaveTextContent("purpose");
    expect(result).toHaveTextContent("Old purpose");
    expect(result).toHaveTextContent(publicProfile.purpose);
    expect(result).toHaveTextContent("Relay capability has not been observed");
    expect(result).toHaveTextContent("The published profile has expired");
    expect(result).toHaveTextContent("translated:profile.signature_valid");
  });

  it("renders a signed join preview and submits confirmed terms at click time", async () => {
    const user = userEvent.setup();
    const now = vi.spyOn(Date, "now").mockReturnValue(1_700_000_000_123);
    const onSubmit = vi
      .fn<
        (
          action: NodeUiAction,
          values: ActionValues,
          onOperation: (operation: NodeOperationSnapshot) => void,
        ) => Promise<ActionSubmission>
      >()
      .mockResolvedValueOnce({
        outcome: joinPreviewOutcome as NodeCommandOutcome,
      })
      .mockResolvedValueOnce({
        outcome: joinedOutcome as NodeCommandOutcome,
      });
    render(
      <ActionPanel
        actions={[previewJoin, joinNetwork]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={{
          actionId: "preview_join_network",
          values: { network_id: "network-family" },
        }}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await user.click(actionSubmitButton(previewJoin));
    const preview = await screen.findByTestId("network-join-preview");
    expect(preview).toHaveTextContent("translated:join.preview_title");
    expect(preview).not.toHaveTextContent("network-family");
    expect(preview).not.toHaveTextContent("owner-family");
    expect(preview).not.toHaveTextContent("admin-one");
    expect(preview).not.toHaveTextContent("preview-digest-family");
    expect(preview).toHaveTextContent(
      "Operators can observe connection metadata",
    );
    expect(preview).toHaveTextContent(
      "translated:join.local_capabilities_none",
    );
    expect(preview).toHaveTextContent(
      "translated:join.contribution.local_control",
    );

    const confirm = within(preview).getByRole("button", {
      name: "translated:join.confirm",
    });
    expect(confirm).toBeDisabled();
    const terms = within(preview).getByRole("checkbox", {
      name: "translated:join.terms_checkbox",
    });
    const exitConsent = within(preview).getByRole("checkbox", {
      name: "translated:join.exit.consent",
    });
    await user.click(terms);
    expect(confirm).toBeDisabled();
    await user.click(
      within(preview).getByRole("checkbox", {
        name: "translated:join.terms_checkbox",
      }),
    );
    await user.click(terms);
    expect(confirm).toBeDisabled();
    await user.click(exitConsent);
    expect(confirm).toBeEnabled();
    expect(preview).toHaveTextContent("translated:join.exit.local_not_enabled");
    expect(preview).toHaveTextContent(
      "translated:join.exit.cannot_join_without_local_exit",
    );
    await user.click(confirm);

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(2));
    expect(onSubmit.mock.calls[1]?.[0]).toBe(joinNetwork);
    expect(onSubmit.mock.calls[1]?.[1]).toMatchObject({
      network_id: "network-family",
      network_name: "family",
      preview_digest: "preview-digest-family",
      network_policy_revision: "4",
      privacy_policy_revision: "3",
      terms_hash: "terms-hash-family",
      acknowledged_at_unix_ms: "1700000000123",
      start: true,
      exit_contribution_acknowledged: "true",
    });
    expect(
      await screen.findByText("translated:outcome.network_joined"),
    ).toBeInTheDocument();
    now.mockRestore();
  });

  it("keeps an unconfirmed preview available when the final join is rejected", async () => {
    const user = userEvent.setup();
    const refreshedJoinPreview = {
      ...joinPreview,
      preview_digest: "preview-digest-family-refreshed",
    };
    const onSubmit = vi
      .fn<
        (
          action: NodeUiAction,
          values: ActionValues,
          onOperation: (operation: NodeOperationSnapshot) => void,
        ) => Promise<ActionSubmission>
      >()
      .mockResolvedValueOnce({
        outcome: joinPreviewOutcome as NodeCommandOutcome,
      })
      .mockResolvedValueOnce({
        outcome: {
          status: "rejected",
          data: {
            category: "validation",
            code: "conflict",
            message: "Preview changed",
            message_key: "join.error.preview_changed",
            retryable: true,
            network_name: "family",
          },
        } as NodeCommandOutcome,
      })
      .mockResolvedValueOnce({
        outcome: {
          status: "network_join_preview",
          data: refreshedJoinPreview,
        } as NodeCommandOutcome,
      })
      .mockResolvedValueOnce({
        outcome: joinedOutcome as NodeCommandOutcome,
      });
    render(
      <ActionPanel
        actions={[previewJoin, joinNetwork]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork=""
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={{
          actionId: "preview_join_network",
          values: { network_id: "network-family" },
        }}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await user.click(actionSubmitButton(previewJoin));
    const preview = await screen.findByTestId("network-join-preview");
    const checkbox = within(preview).getByRole("checkbox", {
      name: "translated:join.terms_checkbox",
    });
    const exitConsent = within(preview).getByRole("checkbox", {
      name: "translated:join.exit.consent",
    });
    await user.click(checkbox);
    await user.click(exitConsent);
    await user.click(
      within(preview).getByRole("button", {
        name: "translated:join.confirm",
      }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "translated:join.error.preview_changed",
    );
    expect(screen.getByTestId("network-join-preview")).toBeInTheDocument();
    expect(checkbox).toBeChecked();
    expect(exitConsent).toBeChecked();

    await user.click(
      within(preview).getByRole("button", {
        name: "translated:join.preview_again",
      }),
    );
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(3));
    expect(onSubmit.mock.calls[2]?.[0]).toBe(previewJoin);
    expect(onSubmit.mock.calls[2]?.[1]).toEqual({
      network_id: "network-family",
    });
    await waitFor(() => expect(checkbox).not.toBeChecked());
    expect(exitConsent).not.toBeChecked();
    expect(
      within(preview).getByRole("button", { name: "translated:join.confirm" }),
    ).toBeDisabled();

    await user.click(checkbox);
    await user.click(exitConsent);
    await user.click(
      within(preview).getByRole("button", { name: "translated:join.confirm" }),
    );
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(4));
    expect(
      screen.queryByTestId("network-join-preview"),
    ).not.toBeInTheDocument();
  });

  it("renders applied profile audit data and changed paths", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn<React.ComponentProps<typeof ActionPanel>["onSubmit"]>().mockResolvedValue({
      outcome: profileUpdateOutcome as NodeCommandOutcome,
    });
    render(
      <ActionPanel
        actions={[updateProfile]}
        actionGroups={actionGroups}
        snapshot={profileSnapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("update_network_profile"));
    expect(screen.queryByLabelText("translated:field.expected_revision")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("translated:field.exit_selection_policy_json")).not.toBeInTheDocument();
    await user.click(actionSubmitButton(updateProfile));
    await screen.findByTestId("action-confirmation");
    await user.keyboard("{Escape}");
    expect(screen.queryByTestId("action-confirmation")).not.toBeInTheDocument();
    await waitFor(() => expect(actionSubmitButton(updateProfile)).toHaveFocus());
    expect(onSubmit).not.toHaveBeenCalled();

    await user.click(actionSubmitButton(updateProfile));
    const dialog = await screen.findByTestId("action-confirmation");
    await user.click(
      within(dialog).getByRole("button", { name: confirmationButtonName }),
    );

    const result = await screen.findByTestId("network-profile-result");
    expect(onSubmit).toHaveBeenCalledOnce();
    expect(onSubmit.mock.calls[0]?.[1]).toMatchObject({
      expected_revision: String(publicProfile.revision),
      exit_selection_policy_json: "",
    });
    expect(result).toHaveTextContent("translated:profile.updated_title");
    expect(result).toHaveTextContent("translated:profile.audit");
    expect(result).toHaveTextContent("purpose");
    expect(result).toHaveTextContent("tags");
    expect(result).toHaveTextContent("translated:profile.revision");
  });
});

describe("action panel private invitation workflows", () => {
  it.each([false, true])("creates and copies an invitation link (finite limits: %s)", async (limited) => {
    const user = userEvent.setup();
    const writeText = vi
      .spyOn(navigator.clipboard, "writeText")
      .mockResolvedValue(undefined);
    const issued: IssuedInvitation = {
      ...issuedInvitation,
      status: {
        ...issuedInvitation.status,
        remaining_uses: limited ? 3 : 0xffffffff,
        invitation: {
          ...issuedInvitation.status.invitation,
          role: limited ? "administrator" : "member",
          capabilities: limited ? ["file"] : [],
          max_uses: limited ? 3 : 0,
          expires_at_unix_ms: limited ? invitationCreatedAt + 86_400_000 : 0,
        },
      },
    };
    const onSubmit = vi.fn<
      (
        action: NodeUiAction,
        values: ActionValues,
        onOperation: (operation: NodeOperationSnapshot) => void,
      ) => Promise<ActionSubmission>
    >(async () => ({
      outcome: {
        status: "invitation_created",
        data: issued,
      } as NodeCommandOutcome,
    }));
    render(
      <ActionPanel
        actions={[createInvitation]}
        actionGroups={actionGroups}
        snapshot={{
          ...profileSnapshot,
          network_profiles: profileSnapshot.network_profiles?.map((profile) => ({
            ...profile, capability_declarations: ["file", "relay"],
          })),
          memberships: [{
            network_id: invitationNetworkId, network_name: "home", node_id: "node-owner",
            role: "owner", state: "active", local_policy_revision: 1,
            created_at_unix_ms: invitationCreatedAt, updated_at_unix_ms: invitationCreatedAt,
          }],
        }}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("create_invitation"));
    const role = screen.getByRole("combobox", {
      name: "translated:field.invitation_role",
    });
    expect(role).toHaveValue("member");
    expect(
      within(role)
        .getAllByRole("option")
        .map((option) => option.textContent),
    ).toEqual([
      "translated:join_request.role.member",
      "translated:join_request.role.administrator",
    ]);

    const form = screen.getByTestId("action-card-create_invitation");
    expect(within(form).queryByRole("textbox")).not.toBeInTheDocument();
    expect(within(form).queryByRole("spinbutton")).not.toBeInTheDocument();
    expect(screen.getByRole("combobox", {
      name: "translated:field.network_id",
    })).toHaveValue(invitationNetworkId);
    const file = within(form).getByRole("checkbox", { name: "translated:capability.file" });
    const relay = within(form).getByRole("checkbox", { name: "translated:capability.relay" });
    expect(file).not.toBeChecked();
    expect(relay).not.toBeChecked();
    expect(within(form).getAllByRole("checkbox")).toHaveLength(2);
    const advanced = within(form).getByText("translated:common.advanced_options");
    expect(advanced.closest("details")).not.toHaveAttribute("open");
    if (limited) {
      await user.selectOptions(role, "administrator");
      await user.click(file);
      await user.click(relay);
      await user.click(relay);
      await user.click(advanced);
      expect(advanced.closest("details")).toHaveAttribute("open");
      const maxUses = within(form).getByLabelText("translated:field.invitation_max_uses");
      const expiry = within(form).getByLabelText("translated:invitations.expiry_duration");
      expect(maxUses).toHaveValue("0");
      expect(expiry).toHaveValue("0");
      await user.selectOptions(maxUses, "3");
      await user.selectOptions(expiry, "86400000");
    }
    await user.click(actionSubmitButton(createInvitation));
    const confirmation = await screen.findByTestId("action-confirmation");
    expect(confirmation).toHaveTextContent(
      "translated:confirm.reauthentication_required",
    );
    await user.click(
      within(confirmation).getByRole("button", {
        name: confirmationButtonName,
      }),
    );

    const created = await screen.findByTestId("invitation-created");
    expect(onSubmit).toHaveBeenCalledOnce();
    expect(onSubmit.mock.calls[0]?.[0]).toBe(createInvitation);
    expect(buildCommand(createInvitation, onSubmit.mock.calls[0][1], "zh-CN")).toEqual({
      command: "create_invitation",
      payload: {
        network_id: invitationNetworkId,
        role: limited ? "administrator" : "member",
        capabilities: limited ? ["file"] : [],
        max_uses: limited ? 3 : 0,
        expires_in_ms: limited ? 86_400_000 : 0,
      },
    });
    const shareLink = within(created).getByTestId("invitation-link");
    const shareLinkValue = (shareLink as HTMLInputElement).value;
    expect(shareLinkValue).toContain("fk://invite?network_id=net_stable_home");
    const parsedShareLink = new URL(shareLinkValue);
    expect(parsedShareLink.searchParams.get("network_id")).toBe(
      invitationNetworkId,
    );
    expect(parsedShareLink.searchParams.get("code")).toBe(invitationCode);
    expect(parsedShareLink.searchParams.get("coordinator_url")).toBe(
      "ws://coordinator.example.test:29666",
    );
    expect(created).toHaveTextContent(
      `translated:join_request.role.${limited ? "administrator" : "member"}`,
    );
    if (!limited) {
      expect(created).toHaveTextContent("translated:invitations.unlimited_uses");
      expect(created).toHaveTextContent("translated:invitations.no_expiry");
    }
    const article = created.closest("article");
    expect(article?.querySelector(".form-success")).toHaveTextContent(
      "translated:invitations.created_notice",
    );
    expect(article?.querySelector(".form-success")).not.toHaveTextContent(
      invitationCode,
    );

    await user.click(
      within(created).getByRole("button", {
        name: "translated:invitations.copy_link",
      }),
    );
    expect(writeText).toHaveBeenCalledWith(shareLinkValue);
    expect(within(created).getByRole("status")).toHaveTextContent(
      "translated:invitations.link_copied",
    );
  });

  it("accepts a pasted invitation link from the join action", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn<
      (
        action: NodeUiAction,
        values: ActionValues,
        onOperation: (operation: NodeOperationSnapshot) => void,
      ) => Promise<ActionSubmission>
    >(async () => ({
      outcome: {
        status: "invitation_preview",
        data: invitationPreview,
      } as NodeCommandOutcome,
    }));
    render(
      <ActionPanel
        actions={[joinNetwork, previewInvitation, redeemInvitation]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, joinNetwork);
    const target = screen.getByRole("textbox", {
      name: "translated:join.link",
    });
    expect(target).toHaveAttribute("type", "text");
    await user.click(target);
    await user.paste(String(invitationLink));
    expect(screen.queryByLabelText("translated:field.network_name")).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "translated:action.preview_invitation" }));

    expect(await screen.findByTestId("invitation-preview")).toBeInTheDocument();
    expect(onSubmit).toHaveBeenCalledOnce();
    expect(onSubmit.mock.calls[0]?.[0]).toBe(joinNetwork);
    expect(onSubmit.mock.calls[0]?.[1]).toMatchObject({
      target: String(invitationLink),
    });
  });

  it("lists only redacted metadata, refreshes status and revokes with a pinned revision", async () => {
    const user = userEvent.setup();
    const refreshed: InvitationStatusView = {
      ...invitationStatus,
      invitation: { ...invitationStatus.invitation, revision: 4 },
    };
    const revoked: InvitationStatusView = {
      ...refreshed,
      state: "revoked",
      invitation: {
        ...refreshed.invitation,
        revision: 5,
        revoked_at_unix_ms: invitationCreatedAt + 120_000,
        revoked_by: "node-owner",
      },
    };
    const onSubmit = vi
      .fn<
        (
          action: NodeUiAction,
          values: ActionValues,
          onOperation: (operation: NodeOperationSnapshot) => void,
        ) => Promise<ActionSubmission>
      >()
      .mockResolvedValueOnce({
        outcome: {
          status: "invitations",
          data: [invitationStatus],
        } as NodeCommandOutcome,
      })
      .mockResolvedValueOnce({
        outcome: {
          status: "invitation_status",
          data: refreshed,
        } as NodeCommandOutcome,
      })
      .mockResolvedValueOnce({
        outcome: {
          status: "invitation_revoked",
          data: revoked,
        } as NodeCommandOutcome,
      });
    render(
      <ActionPanel
        actions={[listInvitations, getInvitationStatus, revokeInvitation]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={{
          actionId: "list_invitations",
          values: { network_id: invitationNetworkId },
        }}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    expect(screen.queryByLabelText("translated:field.network_id")).not.toBeInTheDocument();
    const list = await screen.findByTestId("invitation-list");
    expect(list).toHaveTextContent("translated:invitations.state.active");
    expect(list).toHaveTextContent("translated:join_request.role.member");
    expect(list).toHaveTextContent("translated:capability.file");
    expect(list).toHaveTextContent("translated:invitations.privacy_boundary");
    expect(list).not.toHaveTextContent(invitationCode);
    expect(onSubmit.mock.calls[0]?.[1]).toEqual({
      network_id: invitationNetworkId,
    });

    await user.click(
      within(list).getByRole("button", {
        name: "translated:invitations.status_refresh",
      }),
    );
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(2));
    expect(onSubmit.mock.calls[1]?.[0]).toBe(getInvitationStatus);
    expect(onSubmit.mock.calls[1]?.[1]).toEqual({
      network_id: invitationNetworkId,
      invitation_id: invitationId,
    });
    expect(
      screen.queryByText("translated:invitations.revision"),
    ).not.toBeInTheDocument();

    await user.click(
      within(screen.getByTestId("invitation-list")).getByRole("button", {
        name: "translated:invitations.revoke",
      }),
    );
    const confirmation = await screen.findByTestId("action-confirmation");
    expect(confirmation).toHaveTextContent(
      "translated:confirm.revoke_invitation.consequence",
    );
    expect(confirmation).toHaveTextContent(
      "translated:confirm.reauthentication_required",
    );
    await user.click(
      within(confirmation).getByRole("button", {
        name: confirmationButtonName,
      }),
    );

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(3));
    expect(onSubmit.mock.calls[2]?.[0]).toBe(revokeInvitation);
    expect(onSubmit.mock.calls[2]?.[1]).toEqual({
      network_id: invitationNetworkId,
      invitation_id: invitationId,
      expected_revision: "4",
    });
    expect(screen.getByTestId("invitation-list")).toHaveTextContent(
      "translated:invitations.state.revoked",
    );
    expect(screen.getByTestId("invitation-list")).not.toHaveTextContent(
      invitationCode,
    );
  });

  it.each([false, true])("redeems a non-expiring invitation (connection fails: %s)", async (connectionFails) => {
    const user = userEvent.setup();
    const now = vi.spyOn(Date, "now").mockReturnValue(1_700_000_000_123);
    const onSubmit = vi
      .fn<
        (
          action: NodeUiAction,
          values: ActionValues,
          onOperation: (operation: NodeOperationSnapshot) => void,
        ) => Promise<ActionSubmission>
      >()
      .mockResolvedValueOnce({
        outcome: {
          status: "invitation_preview",
          data: { ...invitationPreview, expires_at_unix_ms: 0 },
        } as NodeCommandOutcome,
      })
      .mockResolvedValueOnce({
        outcome: (connectionFails ? {
          status: "rejected",
          data: {
            code: "unavailable",
            category: "dependency",
            message: "Internal startup detail",
            message_key: "invitation.error.connection_failed",
            retryable: false,
            network_name: "home",
          },
        } : {
          status: "invitation_redeemed",
          data: {
            invitation_id: invitationId,
            network_id: invitationNetworkId,
            node_id: "node-current",
            role: "member",
            capabilities: ["file"],
            network_revision: 8,
            invitation_revision: 3,
            joined_at_unix_ms: 1_700_000_000_123,
            already_redeemed: false,
            grants_permanent_membership: false,
          },
        }) as NodeCommandOutcome,
      });
    render(
      <ActionPanel
        actions={[previewInvitation, redeemInvitation]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={{
          actionId: "preview_invitation",
          values: {
            network_id: invitationNetworkId,
            coordinator_url: "wss://coordinator.example.test/signaling",
            code: invitationCode,
          },
        }}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await user.click(actionSubmitButton(previewInvitation));
    const previewConfirmation = await screen.findByTestId("action-confirmation");
    await user.click(
      within(previewConfirmation).getByRole("button", {
        name: confirmationButtonName,
      }),
    );
    const preview = await screen.findByTestId("invitation-preview");
    expect(preview).toHaveTextContent("translated:invitations.can_accept");
    expect(preview).toHaveTextContent("translated:invitations.no_expiry");
    expect(preview).not.toHaveTextContent("translated:invitations.denied");
    expect(preview).toHaveTextContent("home");
    expect(preview).toHaveTextContent("translated:join_request.role.member");
    expect(preview).toHaveTextContent(
      "File access is limited to shared folders",
    );
    expect(within(preview).getByText("File access is limited to shared folders")).toBeInTheDocument();
    expect(preview).toHaveTextContent("translated:invitations.terms.exit_not_required");
    expect(document.body).not.toHaveTextContent(invitationCode);

    const checkbox = within(preview).getByRole("checkbox", {
      name: "translated:invitations.terms_checkbox",
    });
    const accept = within(preview).getByRole("button", {
      name: "translated:invitations.accept",
    });
    expect(accept).toBeDisabled();
    await user.click(checkbox);
    expect(accept).toBeEnabled();
    await user.click(accept);

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(2));
    expect(onSubmit.mock.calls[1]?.[0]).toBe(redeemInvitation);
    expect(onSubmit.mock.calls[1]?.[1]).toEqual({
      network_id: invitationNetworkId,
      coordinator_url: "wss://coordinator.example.test/signaling",
      code: invitationCode,
      invitation_id: invitationId,
      expected_invitation_revision: "3",
      preview_digest: invitationPreview.preview_digest,
      terms_hash: invitationPreview.terms_hash,
      acknowledged_at_unix_ms: "1700000000123",
    });
    if (connectionFails) {
      expect(await screen.findByText("translated:invitation.error.connection_failed")).toBeInTheDocument();
      expect(screen.queryByText("translated:invitations.redeemed_notice")).not.toBeInTheDocument();
      expect(document.body).not.toHaveTextContent("Internal startup detail");
    } else {
      expect(await screen.findByText("translated:invitations.redeemed_notice")).toBeInTheDocument();
    }
    expect(screen.queryByTestId("invitation-preview")).not.toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(invitationCode);
    now.mockRestore();
  });

  it("requires a distinct Exit consent and blocks Required invitations when local Exit is unsupported", async () => {
    const requiredPreview: InvitationPreview = {
      ...invitationPreview,
      terms: {
        ...invitationPreview.terms,
        exit_contribution: "required",
        exit_contribution_scope: "all_members",
      },
    };
    const now = vi.spyOn(Date, "now").mockReturnValue(1_700_000_000_123);

    const renderRequiredPreview = async (
      preview: InvitationPreview,
      renderSnapshot: NodeSnapshot,
    ) => {
      const onSubmit = vi
        .fn<
          (
            action: NodeUiAction,
            values: ActionValues,
            onOperation: (operation: NodeOperationSnapshot) => void,
          ) => Promise<ActionSubmission>
        >()
        .mockResolvedValueOnce({
          outcome: {
            status: "invitation_preview",
            data: preview,
          } as NodeCommandOutcome,
        })
        .mockResolvedValueOnce({
          outcome: {
            status: "invitation_redeemed",
            data: {
              invitation_id: invitationId,
              network_id: invitationNetworkId,
              node_id: "node-current",
              role: "member",
              capabilities: ["file"],
              network_revision: 8,
              invitation_revision: 3,
              joined_at_unix_ms: 1_700_000_000_123,
              already_redeemed: false,
              grants_permanent_membership: false,
            },
          } as NodeCommandOutcome,
        });

      const view = render(
        <ActionPanel
          actions={[previewInvitation, redeemInvitation]}
          actionGroups={actionGroups}
          snapshot={renderSnapshot}
          selectedNetwork="home"
          locale="zh-CN"
          pendingAction={null}
          interactionBlocked={null}
          requestedAction={{
            actionId: "preview_invitation",
            values: { invitation_link: String(invitationLink) },
          }}
          operation={null}
          onRequestedActionOpened={() => {}}
          onCancel={vi.fn(async () => {})}
          onSubmit={onSubmit}
        />,
      );
      const user = userEvent.setup();
      await user.click(actionSubmitButton(previewInvitation));
      const confirmation = await screen.findByTestId("action-confirmation");
      await user.click(
        within(confirmation).getByRole("button", {
          name: confirmationButtonName,
        }),
      );
      return {
        user,
        view,
        onSubmit,
        previewCard: await screen.findByTestId("invitation-preview"),
      };
    };

    const supported = await renderRequiredPreview(requiredPreview, snapshot);
    const supportedCard = supported.previewCard;
    expect(supportedCard).toHaveTextContent(
      "translated:join.exit.local_supported",
    );
    expect(supportedCard).toHaveTextContent(
      "translated:join.exit.local_enabled",
    );
    expect(supportedCard).toHaveTextContent(
      "translated:join.exit.cannot_join_without_local_exit",
    );
    const terms = within(supportedCard).getByRole("checkbox", {
      name: "translated:invitations.terms_checkbox",
    });
    const exitConsent = within(supportedCard).getByRole("checkbox", {
      name: "translated:join.exit.consent",
    });
    const accept = within(supportedCard).getByRole("button", {
      name: "translated:invitations.accept",
    });
    expect(accept).toBeDisabled();
    await supported.user.click(terms);
    expect(accept).toBeDisabled();
    await supported.user.click(exitConsent);
    expect(accept).toBeEnabled();
    await supported.user.click(accept);
    await waitFor(() => expect(supported.onSubmit).toHaveBeenCalledTimes(2));
    expect(supported.onSubmit.mock.calls[1]?.[1]).toEqual({
      network_id: invitationNetworkId,
      coordinator_url: "wss://coordinator.example.test/signaling",
      code: invitationCode,
      invitation_id: invitationId,
      expected_invitation_revision: "3",
      preview_digest: requiredPreview.preview_digest,
      terms_hash: requiredPreview.terms_hash,
      acknowledged_at_unix_ms: "1700000000123",
      exit_contribution_acknowledged: "true",
    });
    supported.view.unmount();

    const unsupportedSnapshot: NodeSnapshot = {
      ...snapshot,
      exit_node_capabilities: {
        ...snapshot.exit_node_capabilities,
        schema_version: 1,
        platform: "windows",
        supported: false,
        ipv4_forwarding: false,
        ipv6_forwarding: false,
        nat: false,
        cleanup: false,
        unsupported_reasons: ["platform_not_linux"],
      },
    };
    const unsupported = await renderRequiredPreview(
      requiredPreview,
      unsupportedSnapshot,
    );
    expect(unsupported.previewCard).toHaveTextContent(
      "translated:join.exit.local_unsupported",
    );
    expect(unsupported.previewCard).toHaveTextContent(
      "translated:join.exit.cannot_join_without_local_exit",
    );
    expect(
      within(unsupported.previewCard).getByRole("button", {
        name: "translated:invitations.accept",
      }),
    ).toBeDisabled();
    expect(
      within(unsupported.previewCard).getByRole("checkbox", {
        name: "translated:invitations.terms_checkbox",
      }),
    ).toBeDisabled();
    expect(unsupported.onSubmit).toHaveBeenCalledTimes(1);
    now.mockRestore();
  });

  const unacceptableInvitationPreviews: Array<{
    name: string;
    preview: InvitationPreview;
  }> = [
    {
      name: "expired",
      preview: {
        ...invitationPreview,
        state: "expired",
        denial_key: "invitation.error.expired",
      },
    },
    {
      name: "revoked",
      preview: {
        ...invitationPreview,
        state: "revoked",
        denial_key: "invitation.error.revoked",
      },
    },
    {
      name: "exhausted",
      preview: {
        ...invitationPreview,
        state: "exhausted",
        remaining_uses: 0,
        denial_key: "invitation.error.exhausted",
      },
    },
    {
      name: "permanent membership",
      preview: {
        ...invitationPreview,
        creates_permanent_membership: true,
      },
    },
  ];

  it.each(unacceptableInvitationPreviews)(
    "blocks confirmation for $name invitations even if the preview claims acceptance",
    async ({ preview: rejectedPreview }) => {
      const user = userEvent.setup();
      const now = vi.spyOn(Date, "now").mockReturnValue(1_700_000_000_123);
      const onSubmit = vi.fn<
        (
          action: NodeUiAction,
          values: ActionValues,
          onOperation: (operation: NodeOperationSnapshot) => void,
        ) => Promise<ActionSubmission>
      >(async () => ({
        outcome: {
          status: "invitation_preview",
          data: rejectedPreview,
        } as NodeCommandOutcome,
      }));
      render(
        <ActionPanel
          actions={[previewInvitation, redeemInvitation]}
          actionGroups={actionGroups}
          snapshot={snapshot}
          selectedNetwork="home"
          locale="zh-CN"
          pendingAction={null}
          interactionBlocked={null}
          requestedAction={{
            actionId: "preview_invitation",
            values: { invitation_link: String(invitationLink) },
          }}
          operation={null}
          onRequestedActionOpened={() => {}}
          onCancel={vi.fn(async () => {})}
          onSubmit={onSubmit}
        />,
      );

      await user.click(actionSubmitButton(previewInvitation));
      const confirmation = await screen.findByTestId("action-confirmation");
      await user.click(
        within(confirmation).getByRole("button", {
          name: confirmationButtonName,
        }),
      );
      const preview = await screen.findByTestId("invitation-preview");
      if (rejectedPreview.state !== "active") {
        const key = `invitation.error.${rejectedPreview.state}` as const;
        expect(i18nCatalog.messages["zh-CN"][key]).toBeTruthy();
        expect(i18nCatalog.messages.en[key]).toBeTruthy();
        expect(preview).toHaveTextContent(`translated:${key}`);
        expect(within(preview).queryByRole("checkbox")).not.toBeInTheDocument();
        await user.click(
          within(preview).getByRole("button", { name: "translated:invitations.replace_link" }),
        );
        expect(screen.queryByTestId("invitation-preview")).not.toBeInTheDocument();
        expect(screen.getByDisplayValue(String(invitationLink))).toBeInTheDocument();
        expect(onSubmit).toHaveBeenCalledOnce();
        now.mockRestore();
        return;
      }
      expect(preview).toHaveTextContent("translated:invitations.cannot_accept");
      expect(
        within(preview).getByRole("checkbox", {
          name: "translated:invitations.terms_checkbox",
        }),
      ).toBeDisabled();
      expect(
        within(preview).getByRole("button", {
          name: "translated:invitations.accept",
        }),
      ).toBeDisabled();
      expect(onSubmit).toHaveBeenCalledOnce();

      await user.click(
        within(preview).getByRole("button", {
          name: "translated:invitations.preview_again",
        }),
      );
      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(2));
      expect(onSubmit.mock.calls[1]?.[0]).toBe(previewInvitation);
      expect(onSubmit.mock.calls[1]?.[1]).toMatchObject({
        invitation_link: String(invitationLink),
      });

      await user.click(
        within(preview).getByRole("button", {
          name: "translated:invitations.back_to_edit",
        }),
      );
      expect(
        screen.queryByTestId("invitation-preview"),
      ).not.toBeInTheDocument();
      expect(
        screen.getByDisplayValue(String(invitationLink)),
      ).toBeInTheDocument();
      now.mockRestore();
    },
  );
});

const governedNodeId = `node_${"A".repeat(43)}`;
const memberSnapshot: NodeSnapshot = {
  ...profileSnapshot,
  topology: {
    revision: 1, generated_at_unix_ms: 1_700_000_000_000, viewer: "node-owner",
    boundaries: [], connections: [], truncated: false,
    nodes: [{ node_id: governedNodeId, display_name: "Governed member", health: "healthy", is_self: false,
      networks: [{ network_id: "net_stable_home", role: "member", status: "active", health: "healthy",
        presence: { source: "live_session", state: "online" } }],
    }],
  },
};

describe("action panel join request review list", () => {
  it("explains reason visibility and enforces its character limit", async () => {
    const user = userEvent.setup();
    render(
      <ActionPanel
        actions={[submitJoinRequest]}
        actionGroups={actionGroups}
        snapshot={snapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async () => ({}))}
      />,
    );

    await openAction(user, manifestAction("submit_join_request"));
    const reasonSelect = screen.getByRole("combobox", { name: "translated:field.join_request_reason" });
    await user.selectOptions(reasonSelect, "translated:form.reason.connect_devices");
    expect(reasonSelect).toHaveValue("translated:form.reason.connect_devices");
    await user.click(screen.getByText("translated:form.custom_text"));
    const reason = screen.getByRole("textbox", { name: /translated:field.join_request_reason/ });
    expect(reason).toHaveAttribute("maxlength", "1000");
    const help = document.getElementById(
      reason.getAttribute("aria-describedby") ?? "",
    );
    expect(help).toHaveTextContent(
      "translated:join_requests.reason_input_help",
    );
    expect(help).toHaveTextContent(
      "translated:join_requests.reason_input_counter",
    );
    await user.clear(reason);
    await user.type(reason, "家庭网络");
    expect(help).toHaveAttribute("data-character-count", "4");
  });

  it("shows applicant details, reason visibility and approval risks", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(async (): Promise<ActionSubmission> => ({
      outcome: joinRequestsOutcome as NodeCommandOutcome,
    }));
    const view = render(
      <ActionPanel
        actions={[listJoinRequests]}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("list_join_requests"));
    const network = screen.getByLabelText("translated:field.network_id");
    await user.selectOptions(network, "net_stable_home");
    await user.click(actionSubmitButton(listJoinRequests));

    const list = await screen.findByTestId("join-request-list");
    expect(list).toHaveTextContent("Branch office router");
    expect(list).toHaveTextContent(joinRequest.reason!);
    expect(list).toHaveTextContent("translated:join_requests.node_id");
    expect(list).toHaveTextContent(joinRequest.applicant.node_id);
    expect(list).toHaveTextContent(
      joinRequest.applicant.public_key_fingerprint,
    );
    expect(list).toHaveTextContent(
      "translated:join_requests.reason_visibility.owners_and_administrators",
    );
    expect(within(list).getByTestId("join-request-risk")).toHaveTextContent(
      "translated:join_requests.exit.required",
    );
    expect(within(list).getByTestId("join-request-risk")).toHaveTextContent(
      "translated:join_requests.file_access.granted",
    );
    expect(within(list).getByTestId("join-request-risk")).toHaveTextContent(
      "translated:join_requests.data_plane.granted",
    );
    expect(within(list).getByTestId("join-request-risk")).toHaveTextContent(
      "translated:join_requests.expiring_soon",
    );

    view.rerender(
      <ActionPanel
        actions={[listJoinRequests]}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="studio"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );
    await waitFor(() => {
      expect(screen.queryByTestId("join-request-list")).not.toBeInTheDocument();
    });
  });

  it("renders an explicit empty review list", async () => {
    const user = userEvent.setup();
    render(
      <ActionPanel
        actions={[listJoinRequests]}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: {
            status: "join_requests",
            data: { network_id: "net_stable_home", requests: [] },
          } as NodeCommandOutcome,
        }))}
      />,
    );

    await openAction(user, manifestAction("list_join_requests"));
    const network = screen.getByLabelText("translated:field.network_id");
    await user.selectOptions(network, "net_stable_home");
    await user.click(actionSubmitButton(listJoinRequests));

    expect(await screen.findByTestId("join-request-empty")).toHaveTextContent(
      "translated:join_requests.empty",
    );
  });

  it("reviews one request with the pinned revision and inline approval controls", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(
      async (
        action: NodeUiAction,
        values: ActionValues,
      ): Promise<ActionSubmission> => {
        void values;
        if (action.id === "list_join_requests") {
          return { outcome: joinRequestsOutcome as NodeCommandOutcome };
        }
        return {
          outcome: {
            status: "join_requests_reviewed",
            data: {
              network_id: "net_stable_home",
              reviews: [
                {
                  request_id: joinRequest.request_id,
                  revision: joinRequest.revision + 1,
                  state: "approved",
                },
              ],
            },
          } as NodeCommandOutcome,
        };
      },
    );
    render(
      <ActionPanel
        actions={joinRequestReviewActions}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("list_join_requests"));
    const network = screen.getByLabelText("translated:field.network_id");
    await user.selectOptions(network, "net_stable_home");
    await user.click(actionSubmitButton(listJoinRequests));
    const list = await screen.findByTestId("join-request-list");
    expect(
      screen.queryByRole("button", {
        name: "translated:action.review_join_request",
      }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", {
        name: "translated:action.batch_review_join_requests",
      }),
    ).not.toBeInTheDocument();

    await user.click(
      within(list).getByRole("button", {
        name: "translated:choice.join_request_review.approve",
      }),
    );
    const dialog = await screen.findByTestId("join-request-review-dialog");
    expect(dialog).toHaveTextContent(
      "translated:join_requests.review_dialog_title",
    );
    expect(dialog).toHaveTextContent("Branch office router");
    expect(dialog).toHaveTextContent(
      "translated:join_requests.revision_pinned",
    );
    const grantImpactSection = within(dialog).getByRole("region", {
      name: "translated:join_requests.grant_impact",
    });
    expect(grantImpactSection).toHaveTextContent(
      "translated:join_requests.grant_impact",
    );
    const grantImpact = within(grantImpactSection).getByTestId(
      "join-request-review-grant",
    );
    expect(grantImpact).toHaveTextContent("translated:join_requests.role");
    expect(grantImpact).toHaveTextContent(
      "translated:join_request.role.member",
    );
    expect(grantImpact).toHaveTextContent("translated:capability.relay");
    expect(grantImpact).toHaveTextContent("translated:capability.file");
    expect(grantImpact).toHaveTextContent(
      "translated:join_requests.exit.required",
    );
    expect(grantImpact).toHaveTextContent(
      "translated:join_requests.file_access.granted",
    );
    await user.click(
      within(dialog).getByRole("button", {
        name: "translated:join_requests.confirm_review",
      }),
    );

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(2));
    expect(onSubmit.mock.calls[1][0].id).toBe("review_join_request");
    expect(onSubmit.mock.calls[1][1]).toMatchObject({
      network_id: "net_stable_home",
      request_id: joinRequest.request_id,
      expected_revision: String(joinRequest.revision),
      action: "approve",
    });
    expect(onSubmit.mock.calls[1][1]).not.toHaveProperty("note");
    await waitFor(() => {
      expect(
        within(screen.getByTestId("join-request-list")).getByText(
          "translated:join_request.state.approved",
        ),
      ).toBeInTheDocument();
    });
  });

  it("requires a note before requesting more information", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(
      async (
        action: NodeUiAction,
        values: ActionValues,
      ): Promise<ActionSubmission> => {
        void values;
        if (action.id === "list_join_requests") {
          return { outcome: joinRequestsOutcome as NodeCommandOutcome };
        }
        return {
          outcome: {
            status: "join_requests_reviewed",
            data: {
              network_id: "net_stable_home",
              reviews: [
                {
                  request_id: joinRequest.request_id,
                  revision: joinRequest.revision + 1,
                  state: "needs_information",
                },
              ],
            },
          } as NodeCommandOutcome,
        };
      },
    );
    render(
      <ActionPanel
        actions={joinRequestReviewActions}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("list_join_requests"));
    const network = screen.getByLabelText("translated:field.network_id");
    await user.selectOptions(network, "net_stable_home");
    await user.click(actionSubmitButton(listJoinRequests));
    const list = await screen.findByTestId("join-request-list");
    await user.click(
      within(list).getByRole("button", {
        name: "translated:choice.join_request_review.request_information",
      }),
    );
    const dialog = await screen.findByTestId("join-request-review-dialog");
    await user.click(
      within(dialog).getByRole("button", {
        name: "translated:join_requests.confirm_review",
      }),
    );
    expect(
      await within(dialog).findByText(
        "translated:join_request.error.information_required",
      ),
    ).toBeInTheDocument();
    expect(onSubmit).toHaveBeenCalledOnce();

    await user.selectOptions(
      within(dialog).getByRole("combobox", {
        name: "translated:field.join_request_note",
      }),
      "translated:form.reason.identify_device",
    );
    await user.click(
      within(dialog).getByRole("button", {
        name: "translated:join_requests.confirm_review",
      }),
    );
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(2));
    expect(onSubmit.mock.calls[1][1]).toMatchObject({
      action: "request_information",
      note: "translated:form.reason.identify_device",
    });
  });

  it("batch approves selected requests and updates their pinned revisions", async () => {
    const user = userEvent.setup();
    const secondRequest: JoinRequest = {
      ...joinRequest,
      request_id: `join_${"C".repeat(43)}`,
      applicant: {
        ...joinRequest.applicant,
        node_id: `node_${"D".repeat(43)}`,
        display_name: "Warehouse gateway",
      },
      revision: 5,
    };
    const batchListOutcome = {
      status: "join_requests" as const,
      data: {
        network_id: "net_stable_home",
        requests: [joinRequest, secondRequest],
      },
    };
    const onSubmit = vi.fn(
      async (
        action: NodeUiAction,
        values: ActionValues,
      ): Promise<ActionSubmission> => {
        if (action.id === "list_join_requests") {
          return { outcome: batchListOutcome as NodeCommandOutcome };
        }
        expect(action.id).toBe("batch_review_join_requests");
        const reviews = JSON.parse(String(values.reviews)) as Array<{
          request_id: string;
          revision?: number;
          expected_revision?: number;
          action?: string;
        }>;
        return {
          outcome: {
            status: "join_requests_reviewed",
            data: {
              network_id: "net_stable_home",
              reviews: reviews.map((review) => ({
                request_id: review.request_id,
                revision: (review.expected_revision ?? 0) + 1,
                state: "approved",
              })),
            },
          } as NodeCommandOutcome,
        };
      },
    );
    render(
      <ActionPanel
        actions={joinRequestReviewActions}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("list_join_requests"));
    const network = screen.getByLabelText("translated:field.network_id");
    await user.selectOptions(network, "net_stable_home");
    await user.click(actionSubmitButton(listJoinRequests));
    const list = await screen.findByTestId("join-request-list");
    await user.click(
      screen.getByRole("checkbox", {
        name: "translated:join_requests.select_all",
      }),
    );
    expect(screen.getByTestId("join-request-selection-bar")).toHaveTextContent(
      "translated:join_requests.selected_count",
    );
    await user.click(
      screen.getByRole("button", {
        name: "translated:join_requests.batch.approve",
      }),
    );
    const dialog = await screen.findByTestId("join-request-review-dialog");
    expect(dialog).toHaveTextContent(
      "translated:join_requests.batch_dialog_title",
    );
    expect(dialog).toHaveTextContent("Warehouse gateway");
    expect(
      within(dialog).getAllByTestId("join-request-review-grant"),
    ).toHaveLength(2);
    await user.click(
      within(dialog).getByRole("button", {
        name: "translated:join_requests.confirm_review",
      }),
    );

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(2));
    expect(onSubmit.mock.calls[1][0].id).toBe("batch_review_join_requests");
    expect(JSON.parse(String(onSubmit.mock.calls[1][1].reviews))).toEqual([
      {
        request_id: joinRequest.request_id,
        expected_revision: joinRequest.revision,
        action: "approve",
      },
      {
        request_id: secondRequest.request_id,
        expected_revision: secondRequest.revision,
        action: "approve",
      },
    ]);
    await waitFor(() => {
      expect(
        within(list).getAllByText("translated:join_request.state.approved"),
      ).toHaveLength(2);
    });
    expect(
      screen.queryByTestId("join-request-selection-bar"),
    ).not.toBeInTheDocument();
  });
});

describe("action panel network member directory", () => {
  it("keeps the action expanded and renders the authoritative member directory", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(async (): Promise<ActionSubmission> => ({
      outcome: {
        status: "network_members",
        data: memberDirectory,
      },
    }));
    render(
      <ActionPanel
        actions={[listNetworkMembers]}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("list_network_members"));
    await user.selectOptions(
      screen.getByLabelText("translated:field.network_id"),
      "net_stable_home",
    );
    await user.click(actionSubmitButton(listNetworkMembers));

    expect(
      await screen.findByText("translated:member_directory.title"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("action-card-list_network_members")).toBeInTheDocument();
    expect(
      screen.getAllByText("translated:member_directory.privacy_boundary"),
    ).toHaveLength(2);
  });

  it("shows the explicit permission boundary and no member data when rejected", async () => {
    const user = userEvent.setup();
    render(
      <ActionPanel
        actions={[listNetworkMembers]}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={vi.fn(async (): Promise<ActionSubmission> => ({
          outcome: {
            status: "rejected",
            data: {
              category: "authorization",
              code: "permission_denied",
              message: "permission denied",
              message_key: "member_directory.error.permission_denied",
              retryable: false,
            },
          } as NodeCommandOutcome,
        }))}
      />,
    );

    await openAction(user, manifestAction("list_network_members"));
    await user.selectOptions(
      screen.getByLabelText("translated:field.network_id"),
      "net_stable_home",
    );
    await user.click(actionSubmitButton(listNetworkMembers));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "translated:member_directory.error.permission_denied",
    );
    expect(
      screen.queryByText("translated:member_directory.title"),
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId("member-list")).not.toBeInTheDocument();
  });

  it("clears a previously loaded directory when the network changes", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(async (): Promise<ActionSubmission> => ({
      outcome: {
        status: "network_members",
        data: memberDirectory,
      },
    }));
    const view = render(
      <ActionPanel
        actions={[listNetworkMembers]}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("list_network_members"));
    await user.selectOptions(
      screen.getByLabelText("translated:field.network_id"),
      "net_stable_home",
    );
    await user.click(actionSubmitButton(listNetworkMembers));
    expect(
      await screen.findByText("translated:member_directory.title"),
    ).toBeInTheDocument();

    view.rerender(
      <ActionPanel
        actions={[listNetworkMembers]}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="studio"
        locale="zh-CN"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await waitFor(() => {
      expect(
        screen.queryByText("translated:member_directory.title"),
      ).not.toBeInTheDocument();
    });
  });
});

describe("action panel member governance", () => {
  const originalClientWidth = Object.getOwnPropertyDescriptor(
    Element.prototype,
    "clientWidth",
  );
  const originalClientHeight = Object.getOwnPropertyDescriptor(
    Element.prototype,
    "clientHeight",
  );

  afterEach(() => {
    if (originalClientWidth) {
      Object.defineProperty(
        Element.prototype,
        "clientWidth",
        originalClientWidth,
      );
    }
    if (originalClientHeight) {
      Object.defineProperty(
        Element.prototype,
        "clientHeight",
        originalClientHeight,
      );
    }
  });

  const previewMemberRemoval = manifest.pages
    .flatMap((page) => page.actions)
    .find((action) => action.id === "preview_member_removal") as NodeUiAction;
  const changeMemberLifecycle = manifest.pages
    .flatMap((page) => page.actions)
    .find((action) => action.id === "change_member_lifecycle") as NodeUiAction;

  function governedDirectory(
    lifecycle: "active" | "removed" = "active",
  ): NetworkMemberDirectory {
    return {
      network_id: "net_stable_home",
      generated_at_unix_ms: 1_700_000_100_000,
      viewer_role: "owner",
      can_manage_members: true,
      members: [
        {
          node_id: governedNodeId,
          display_name: "Governed member",
          identity_fingerprint: currentFingerprint,
          role: "member",
          groups: ["member"],
          capabilities: ["file"],
          status: lifecycle === "active" ? "active" : "removed",
          lifecycle_state: lifecycle,
          revision: lifecycle === "active" ? 3 : 4,
          access_epoch: lifecycle === "active" ? 2 : 3,
          available_actions:
            lifecycle === "active" ? ["remove", "suspend"] : [],
          presence: {
            state: "online",
            source: "live_session",
            observed_at_unix_ms: 1_700_000_095_000,
          },
          joined_at_unix_ms: 1_700_000_000_000,
        },
      ],
    };
  }

  const removalPreview: MemberRemovalPreview = {
    network_id: "net_stable_home",
    target_node_id: governedNodeId,
    role: "member",
    status: "active",
    lifecycle_state: "active",
    revision: 3,
    access_epoch: 2,
    presence: {
      state: "online",
      source: "live_session",
      observed_at_unix_ms: 1_700_000_095_000,
    },
    can_remove: true,
    network_access_revoked: true,
    file_access_revoked: true,
    incomplete_transfers_resume_blocked: true,
    credentials_revoked: true,
    local_files_deleted: false,
    old_access_epoch_invalidated: true,
    safe_undo_requires_reapproval: true,
    safe_undo_restores_old_credentials: false,
    impact_keys: [
      "member_removal.impact.network_access",
      "member_removal.impact.file_access",
      "member_removal.impact.incomplete_transfers",
      "member_removal.impact.credentials",
      "member_removal.impact.local_files_kept",
      "member_removal.impact.safe_undo",
    ],
  };

  const lifecycleChange: MemberLifecycleChange = {
    network_id: "net_stable_home",
    target_node_id: governedNodeId,
    action: "remove",
    status: "removed",
    revision: 4,
    access_epoch: 3,
    access_revoked: true,
    requires_reapproval: true,
    requires_reauthentication: true,
    idempotent: false,
    operation_id: "op_lifecycle",
    audit_id: "audit_lifecycle",
  };

  it("governs members from the authoritative directory and refreshes it after a change", async () => {
    vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue({
      x: 0,
      y: 0,
      top: 0,
      left: 0,
      right: 680,
      bottom: 360,
      width: 680,
      height: 360,
      toJSON: () => ({}),
    });
    Object.defineProperty(Element.prototype, "clientWidth", {
      configurable: true,
      value: 680,
    });
    Object.defineProperty(Element.prototype, "clientHeight", {
      configurable: true,
      value: 360,
    });
    const user = userEvent.setup();
    let directoryLoads = 0;
    const onSubmit = vi.fn(
      async (
        submitted: NodeUiAction,
        values: ActionValues,
      ): Promise<ActionSubmission> => {
        void values;
        if (submitted.id === "list_network_members") {
          directoryLoads += 1;
          return {
            outcome: {
              status: "network_members",
              data: governedDirectory(
                directoryLoads === 1 ? "active" : "removed",
              ),
            },
          };
        }
        if (submitted.id === "preview_member_removal") {
          return {
            outcome: { status: "member_removal_preview", data: removalPreview },
          };
        }
        return {
          outcome: {
            status: "member_lifecycle_changed",
            data: lifecycleChange,
          },
        };
      },
    );
    render(
      <ActionPanel
        actions={[
          listNetworkMembers,
          previewMemberRemoval,
          changeMemberLifecycle,
        ]}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("list_network_members"));
    await user.selectOptions(
      screen.getByLabelText("translated:field.network_id"),
      "net_stable_home",
    );
    await user.click(actionSubmitButton(listNetworkMembers));

    await user.click(
      await screen.findByRole("option", { name: /Governed member/ }),
    );
    await user.click(screen.getByTestId("member-governance-action-remove"));
    const impact = await screen.findByTestId("member-removal-impact");
    expect(impact).toHaveTextContent(
      "translated:member_removal.impact.credentials",
    );
    await user.click(screen.getByTestId("member-governance-confirm"));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(4));
    const lifecycleCall = onSubmit.mock.calls[2];
    expect(lifecycleCall[0].id).toBe("change_member_lifecycle");
    expect(lifecycleCall[1]).toMatchObject({
      network_id: "net_stable_home",
      target_node_id: governedNodeId,
      action: "remove",
      role: "member",
      expected_revision: "3",
    });
    const refreshCall = onSubmit.mock.calls[3];
    expect(refreshCall[0].id).toBe("list_network_members");
    expect(refreshCall[1]).toEqual({ network_id: "net_stable_home" });

    expect(await screen.findByTestId("member-detail")).toHaveTextContent(
      "translated:member_directory.lifecycle_state.removed",
    );
    expect(screen.getByTestId("member-detail")).toHaveTextContent("4");
    expect(
      screen.getByText("translated:outcome.network_members_loaded"),
    ).toBeVisible();
    expect(screen.getByTestId("action-card-list_network_members")).toBeInTheDocument();
  });

  it("disables embedded member governance while the Coordinator is frozen", async () => {
    vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue({
      x: 0,
      y: 0,
      top: 0,
      left: 0,
      right: 680,
      bottom: 360,
      width: 680,
      height: 360,
      toJSON: () => ({}),
    });
    Object.defineProperty(Element.prototype, "clientWidth", {
      configurable: true,
      value: 680,
    });
    Object.defineProperty(Element.prototype, "clientHeight", {
      configurable: true,
      value: 360,
    });
    const user = userEvent.setup();
    const onSubmit = vi.fn(async (): Promise<ActionSubmission> => ({
      outcome: {
        status: "network_members",
        data: governedDirectory(),
      } as NodeCommandOutcome,
    }));
    render(
      <ActionPanel
        actions={[listNetworkMembers, previewMemberRemoval, changeMemberLifecycle]}
        actionGroups={actionGroups}
        snapshot={coordinatorGovernanceSnapshot("configuration_pending")}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={{
          actionId: "list_network_members",
          values: { network_id: "net_stable_home" },
        }}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await user.click(
      await screen.findByRole("option", { name: /Governed member/ }),
    );
    expect(screen.getByTestId("member-governance-frozen")).toHaveTextContent(
      "translated:coordinator_governance.reason.configuration_pending",
    );
    expect(
      screen.getByTestId("member-governance-action-remove"),
    ).toBeDisabled();
    expect(
      screen.getByTestId("member-governance-action-suspend"),
    ).toBeDisabled();
    expect(onSubmit).toHaveBeenCalledOnce();
  });

  it("keeps a standalone removal preview open with the full impact summary", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(
      async (
        submitted: NodeUiAction,
        values: ActionValues,
      ): Promise<ActionSubmission> => {
        void submitted;
        void values;
        return {
          outcome: { status: "member_removal_preview", data: removalPreview },
        };
      },
    );
    render(
      <ActionPanel
        actions={[previewMemberRemoval]}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("preview_member_removal"));
    await user.selectOptions(
      screen.getByLabelText("translated:field.network_id"),
      "net_stable_home",
    );
    await user.selectOptions(
      screen.getByLabelText("translated:field.target_node_id"),
      governedNodeId,
    );
    await user.click(actionSubmitButton(previewMemberRemoval));

    expect(
      await screen.findByText("translated:outcome.member_removal_previewed"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("action-card-preview_member_removal")).toBeInTheDocument();
    expect(onSubmit.mock.calls[0][1]).toEqual({
      network_id: "net_stable_home",
      target_node_id: governedNodeId,
    });
  });

  it("keeps the lifecycle card open after a confirmed change", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(
      async (
        submitted: NodeUiAction,
        values: ActionValues,
      ): Promise<ActionSubmission> => {
        void submitted;
        void values;
        return {
          outcome: {
            status: "member_lifecycle_changed",
            data: {
              ...lifecycleChange,
              action: "suspend",
              status: "suspended",
            },
          },
        };
      },
    );
    render(
      <ActionPanel
        actions={[changeMemberLifecycle]}
        actionGroups={actionGroups}
        snapshot={memberSnapshot}
        selectedNetwork="home"
        locale="en"
        pendingAction={null}
        interactionBlocked={null}
        requestedAction={null}
        operation={null}
        onRequestedActionOpened={() => {}}
        onCancel={vi.fn(async () => {})}
        onSubmit={onSubmit}
      />,
    );

    await openAction(user, manifestAction("change_member_lifecycle"));
    await user.selectOptions(
      screen.getByLabelText("translated:field.network_id"),
      "net_stable_home",
    );
    await user.selectOptions(
      screen.getByLabelText("translated:field.target_node_id"),
      governedNodeId,
    );
    await user.selectOptions(
      screen.getByLabelText("translated:field.member_lifecycle_action"),
      "suspend",
    );
    await user.selectOptions(
      screen.getByLabelText("translated:field.membership_role"),
      "member",
    );
    await user.type(
      screen.getByLabelText("translated:field.expected_revision"),
      "3",
    );
    await user.click(actionSubmitButton(changeMemberLifecycle));
    const dialog = await screen.findByTestId("action-confirmation");
    await user.click(
      within(dialog).getByRole("button", {
        name: confirmationButtonName,
      }),
    );

    expect(
      await screen.findByText("translated:outcome.member_lifecycle_changed"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("action-card-change_member_lifecycle")).toBeInTheDocument();
    expect(onSubmit).toHaveBeenCalledTimes(1);
    expect(onSubmit.mock.calls[0][1]).toMatchObject({
      action: "suspend",
      expected_revision: "3",
      role: "member",
    });
  });
});
