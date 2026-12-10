import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import manifestFixture from "../../../contracts/typescript/fixtures/node-manifest.json";
import productFixture from "../../../contracts/typescript/fixtures/product-visual-snapshot.json";
import type {
  ActivityEntry,
  CoordinatorEmergencyLeaderStatus,
  NodeDiagnosticsSnapshot,
  NodeEmbeddedServiceSnapshot,
  NodeExitSelectionSnapshot,
  NodeProblem,
  NodeSnapshot,
  RelayAuthorizationAuditSnapshot,
  RelayGovernanceAuditSnapshot,
  RelayHealthSnapshot,
  NodeUiManifest,
  NodeUiPage,
} from "../../../contracts/typescript/node-contract-v1";
import type { ActivityPresentationSignals } from "../activity";
import { desktopPages } from "../navigation";
import type { ComponentProps } from "react";
import { PageContent } from "./page-content";
import { installTestI18nRuntime, translated } from "../test/runtime";

const manifest = manifestFixture as NodeUiManifest;
const networksPage = manifest.pages.find(
  (page) => page.id === "networks",
) as NodeUiPage;
const activityPage = manifest.pages.find(
  (page) => page.id === "activity",
) as NodeUiPage;
const settingsPage = desktopPages(manifest).find(
  (page) => page.id === "settings",
) as NodeUiPage;
const runtimePage = manifest.pages.find(
  (page) => page.id === "node_runtime",
) as NodeUiPage;
const filesPage = manifest.pages.find(
  (page) => page.id === "files",
) as NodeUiPage;
const exitNodePage = manifest.pages.find(
  (page) => page.id === "exit_node",
) as NodeUiPage;
const routingPage = manifest.pages.find(
  (page) => page.id === "routing",
) as NodeUiPage;
const relayPage = manifest.pages.find(
  (page) => page.id === "relay",
) as NodeUiPage;
const baseSnapshot = productFixture.snapshot as NodeSnapshot;
const oldTermsHash = "hash_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const currentTermsHash = "hash_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

function policySnapshot(exitRoleEnabled: boolean): NodeSnapshot {
  return {
    ...baseSnapshot,
    memberships: [
      {
        network_name: "home",
        network_id: "net_policy_home",
        node_id: "node-visual-01",
        state: "active",
        role: "member",
        local_policy_revision: 2,
        network_policy_revision: 4,
        privacy_policy_revision: 3,
        member_limit: 16,
        exit_contribution: "required",
        exit_contribution_scope: "joining_members",
        terms_hash: oldTermsHash,
        current_terms: {
          network_policy_revision: 5,
          privacy_policy_revision: 3,
          exit_contribution: "required",
          exit_contribution_scope: "all_members",
          member_limit: 16,
        },
        current_terms_hash: currentTermsHash,
        policy_confirmation_required: true,
        acknowledged_at_unix_ms: null,
        created_at_unix_ms: 1_700_000_000_000,
        updated_at_unix_ms: 1_700_000_100_000,
        suspension_reason: null,
      },
    ],
    networks: (baseSnapshot.networks ?? []).map((network) =>
      network.name === "home"
        ? {
            ...network,
            roles: exitRoleEnabled
              ? (["member", "exit_node"] as typeof network.roles)
              : (["member"] as typeof network.roles),
          }
        : network,
    ),
  };
}

function renderNetworks(
  snapshot: NodeSnapshot,
  onRequestAction = vi.fn(),
  overrides: Partial<ComponentProps<typeof PageContent>> = {},
) {
  render(
    <PageContent
      page={networksPage}
      snapshot={snapshot}
      locale="zh-CN"
      selectedNetwork="home"
      recentDiagnostics={null}
      onSelectNetwork={() => {}}
      onNavigate={() => {}}
      onRequestAction={onRequestAction}
      manifestActions={networksPage.actions}
      {...overrides}
    />,
  );
  return onRequestAction;
}

function renderSettings(
  snapshot: NodeSnapshot,
  overrides: Partial<ComponentProps<typeof PageContent>> = {},
) {
  return render(
    <PageContent
      page={settingsPage}
      snapshot={snapshot}
      locale="zh-CN"
      selectedNetwork="home"
      recentDiagnostics={null}
      onSelectNetwork={() => {}}
      onNavigate={() => {}}
      onRequestAction={() => {}}
      manifestActions={settingsPage.actions}
      {...overrides}
    />,
  );
}

function renderRuntime(snapshot: NodeSnapshot) {
  return render(
    <PageContent
      page={runtimePage}
      snapshot={snapshot}
      locale="zh-CN"
      selectedNetwork="home"
      recentDiagnostics={null}
      onSelectNetwork={() => {}}
      onNavigate={() => {}}
      onRequestAction={() => {}}
    />,
  );
}

function emergencyLeaseFixture(
  leader: string,
  state: "active" | "expired",
  remainingMs: number,
): CoordinatorEmergencyLeaderStatus {
  return {
    network_id: "net_emergency_runtime",
    leader,
    emergency_epoch: 7,
    candidate_config_revision: 11,
    unavailable_candidates: ["node_offline_candidate"],
    issued_at_unix_ms: Date.UTC(2023, 10, 14, 22, 13, 20),
    expires_at_unix_ms: Date.UTC(2023, 10, 14, 22, 13, 50),
    hard_expires_at_unix_ms: Date.UTC(2023, 10, 14, 22, 18, 20),
    state,
    remaining_ms: remainingMs,
    runtime_coordination_allowed: true,
    governance_writable: false,
    data_plane_allowed: true,
    health_checks_allowed: true,
    allowed_writes: [
      "publish_own_term",
      "sync_last_policy",
      "connection_coordination",
      "health_check",
      "reject_stale_state",
    ],
  };
}

function coordinatorServiceFixture(
  networkName: string,
  emergencyLeader?: CoordinatorEmergencyLeaderStatus,
): NodeEmbeddedServiceSnapshot {
  const emergency = emergencyLeader != null;
  return {
    network_name: networkName,
    status: "running",
    coordinator_candidates: {
      network_id: `net_${networkName}`,
      generated_at_unix_ms: Date.UTC(2023, 10, 14, 22, 14),
      config_state: "current",
      candidates: [],
      current_leader: null,
      latest_term: null,
      emergency: emergency ? "all_candidates_unavailable" : "none",
      emergency_leader: emergencyLeader ?? null,
      control_plane: {
        state: emergency ? "read_only" : "available",
        governance_writable: !emergency,
        reason_code: emergency
          ? "coordinator.control_plane.emergency_runtime_only"
          : "coordinator.control_plane.available",
        quorum: {
          received_votes: 2,
          required_votes: 2,
          participant_count: 3,
        },
      },
    },
  };
}

function activity(overrides: Partial<ActivityEntry> = {}): ActivityEntry {
  return {
    audit_id: "audit-default",
    actor: "node-visual-01",
    action: "network.create",
    resource: "node_command:create_network",
    outcome: "succeeded",
    occurred_at_unix_ms: Date.UTC(2026, 0, 1, 12, 0, 0),
    summary: "authoritative activity",
    category: "user_activity",
    severity: "info",
    details: {},
    object_kind: "network",
    ...overrides,
  };
}

function activityElement(
  snapshot: NodeSnapshot,
  activitySignals?: ActivityPresentationSignals,
) {
  return (
    <PageContent
      page={activityPage}
      snapshot={snapshot}
      locale="zh-CN"
      selectedNetwork="home"
      recentDiagnostics={null}
      onSelectNetwork={() => {}}
      onNavigate={() => {}}
      onRequestAction={() => {}}
      activitySignals={activitySignals}
    />
  );
}

function exitElement(
  snapshot: NodeSnapshot,
  recentDiagnostics: NodeDiagnosticsSnapshot | null = null,
  onRequestAction = vi.fn(),
) {
  return (
    <PageContent
      page={exitNodePage}
      snapshot={snapshot}
      locale="zh-CN"
      selectedNetwork="home"
      recentDiagnostics={recentDiagnostics}
      onSelectNetwork={() => {}}
      onNavigate={() => {}}
      onRequestAction={onRequestAction}
    />
  );
}

function diagnosticsWithEvidence(
  observedAt: number,
  maxAgeMs = 60_000,
): NodeDiagnosticsSnapshot {
  return {
    diagnostic_id: "diagnostic-exit-quality",
    started_at_unix_ms: observedAt - 1_000,
    completed_at_unix_ms: observedAt,
    timed_out: false,
    lifecycle: baseSnapshot.lifecycle,
    retained_owner_networks: [],
    cleanup_candidate_networks: [],
    residue: {
      sessions_remaining: 0,
      listeners_remaining: 0,
      peers_remaining: 0,
      embedded_services_remaining: 0,
      configuration_retained: false,
      residual_networks: [],
      cleanup_steps: [],
      issues: [],
    },
    checks: [],
    exit_health: {
      max_age_ms: maxAgeMs,
      evidence: [],
    },
    exit_health_assessment: {
      state: "available",
      default_candidate: true,
      reason_code: "exit.health.available",
      affected_layers: [],
      affected_targets: [],
      affected_protocols: [],
      fresh_evidence_count: 1,
      observed_at_unix_ms: observedAt,
      source: "controlled_probe",
    },
    leak_detection: {
      generated_at_unix_ms: observedAt,
      max_age_ms: maxAgeMs,
      environment: {},
      evidence: [],
    },
    leak_detection_assessment: {
      state: "leak_free",
      reason_code: "leak_detection.leak_free",
      fail_closed_required: false,
      affected_protocols: [],
      affected_targets: [],
    },
    recovery_actions: [],
    sanitized_report: "diagnostic_id=diagnostic-exit-quality",
  };
}


function relayHealth(
  overrides: Partial<RelayHealthSnapshot> = {},
): RelayHealthSnapshot {
  return {
    status: "healthy",
    lifecycle: "running",
    listen_addr: "127.0.0.1:6667",
    listener_bound: true,
    network_reachability: "reachable",
    forwarding_observed: true,
    authorization_valid: true,
    quota_limited: false,
    limits: {
      max_connections: 16,
      max_concurrent_streams: 32,
      max_bandwidth_kbps: 1000,
      max_bytes: 1_000_000,
      max_cpu_percent: 80,
      max_memory_bytes: 512_000_000,
      max_session_duration_secs: 3600,
      quota_reset_at_unix_ms: Date.UTC(2026, 0, 2, 0, 0, 0),
    },
    limit_sources: ["network_acl", "node_local", "provider_default"],
    usage: {
      active_connections: 2,
      active_streams: 3,
      active_sessions: 1,
      forwarded_packets: 100,
      forwarded_bytes: 4096,
      rejected_packets: 1,
      rejected_connections: 1,
      oldest_session_age_secs: 20,
      observed_cpu_percent: 12,
      observed_memory_bytes: 1024,
      cpu_measurement: "measured",
      memory_measurement: "measured",
      last_forwarded_at_unix_ms: Date.UTC(2026, 0, 1, 23, 59, 59),
      last_forwarding_failure_at_unix_ms: null,
      quota_started_at_unix_ms: Date.UTC(2026, 0, 1, 0, 0, 0),
      quota_reset_at_unix_ms: Date.UTC(2026, 0, 2, 0, 0, 0),
    },
    issues: [],
    observed_at_unix_ms: Date.UTC(2026, 0, 2, 0, 0, 0),
    reason_code: null,
    ...overrides,
  };
}

function relayElement(
  snapshot: NodeSnapshot,
  onExportRelayAudit?: (
    request: {
      network_id: string;
      from_unix_ms?: number;
      to_unix_ms?: number;
    },
  ) => Promise<{ filename: string; record_count: number }>,
) {
  return (
    <PageContent
      page={relayPage}
      snapshot={snapshot}
      locale="zh-CN"
      selectedNetwork="home"
      recentDiagnostics={null}
      onSelectNetwork={() => {}}
      onNavigate={() => {}}
      onRequestAction={() => {}}
      onExportRelayAudit={onExportRelayAudit}
    />
  );
}

function relayAuditSnapshot(): NodeSnapshot {
  return {
    ...baseSnapshot,
    memberships: [
      {
        network_name: "owner-relay",
        network_id: "net_owner_relay",
        node_id: "node-visual-01",
        state: "active",
        role: "member",
        local_policy_revision: 3,
        network_policy_revision: 3,
        privacy_policy_revision: 1,
        member_limit: 16,
        exit_contribution: "not_required",
        exit_contribution_scope: "all_members",
        terms_hash: null,
        current_terms: null,
        current_terms_hash: null,
        policy_confirmation_required: false,
        acknowledged_at_unix_ms: null,
        created_at_unix_ms: 1_700_000_000_000,
        updated_at_unix_ms: 1_700_000_100_000,
        suspension_reason: null,
      },
    ],
    embedded_services: [
      {
        network_name: "owner-relay",
        status: "running",
        relay_status: "running",
        relay_addr: "127.0.0.1:6667",
        relay_health: relayHealth(),
        relay_governance: {
          events: [],
          dropped_events: 0,
          payload: "AUDIT_PANEL_PAYLOAD_SENTINEL",
          destination: "2001:db8::audit-panel-secret",
        } as RelayGovernanceAuditSnapshot,
      },
    ],
  };
}

function relayAuditCheckbox(): HTMLInputElement {
  return screen.getByRole("checkbox", {
    name: translated("relay.durable_audit.confirm"),
  }) as HTMLInputElement;
}

function relayAuditExportButton(): HTMLButtonElement {
  return screen.getByTestId("relay-durable-audit-export") as HTMLButtonElement;
}

function datetimeLocal(unixMs: number): string {
  const date = new Date(unixMs);
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

beforeEach(() => {
  installTestI18nRuntime();
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("File page wiring", () => {
  it("routes the canonical files page to the File workspace", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), "http://localhost");
      const payloads: Record<string, unknown> = {
        "/api/v1/file/targets": [
          {
            peer: "node_file_peer",
            network_id: "net_home",
            network_name: "home",
            share_id: "share_home",
          },
        ],
        "/api/v1/file/directory": {
          entries: [],
          next_cursor: null,
          truncated: false,
        },
        "/api/v1/file/transfers": [],
      };
      const payload = payloads[url.pathname];
      if (payload === undefined) throw new Error(`unexpected request ${url}`);
      return new Response(JSON.stringify(payload), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <PageContent
        page={filesPage}
        snapshot={baseSnapshot}
        locale="zh-CN"
        selectedNetwork="home"
        recentDiagnostics={null}
        onSelectNetwork={() => {}}
        onNavigate={() => {}}
        onRequestAction={() => {}}
      />,
    );

    expect(
      screen.getByRole("heading", { name: translated("page.files") }),
    ).toBeVisible();
    expect(await screen.findByTestId("file-directory-empty")).toHaveTextContent(
      translated("file.page.directory.empty"),
    );
    expect(await screen.findByTestId("file-transfers-empty")).toHaveTextContent(
      translated("file.page.transfers.empty"),
    );
    expect(fetchMock).toHaveBeenCalled();
  });
});

describe("administrator Exit governance", () => {
  it("renders the authoritative effective set, candidate reasons, and evidence source", () => {
    const selection: NodeExitSelectionSnapshot = {
      network_id: "net_governance",
      policy_revision: 12,
      policy: null,
      resolution: {
        policy_revision: 12,
        subject: "node-visual-01",
        mode: { mode: "fixed", exit: "exit-a" },
        default_exit: "exit-a",
        fixed_exit: "exit-a",
        candidates: [
          {
            exit: "exit-a",
            selectable: true,
            reason_code: "exit.selection.available",
            source: { scope: "member" },
            availability: {
              state: "available",
              source: "coordinator_health",
              observed_at_unix_ms: Date.UTC(2026, 0, 2, 3, 4, 5),
              declared_available: true,
              reason_code: null,
            },
            is_default: true,
          },
          {
            exit: "exit-b",
            selectable: false,
            reason_code: "exit.selection.fixed_exit_required",
            source: { scope: "selection_mode" },
            availability: {
              state: "available",
              source: "coordinator_health",
              observed_at_unix_ms: Date.UTC(2026, 0, 2, 3, 4, 5),
              declared_available: true,
              reason_code: null,
            },
            is_default: false,
          },
        ],
        selectable_exits: ["exit-a"],
        selected_default: "exit-a",
      },
      directory_generated_at_unix_ms: Date.UTC(2026, 0, 2, 3, 4, 0),
      directory_received_at_unix_ms: Date.UTC(2026, 0, 2, 3, 4, 1),
      evaluated_at_unix_ms: Date.UTC(2026, 0, 2, 3, 4, 2),
      reason_code: null,
    };
    const { rerender } = render(
      exitElement({ ...baseSnapshot, exit_selections: [selection] }),
    );

    const governance = screen.getByTestId("exit-governance");
    expect(governance).toHaveTextContent(translated("exit_governance.title"));
    expect(governance).toHaveTextContent("net_governance");
    expect(governance).toHaveTextContent(
      translated("exit_governance.mode.fixed"),
    );
    const selected = within(governance).getByTestId(
      "exit-candidate-net_governance-exit-a",
    );
    expect(selected).toHaveTextContent(
      translated("exit_governance.selectable"),
    );
    expect(selected).toHaveTextContent(
      translated("exit_governance.reason.available"),
    );
    expect(selected).toHaveTextContent(
      translated("exit_governance.source.member"),
    );
    const blocked = within(governance).getByTestId(
      "exit-candidate-net_governance-exit-b",
    );
    expect(blocked).toHaveTextContent(translated("exit_governance.blocked"));
    expect(blocked).toHaveTextContent(
      translated("exit_governance.reason.fixed_exit_required"),
    );
    expect(blocked).toHaveTextContent(
      translated("exit_governance.source.selection_mode"),
    );
    expect(blocked).toHaveTextContent(translated("exit_governance.reason.fixed_exit_required"));
    expect(blocked).not.toHaveTextContent("exit.selection.fixed_exit_required");
    expect(governance).toHaveTextContent(
      translated("exit_governance.policy_hidden"),
    );

    rerender(
      exitElement({
        ...baseSnapshot,
        exit_selections: [
          {
            ...selection,
            resolution: null,
            reason_code: "exit.selection.stale_directory",
          },
        ],
      }),
    );
    const unavailable = screen.getByTestId("exit-governance");
    expect(unavailable).toHaveTextContent(
      translated("exit_governance.unavailable"),
    );
    expect(unavailable).toHaveTextContent(
      translated("exit_governance.reason.stale_directory"),
    );
    expect(
      within(unavailable).getByTestId("exit-governance-reason"),
    ).toHaveTextContent(translated("exit_governance.reason.stale_directory"));
  });
});

describe("local Exit lifecycle", () => {
  it("projects the authoritative stage, ownership, authorization, and structured problem", () => {
    const problem: NodeProblem = {
      category: "capability",
      code: "unavailable",
      message: "local Exit listener is unavailable",
      message_key: "problem.local_exit.listener_unavailable",
      retryable: true,
    };
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      local_exit: {
        owner_exit_enabled: true,
        stage: "listening",
        network_allowed: false,
        healthy: false,
        active_clients: 2,
        total_clients: 7,
        last_transition_at_unix_ms: Date.UTC(2026, 0, 2, 3, 4, 5),
        problem,
      },
    };
    const { rerender } = render(exitElement(snapshot));
    const status = screen.getByTestId("local-exit-status");
    const value = (key: string) =>
      within(status).getByText(translated(key)).nextElementSibling;

    expect(status).toHaveTextContent(
      translated("surface.section.local_exit_status"),
    );
    expect(value("surface.local_exit.owner_intent")).toHaveTextContent(
      translated("common.enabled"),
    );
    expect(value("surface.local_exit.stage")).toHaveTextContent(
      translated("surface.local_exit.stage.listening"),
    );
    expect(value("surface.local_exit.network_authorization")).toHaveTextContent(
      translated("common.disabled"),
    );
    expect(value("surface.local_exit.health")).toHaveTextContent(
      translated("surface.local_exit.unhealthy"),
    );
    expect(value("surface.local_exit.clients")).toHaveAttribute(
      "data-active-clients",
      "2",
    );
    expect(value("surface.local_exit.clients")).toHaveAttribute(
      "data-total-clients",
      "7",
    );
    expect(value("surface.local_exit.last_transition")).toHaveTextContent(
      "2026-01-02T03:04:05.000Z",
    );

    const problemNotice = within(status).getByTestId("local-exit-problem");
    expect(problemNotice.textContent).toBe(
      `${translated("surface.local_exit.problem")}${translated(problem.message_key)}`,
    );
    expect(problemNotice).not.toHaveTextContent(problem.message);

    rerender(
      exitElement({
        ...snapshot,
        local_exit: { ...snapshot.local_exit, stage: "health_checking" },
      }),
    );
    expect(value("surface.local_exit.stage")).toHaveTextContent(
      translated("surface.local_exit.stage.health_checking"),
    );

    rerender(
      exitElement({
        ...snapshot,
        local_exit: { ...snapshot.local_exit, stage: "cleaning" },
      }),
    );
    expect(value("surface.local_exit.stage")).toHaveTextContent(
      translated("surface.local_exit.stage.cleaning"),
    );
  });
});

describe("Exit connection evidence and activity", () => {
  const networkId = "net_exit_evidence";
  const selection: NodeExitSelectionSnapshot = {
    network_id: networkId,
    policy_revision: 7,
    policy: {
      mode: { mode: "fixed", exit: "exit-a" },
      default_exit: "exit-a",
      available_exits: ["exit-a", "exit-b"],
    },
    resolution: {
      policy_revision: 7,
      subject: "node-visual-01",
      mode: { mode: "fixed", exit: "exit-a" },
      default_exit: "exit-a",
      fixed_exit: "exit-a",
      candidates: [
        {
          exit: "exit-a",
          selectable: true,
          reason_code: "exit.selection.available",
          source: { scope: "member" },
          availability: {
            state: "available",
            source: "coordinator_health",
            observed_at_unix_ms: Date.UTC(2026, 0, 2, 3, 4, 5),
            declared_available: true,
            reason_code: null,
          },
          is_default: true,
        },
      ],
      selectable_exits: ["exit-a"],
      selected_default: "exit-a",
    },
    evaluated_at_unix_ms: Date.UTC(2026, 0, 2, 3, 4, 6),
    reason_code: null,
  };
  const authoritativeSnapshot: NodeSnapshot = {
    ...baseSnapshot,
    memberships: [
      {
        ...policySnapshot(false).memberships![0],
        network_name: "home",
        network_id: networkId,
      },
    ],
    configuration: {
      ...baseSnapshot.configuration!,
      networks: baseSnapshot.configuration!.networks.map((network) =>
        network.network_name === "home"
          ? { ...network, exit_node: "config-fallback-exit" }
          : network,
      ),
    },
    exit_selections: [selection],
  };

  it("separates network Exit configuration from the authoritative selection source", () => {
    render(exitElement(authoritativeSnapshot));
    const summary = screen.getByTestId("exit-connection-summary");
    const globalSession = within(summary).getByTestId(
      "exit-global-traffic-session",
    );
    const home = within(summary).getByTestId("exit-connection-home");
    const value = (key: string) =>
      within(home).getByText(translated(key)).nextElementSibling;

    expect(globalSession).toHaveTextContent(translated("exit_summary.protection"));
    expect(globalSession).toHaveTextContent(
      translated("traffic.session.not_observed"),
    );
    expect(home).not.toHaveTextContent(translated("exit_summary.protection"));
    expect(value("exit_summary.configured_exit")).toHaveTextContent("exit-a");
    expect(value("exit_governance.mode")).toHaveTextContent(
      translated("exit_governance.mode.fixed"),
    );
    expect(value("exit_governance.default_exit")).toHaveTextContent("exit-a");
    expect(value("exit_governance.fixed_exit")).toHaveTextContent("exit-a");
    expect(value("exit_summary.selection_source")).toHaveTextContent(
      translated("exit_governance.source.member"),
    );
    expect(home).not.toHaveTextContent("config-fallback-exit");
  });

  it("renders one authoritative traffic session instead of a state per network", () => {
    render(
      exitElement({
        ...authoritativeSnapshot,
        traffic_session: {
          state: "fail_closed",
          changed_at_unix_ms: 5_000,
          reason_code: "traffic.session.exit_lost",
          failure: "exit_unavailable",
          events: [],
        },
      }),
    );

    const summary = screen.getByTestId("exit-connection-summary");
    const globalSession = within(summary).getByTestId(
      "exit-global-traffic-session",
    );
    const home = within(summary).getByTestId("exit-connection-home");
    const studio = within(summary).getByTestId("exit-connection-studio");

    expect(summary.querySelectorAll("[data-traffic-state]")).toHaveLength(1);
    expect(globalSession).toHaveAttribute("data-traffic-state");
    expect(globalSession).toHaveTextContent(
      translated("traffic.session.state.fail_closed"),
    );
    for (const network of [home, studio]) {
      expect(network).not.toHaveTextContent(
        translated("traffic.session.state.fail_closed"),
      );
      expect(network.querySelector("[data-traffic-state]")).toBeNull();
      expect(network.querySelector("[data-protected]")).toBeNull();
    }
  });

  it("pairs repeated Exit node IDs with peers from the same network", () => {
    const sharedExit = "exit-shared";
    const homeNetworkId = "net_exit_home";
    const studioNetworkId = "net_exit_studio";
    const selectionFor = (
      networkId: string,
    ): NodeExitSelectionSnapshot => ({
      ...selection,
      network_id: networkId,
      resolution: {
        ...selection.resolution!,
        candidates: selection.resolution!.candidates.map((candidate) => ({
          ...candidate,
          exit: sharedExit,
        })),
        selectable_exits: [sharedExit],
        selected_default: sharedExit,
      },
    });
    const membership = policySnapshot(false).memberships![0];
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      memberships: [
        { ...membership, network_name: "home", network_id: homeNetworkId },
        {
          ...membership,
          network_name: "studio",
          network_id: studioNetworkId,
        },
      ],
      exit_selections: [
        selectionFor(homeNetworkId),
        selectionFor(studioNetworkId),
      ],
      peers: [
        {
          ...baseSnapshot.peers[0],
          peer_id: sharedExit,
          network_name: "studio",
          rtt_us: 22_000,
          loss_rate: 0.2,
        },
        {
          ...baseSnapshot.peers[1],
          peer_id: sharedExit,
          network_name: "home",
          rtt_us: 11_000,
          loss_rate: 0.1,
        },
      ],
    };

    render(exitElement(snapshot));
    const peers = within(screen.getByTestId("exit-quality")).getAllByTestId(
      `exit-quality-peer-${sharedExit}`,
    );

    expect(peers).toHaveLength(2);
    expect(peers[0]).toHaveTextContent("home / exit-shared");
    expect(
      peers[0].querySelector("[data-rtt-us]"),
    ).toHaveAttribute("data-rtt-us", "11000");
    expect(
      peers[0].querySelector("[data-loss-rate]"),
    ).toHaveAttribute("data-loss-rate", "0.1");
    expect(peers[1]).toHaveTextContent("studio / exit-shared");
    expect(
      peers[1].querySelector("[data-rtt-us]"),
    ).toHaveAttribute("data-rtt-us", "22000");
    expect(
      peers[1].querySelector("[data-loss-rate]"),
    ).toHaveAttribute("data-loss-rate", "0.2");
  });

  it("shows an explicit empty state when no network Exit configuration exists", () => {
    render(
      exitElement({
        ...baseSnapshot,
        configuration: { ...baseSnapshot.configuration!, networks: [] },
      }),
    );
    const summary = screen.getByTestId("exit-connection-summary");
    expect(summary).toHaveTextContent(translated("exit_summary.no_network"));
    expect(within(summary).queryByTestId(/^exit-connection-/)).not.toBeInTheDocument();
  });

  it("does not infer protection or leak freedom without diagnostics", () => {
    const onRequestAction = vi.fn();
    render(exitElement(baseSnapshot, null, onRequestAction));
    const quality = screen.getByTestId("exit-quality");

    expect(quality).toHaveTextContent(translated("exit_quality.not_run"));
    expect(quality).not.toHaveTextContent(
      translated("diagnostic.leak_detection.state.leak_free"),
    );
    expect(quality).not.toHaveTextContent(
      translated("traffic.session.state.protected"),
    );

    fireEvent.click(
      within(quality).getByRole("button", {
        name: translated("exit_quality.run"),
      }),
    );
    expect(onRequestAction).toHaveBeenCalledWith("get_node_diagnostics");
  });

  it("keeps an unmeasured exit separate from a failed check", () => {
    const report = diagnosticsWithEvidence(Date.UTC(2026, 0, 2));
    delete report.exit_health;
    delete report.exit_health_assessment;
    delete report.leak_detection;
    delete report.leak_detection_assessment;
    const { rerender } = render(exitElement(baseSnapshot, report));
    let quality = screen.getByTestId("exit-quality-diagnostics");
    expect(quality).toHaveTextContent(translated("exit_quality.not_run"));
    expect(quality).not.toHaveTextContent(translated("diagnostic.leak_detection.state.insufficient_evidence"));
    rerender(exitElement(baseSnapshot, { ...report, checks: [{
      layer: "exit", state: "failed", started_at_unix_ms: report.started_at_unix_ms,
      duration_ms: 100, message_key: "diagnostic.exit_health.title",
    }] }));
    quality = screen.getByTestId("exit-quality-diagnostics");
    expect(quality).toHaveTextContent(translated("exit_quality.no_result_failed"));
  });

  it("distinguishes fresh evidence from stale evidence using server max ages", () => {
    const now = Date.UTC(2026, 0, 2, 3, 5, 0);
    vi.useFakeTimers();
    vi.setSystemTime(now);
    const { rerender } = render(
      exitElement(baseSnapshot, diagnosticsWithEvidence(now - 1_000)),
    );

    let quality = screen.getByTestId("exit-quality-diagnostics");
    for (const labelText of [
      translated("exit_quality.health"),
      translated("exit_quality.leak"),
    ]) {
      const term = within(quality).getByText(labelText);
      expect(term.closest("div")?.querySelector("dd")).toHaveTextContent(
        translated("exit_quality.evidence_fresh"),
      );
    }

    rerender(
      exitElement(
        baseSnapshot,
        diagnosticsWithEvidence(now - 60_001),
      ),
    );
    quality = screen.getByTestId("exit-quality-diagnostics");
    for (const labelText of [
      translated("exit_quality.health"),
      translated("exit_quality.leak"),
    ]) {
      const term = within(quality).getByText(labelText);
      expect(term.closest("div")?.querySelector("dd")).toHaveTextContent(
        translated("exit_quality.evidence_stale"),
      );
    }
  });

  it("orders Exit activity newest-first, deduplicates audit IDs, and keeps recovery events", () => {
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      traffic_session: {
        state: "protected",
        changed_at_unix_ms: 5_000,
        events: [
          {
            kind: "failure_detected",
            state: "fail_closed",
            occurred_at_unix_ms: 3_000,
            reason_code: "exit.unavailable",
            failure: "handshake_interrupted",
          },
          {
            kind: "protection_established",
            state: "protected",
            occurred_at_unix_ms: 5_000,
            reason_code: "recovery.complete",
            failure: null,
          },
        ],
      },
      recent_activity: [
        activity({
          audit_id: "audit-exit-role",
          action: "network.role.set",
          occurred_at_unix_ms: 4_000,
        }),
        activity({
          audit_id: "audit-exit-role",
          action: "network.role.set",
          occurred_at_unix_ms: 4_000,
        }),
        activity({
          audit_id: "audit-unrelated",
          action: "network.create",
          occurred_at_unix_ms: 6_000,
        }),
      ],
    };

    render(exitElement(snapshot));
    const timeline = screen.getByTestId("exit-activity");
    const titles = Array.from(
      timeline.querySelectorAll<HTMLElement>(".diagnostic-row strong"),
    ).map((node) => node.textContent);

    expect(titles).toEqual([
      translated("traffic.session.event.protection_established"),
      translated("activity.action.network.role.set"),
      translated("traffic.session.event.failure_detected"),
    ]);
    expect(timeline).toHaveTextContent("recovery.complete");
    expect(
      within(timeline).getAllByText(
        translated("activity.action.network.role.set"),
      ),
    ).toHaveLength(1);
  });
});

describe("local settings", () => {
  it("keeps local settings separate from node identity actions", async () => {
    const onNavigate = vi.fn();
    const user = userEvent.setup();
    const { container } = renderSettings(baseSnapshot, { onNavigate });
    expect(screen.queryByRole("button", { name: translated("action.set_node_display_name") })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: translated("nav.configuration") }));
    expect(onNavigate).toHaveBeenCalledWith("configuration");
    expect(container.querySelector("[data-security-fact]")).toBeNull();
    expect(container.querySelector(".advanced-settings")).toBeNull();
  });

  it("persists language changes from the settings control", async () => {
    const onChange = vi.fn();
    const user = userEvent.setup();
    renderSettings(baseSnapshot, { languageSettings: { preference: "system", pending: false, failed: false, onChange } });
    await user.selectOptions(screen.getByRole("combobox", { name: translated("common.language") }), "en");
    expect(onChange).toHaveBeenCalledWith("en");
  });

  it("disables a language change while one is already pending", () => {
    renderSettings(baseSnapshot, { languageSettings: { preference: "system", pending: true, failed: false, onChange: vi.fn() } });
    expect(screen.getByRole("combobox", { name: translated("common.language") })).toBeDisabled();
  });
});

describe("network read status", () => {
  it("keeps cached networks and identifies the failed source", () => {
    renderNetworks({
      ...baseSnapshot,
      source_read_failures: [{ source: "profiles", last_success_at_unix_ms: 1_700_000_000_000 }],
    });
    const list = within(screen.getByTestId("joined-networks-section"));
    expect(list.getByText("home")).toBeInTheDocument();
    expect(list.getByRole("status")).toHaveTextContent(translated("read_failure.profiles"));
    expect(list.getByRole("status")).toHaveTextContent(translated("read_failure.last_read"));
  });

  it("distinguishes unavailable memberships from an empty network list", () => {
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      networks: [],
      network_profiles: [],
      memberships: [],
      configuration: { ...baseSnapshot.configuration, networks: [] },
    };
    renderNetworks({
      ...snapshot,
      source_read_failures: [{ source: "memberships", last_success_at_unix_ms: null }],
    });
    const list = within(screen.getByTestId("joined-networks-section"));
    expect(list.getByRole("status")).toHaveTextContent(translated("read_failure.memberships"));
    expect(list.queryByText(translated("discovery.empty.joined"))).not.toBeInTheDocument();
    cleanup();
    renderNetworks(snapshot);
    expect(screen.getByText(translated("discovery.empty.joined"))).toBeInTheDocument();
  });
});

describe("joined-network controls", () => {
  it("shows only the chosen network’s peers and distinguishes observed paths from offline or unknown", () => {
    const snapshot = policySnapshot(false);
    const peer = snapshot.peers.find(({ network_name }) => network_name === "home")!;
    snapshot.peers = [
      { ...peer, peer_id: "home-relay", online: true, p2p_active: false, last_tx_path: "relay" },
      { ...peer, peer_id: "home-direct", online: true, p2p_active: false, last_tx_path: "direct" },
      { ...peer, peer_id: "home-unknown", online: true, p2p_active: false, last_tx_path: null },
      { ...peer, peer_id: "home-offline", online: false, p2p_active: false, last_tx_path: "relay" },
      { ...peer, network_name: "studio", peer_id: "studio-relay", online: true, last_tx_path: "relay" },
    ];
    renderSettings(snapshot, { page: desktopPages(manifest).find((item) => item.id === "topology") });
    const table = within(screen.getByTestId("network-peer-paths"));
    expect(table.getByRole("row", {name: /home-relay/})).toHaveTextContent(translated("network.peer.path.relay"));
    expect(table.getByRole("row", {name: /home-direct/})).toHaveTextContent(translated("network.peer.path.direct"));
    for (const name of [/home-offline/, /home-unknown/]) {
      expect(within(table.getByRole("row", { name })).getAllByRole("cell").at(-1)).toHaveTextContent(/^—$/);
    }
    expect(table.queryByText("studio-relay")).not.toBeInTheDocument();
  });

  it.each(["member", "owner"] as const)("shows only relevant management actions for a %s", async (role) => {
    const page = desktopPages(manifest).find((item) => item.id === "network_details")!;
    const snapshot = policySnapshot(false);
    snapshot.memberships![0].role = role;
    const onRequestAction = vi.fn();
    const onNavigate = vi.fn();
    const user = userEvent.setup();
    const networkTabs = [page, desktopPages(manifest).find((item) => item.id === "topology")!];
    renderSettings(snapshot, { page, networkTabs, onRequestAction, onNavigate });
    expect(screen.getByRole("heading", { name: "home", level: 1 })).toBeInTheDocument();
    expect(Boolean(screen.queryByRole("button", { name: translated("action.list_invitations") }))).toBe(role === "owner");
    if (role === "owner") {
      await user.click(screen.getByRole("button", { name: translated("action.list_invitations") }));
      expect(onRequestAction).toHaveBeenCalledWith("list_invitations", { network_id: "net_policy_home" });
    }
    await user.click(screen.getByRole("button", { name: translated("network.tab.members") }));
    expect(onNavigate).toHaveBeenCalledWith("topology", "home");
  });

  it("switches to an authorized online Exit without changing the local Exit role", async () => {
    const page = desktopPages(manifest).find(({ id }) => id === "exit_node")!;
    const snapshot = policySnapshot(true);
    const config = snapshot.configuration!.networks.find((item) => item.network_name === "home")!;
    snapshot.configuration = { ...snapshot.configuration!, networks: [ { ...config, routing_mode: "mesh_only", exit_node: null, exit_node_enabled: true } ] };
    const exit = "node_peer-tokyo";
    snapshot.exit_selections = [{
      network_id: "net_policy_home", policy_revision: 1, evaluated_at_unix_ms: Date.now(),
      resolution: {
        mode: { mode: "member_choice" }, subject: "node-visual-01", policy_revision: 1,
        candidates: [], selectable_exits: [exit],
      },
    }];
    const onSubmitAction = vi.fn(async () => ({}));
    const user = userEvent.setup();
    renderSettings(snapshot, { page, onSubmitAction });
    expect(screen.getByRole("combobox", { name: translated("network.exit.title") })).toHaveValue("mesh_only");
    expect(screen.queryByRole("option", {name: "10.66.0.4"})).not.toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: translated("network.exit.title") }), "global_proxy");
    expect(onSubmitAction).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: translated("network.exit.apply") }));
    expect(onSubmitAction).toHaveBeenCalledWith(expect.objectContaining({id: "update_routing"}),
      { network_name: "home", mode: "global_proxy", exit_node: "peer-tokyo", is_exit_node: true }, expect.any(Function));
  });
});

describe("routing workspace", () => {
  it("shows the selected network interface and direct/proxy route inventory", () => {
    const snapshot = policySnapshot(true);
    const config = snapshot.configuration!.networks.find((item) => item.network_name === "home")!;
    snapshot.configuration = { ...snapshot.configuration!, networks: [{
      ...config, direct_cidrs: ["192.168.10.0/24"], proxy_cidrs: ["0.0.0.0/0"], tun_name: "fk-home", mtu: 1420,
    }] };
    renderSettings(snapshot, { page: routingPage });
    expect(screen.getByTestId("routing-workspace")).toBeInTheDocument();
    expect(screen.getByText("fk-home")).toBeInTheDocument();
    expect(screen.getByText("1420")).toBeInTheDocument();
    expect(screen.getByText("192.168.10.0/24")).toBeInTheDocument();
    expect(screen.getByText("0.0.0.0/0")).toBeInTheDocument();
    expect(screen.getByText(translated("routing.workspace.direct"))).toBeInTheDocument();
    expect(screen.getByText(translated("routing.workspace.proxy"))).toBeInTheDocument();
  });

  it("shows the selected virtual LAN interface and only its member links", () => {
    const mesh = desktopPages(manifest).find((page) => page.id === "mesh_network") as NodeUiPage;
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      peers: [
        ...baseSnapshot.peers,
        { ...baseSnapshot.peers[0]!, peer_id: "peer-studio", network_name: "studio", virtual_ipv6: "fd00::3" },
      ],
    };
    render(
      <PageContent page={mesh} snapshot={snapshot} locale="zh-CN" selectedNetwork="home"
        recentDiagnostics={null} onSelectNetwork={() => {}} onNavigate={() => {}} onRequestAction={() => {}} />,
    );

    const workspace = screen.getByTestId("mesh-network-workspace");
    expect(workspace).toHaveTextContent("10.66.0.2");
    expect(workspace).toHaveTextContent("fk-home");
    expect(within(workspace).getByTestId("network-peer-paths")).toHaveTextContent("peer-tokyo");
    expect(within(workspace).getByTestId("network-peer-paths")).not.toHaveTextContent("peer-studio");
  });
});

describe("Exit consent for existing members", () => {
  it("submits the user's choice directly with the displayed policy metadata", async () => {
    const user = userEvent.setup();
    const now = vi.spyOn(Date, "now").mockReturnValue(1_700_000_200_123);
    const onSubmitAction = vi.fn(async () => ({}));
    const onRequestAction = renderNetworks(policySnapshot(false), vi.fn(), { onSubmitAction });
    const card = screen.getByTestId("membership-policy-net_policy_home");

    expect(card).toHaveTextContent(translated("membership.policy.exit_required"));
    expect(card).not.toHaveTextContent(currentTermsHash);
    expect(card.querySelector("input")).toBeNull();
    expect(onSubmitAction).not.toHaveBeenCalled();
    await user.click(within(card).getByRole("button", { name: translated("membership.policy.accept_exit") }));

    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(onRequestAction).not.toHaveBeenCalled();
    expect(onSubmitAction).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ id: "acknowledge_membership_policy" }),
      {
        network_id: "net_policy_home",
        expected_terms_hash: currentTermsHash,
        acknowledged_at_unix_ms: "1700000200123",
        exit_contribution_acknowledged: "true",
      },
      expect.any(Function),
    );
    now.mockRestore();
  });

  it("omits the consent card when only the revision changed", () => {
    const snapshot = policySnapshot(false);
    snapshot.memberships![0].policy_confirmation_required = false;
    renderNetworks(snapshot, vi.fn(), { onSubmitAction: vi.fn() });
    expect(screen.queryByTestId("membership-policy-net_policy_home")).not.toBeInTheDocument();
  });

  it("keeps the command out of generic action menus and search", () => {
    expect(desktopPages(manifest).flatMap(({ actions }) => actions.map(({ id }) => id)))
      .not.toContain("acknowledge_membership_policy");
  });

  it("opens the member directory with the membership network ID", async () => {
    const user = userEvent.setup();
    const onRequestAction = renderNetworks(policySnapshot(false));

    await user.click(
      screen.getByRole("button", {
        name: "translated:common.actions · home",
      }),
    );
    await user.click(
      screen.getByRole("menuitem", {
        name: "translated:action.list_network_members",
      }),
    );

    expect(onRequestAction).toHaveBeenCalledWith("list_network_members", {
      network_id: "net_policy_home",
    });
  });

  it("does not expose member navigation for a network without a membership ID", async () => {
    const user = userEvent.setup();
    const snapshot = policySnapshot(false);
    snapshot.memberships = [];
    const onRequestAction = renderNetworks(snapshot);

    await user.click(
      screen.getByRole("button", {
        name: "translated:common.actions · home",
      }),
    );

    expect(
      screen.queryByRole("menuitem", {
        name: "translated:action.list_network_members",
      }),
    ).not.toBeInTheDocument();
    expect(onRequestAction).not.toHaveBeenCalled();
  });
});

describe("Coordinator control-plane runtime state", () => {
  it("shows governance read-only and quorum details without treating the service as failed", () => {
    const leader = "node_candidate_healthy";
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      embedded_services: [
        {
          network_name: "home",
          status: "running",
          coordinator_candidates: {
            network_id: "net_control_plane_home",
            generated_at_unix_ms: Date.UTC(2026, 0, 1, 12, 0, 0),
            config_state: "current",
            candidates: [
              {
                node_id: leader,
                priority: 1,
                health: "healthy",
                eligible_for_election: true,
                reason_code: "coordinator.candidate.eligible",
              },
              {
                node_id: "node_candidate_stale",
                priority: 2,
                health: "stale",
                eligible_for_election: false,
                reason_code: "coordinator.candidate.declaration_expired",
              },
            ],
            current_leader: leader,
            latest_term: {
              network_id: "net_control_plane_home",
              term: 4,
              leader,
              candidate_group: [leader, "node_candidate_stale"],
              candidate_config_revision: 3,
              majority_proof: [leader, "node_recovery"],
              majority_votes: [],
              authority: "full",
              phase: "stable",
              fencing_token: 44,
              issued_at_unix_ms: Date.UTC(2026, 0, 1, 11, 59, 0),
              expires_at_unix_ms: Date.UTC(2026, 0, 1, 12, 4, 0),
            },
            emergency: "none",
            control_plane: {
              state: "quorum_unavailable",
              governance_writable: false,
              reason_code: "coordinator.control_plane.no_majority",
              quorum: {
                received_votes: 1,
                required_votes: 2,
                participant_count: 3,
              },
            },
          },
        },
        {
          network_name: "unobserved",
          status: "running",
        },
      ],
    };

    renderRuntime(snapshot);

    const controlPlane = screen.getByTestId("runtime-control-plane");
    const home = within(controlPlane).getByTestId(
      "runtime-control-plane-home",
    );
    expect(home).toHaveAttribute(
      "data-control-plane-state",
      "quorum_unavailable",
    );
    expect(home).toHaveAttribute("data-governance-writable", "false");
    expect(home).toHaveTextContent(
      translated("runtime.control_plane.limited"),
    );
    expect(home).toHaveTextContent(
      translated("runtime.control_plane.governance_read_only"),
    );
    expect(home).toHaveTextContent(
      "coordinator.control_plane.no_majority",
    );
    expect(home).toHaveTextContent("1/2");
    expect(home).toHaveAttribute("data-current-leader", leader);
    expect(home).toHaveAttribute("data-latest-term", "4");
    expect(home).toHaveAttribute("data-latest-fencing-token", "44");
    expect(
      within(home).getByTestId("runtime-coordinator-leader-home"),
    ).toHaveTextContent(leader);
    expect(
      within(home).getByTestId("runtime-coordinator-term-home"),
    ).toHaveTextContent("4");
    expect(
      within(home).getByTestId("runtime-coordinator-term-home"),
    ).toHaveTextContent("44");
    expect(
      within(home).getByTestId("runtime-coordinator-term-home"),
    ).toHaveTextContent(translated("runtime.coordinator.phase.stable"));
    expect(
      within(home).getByTestId(
        `runtime-coordinator-candidate-home-${leader}`,
      ),
    ).toHaveAttribute("data-candidate-health", "healthy");
    expect(
      within(home).getByTestId(
        "runtime-coordinator-candidate-home-node_candidate_stale",
      ),
    ).toHaveAttribute("data-candidate-eligible", "false");
    expect(
      within(home).getByTestId(
        "runtime-coordinator-candidate-home-node_candidate_stale",
      ),
    ).toHaveTextContent(translated("runtime.coordinator.health.stale"));
    expect(home).not.toHaveTextContent(
      translated("runtime.control_plane.available"),
    );

    const unobserved = within(controlPlane).getByTestId(
      "runtime-control-plane-unobserved",
    );
    expect(unobserved).toHaveAttribute(
      "data-control-plane-state",
      "unobserved",
    );
    expect(unobserved).toHaveAttribute("data-governance-writable", "false");
    expect(unobserved).toHaveTextContent(
      translated("runtime.control_plane.unobserved"),
    );
    expect(unobserved).not.toHaveTextContent("coordinator.control_plane.unobserved");
    expect(unobserved).not.toHaveTextContent("0/0");
  });

  it("shows local and remote emergency runtime authority with bounded lease details", () => {
    const localLeader = "node_local_emergency";
    const remoteLeader = "node_remote_emergency";
    const hardDeadline = Date.UTC(2023, 10, 14, 22, 18, 20);
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      identity: {
        node_id: localLeader,
        public_key_fingerprint: "local-emergency-fingerprint",
      },
      embedded_services: [
        coordinatorServiceFixture(
          "local",
          emergencyLeaseFixture(localLeader, "active", 20_000),
        ),
        coordinatorServiceFixture(
          "remote",
          emergencyLeaseFixture(remoteLeader, "active", 15_500),
        ),
      ],
    };

    renderRuntime(snapshot);

    const controlPlane = screen.getByTestId("runtime-control-plane");
    const local = within(controlPlane).getByTestId(
      "runtime-control-plane-local",
    );
    expect(local).toHaveAttribute("data-emergency-state", "active");
    expect(local).toHaveAttribute("data-emergency-scope", "local");
    expect(local).toHaveAttribute("data-governance-writable", "false");
    expect(local).toHaveTextContent(
      translated("runtime.emergency.active_local"),
    );
    expect(local).toHaveTextContent(
      translated("runtime.emergency.governance_frozen"),
    );
    expect(local).toHaveTextContent(
      translated("runtime.emergency.handoff_on_recovery"),
    );
    expect(local).toHaveTextContent(localLeader);
    expect(local).toHaveTextContent("7");
    expect(local).toHaveTextContent("11");
    expect(local).toHaveTextContent(new Date(hardDeadline).toISOString());
    expect(local).toHaveTextContent(
      translated("runtime.emergency.remaining"),
    );

    const remote = within(controlPlane).getByTestId(
      "runtime-control-plane-remote",
    );
    expect(remote).toHaveAttribute("data-emergency-state", "active");
    expect(remote).toHaveAttribute("data-emergency-scope", "remote");
    expect(remote).toHaveTextContent(
      translated("runtime.emergency.active_remote"),
    );
    expect(remote).toHaveTextContent(remoteLeader);
  });

  it("does not report active emergency authority for expired or missing leases", () => {
    const expiredLeader = "node_expired_emergency";
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      embedded_services: [
        coordinatorServiceFixture(
          "expired",
          emergencyLeaseFixture(expiredLeader, "expired", 0),
        ),
        coordinatorServiceFixture("none"),
      ],
    };

    renderRuntime(snapshot);

    const controlPlane = screen.getByTestId("runtime-control-plane");
    const expired = within(controlPlane).getByTestId(
      "runtime-control-plane-expired",
    );
    expect(expired).toHaveAttribute("data-emergency-state", "expired");
    expect(expired).toHaveAttribute("data-emergency-scope", "none");
    expect(expired).toHaveTextContent(
      translated("runtime.emergency.expired"),
    );
    expect(expired).not.toHaveTextContent(
      translated("runtime.emergency.active_local"),
    );
    expect(expired).not.toHaveTextContent(
      translated("runtime.emergency.active_remote"),
    );
    expect(expired).not.toHaveTextContent(
      translated("runtime.emergency.handoff_on_recovery"),
    );

    const none = within(controlPlane).getByTestId(
      "runtime-control-plane-none",
    );
    expect(none).toHaveAttribute("data-emergency-state", "none");
    expect(none).toHaveAttribute("data-emergency-scope", "none");
    expect(
      within(none).queryByTestId("runtime-emergency-none"),
    ).not.toBeInTheDocument();
  });
});

describe("authoritative activity timeline", () => {
  it("renders one latest row per audit ID and applies field and inclusive time filters", async () => {
    const user = userEvent.setup();
    const start = Date.UTC(2026, 0, 1, 12, 0, 0);
    const end = start + 60 * 60 * 1_000;
    const outside = end + 60 * 60 * 1_000;
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      recent_activity: [
        activity({
          audit_id: "audit-security",
          occurred_at_unix_ms: start,
          summary: "stale duplicate",
          network_id: "net_home",
          object_kind: "member",
          object_id: "node-peer",
          actor_role: "owner",
          category: "security_event",
          severity: "warning",
          outcome: "denied",
        }),
        activity({
          audit_id: "audit-failure",
          occurred_at_unix_ms: end,
          summary: "operation failed",
          category: "operation_failure",
          severity: "critical",
          outcome: "failed",
        }),
        activity({
          audit_id: "audit-outside",
          occurred_at_unix_ms: outside,
          summary: "outside range",
        }),
        activity({
          audit_id: "audit-security",
          occurred_at_unix_ms: start,
          summary: "latest duplicate",
          network_id: "net_home",
          object_kind: "member",
          object_id: "node-peer",
          actor_role: "owner",
          category: "security_event",
          severity: "warning",
          outcome: "denied",
        }),
      ],
    };

    render(activityElement(snapshot));

    expect(
      screen.getByTestId("activity-entry-audit-security"),
    ).toHaveTextContent("latest duplicate");
    expect(screen.queryByText("stale duplicate")).not.toBeInTheDocument();
    expect(screen.getAllByTestId(/^activity-entry-/)).toHaveLength(3);

    fireEvent.change(screen.getByLabelText("translated:activity.filter.from"), {
      target: { value: datetimeLocal(start) },
    });
    fireEvent.change(screen.getByLabelText("translated:activity.filter.to"), {
      target: { value: datetimeLocal(end) },
    });

    expect(
      screen.getByTestId("activity-entry-audit-security"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("activity-entry-audit-failure"),
    ).toBeInTheDocument();
    expect(
      screen.queryByTestId("activity-entry-audit-outside"),
    ).not.toBeInTheDocument();

    await user.selectOptions(
      screen.getByLabelText("translated:activity.filter.category"),
      "operation_failure",
    );
    expect(
      screen.queryByTestId("activity-entry-audit-security"),
    ).not.toBeInTheDocument();
    expect(
      screen.getByTestId("activity-entry-audit-failure"),
    ).toBeInTheDocument();
  });

  it("preserves the reader scroll position when a live snapshot revision arrives", () => {
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      revision: 20,
      recent_activity: [
        activity({
          audit_id: "audit-a",
          occurred_at_unix_ms: Date.UTC(2026, 0, 1, 12, 0, 1),
        }),
        activity({
          audit_id: "audit-b",
          occurred_at_unix_ms: Date.UTC(2026, 0, 1, 12, 0, 0),
        }),
      ],
    };
    const { rerender } = render(activityElement(snapshot));
    const timeline = screen.getByTestId("activity-timeline");
    timeline.scrollTop = 180;
    fireEvent.scroll(timeline);

    rerender(
      activityElement({
        ...snapshot,
        revision: 21,
        recent_activity: [
          activity({
            audit_id: "audit-live",
            occurred_at_unix_ms: Date.UTC(2026, 0, 1, 12, 0, 2),
          }),
          ...snapshot.recent_activity!,
        ],
      }),
    );

    expect(screen.getByTestId("activity-entry-audit-live")).toBeInTheDocument();
    expect(screen.getByTestId("activity-timeline").scrollTop).toBe(180);
  });

  it("marks stale and reconnecting snapshots without replacing the current rows", () => {
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      recent_activity: [activity({ audit_id: "audit-preserved" })],
    };
    const { rerender } = render(
      activityElement(snapshot, { stale: true, refreshing: false }),
    );

    expect(screen.getByTestId("activity-sync-stale")).toHaveTextContent(
      "translated:activity.sync.stale.title",
    );
    expect(
      screen.getByTestId("activity-entry-audit-preserved"),
    ).toBeInTheDocument();

    rerender(activityElement(snapshot, { stale: false, refreshing: true }));
    expect(screen.queryByTestId("activity-sync-stale")).not.toBeInTheDocument();
    expect(screen.getByTestId("activity-sync-refreshing")).toHaveTextContent(
      "translated:activity.sync.refreshing.title",
    );
    expect(
      screen.getByTestId("activity-entry-audit-preserved"),
    ).toBeInTheDocument();
  });

  it("removes object links when current permission or the object disappears", () => {
    const nodeId = baseSnapshot.identity?.node_id;
    if (!nodeId) throw new Error("fixture identity missing");
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      recent_activity: [
        activity({
          audit_id: "audit-node-link",
          object_kind: "node",
          object_id: nodeId,
        }),
      ],
    };
    const { rerender } = render(activityElement(snapshot));
    expect(
      screen.getByTestId("activity-object-link-audit-node-link"),
    ).toBeInTheDocument();

    rerender(
      activityElement({
        ...snapshot,
        permissions: { ...snapshot.permissions!, permissions: [] },
      }),
    );
    expect(
      screen.queryByTestId("activity-object-link-audit-node-link"),
    ).not.toBeInTheDocument();

    rerender(activityElement({ ...snapshot, identity: null }));
    expect(
      screen.queryByTestId("activity-object-link-audit-node-link"),
    ).not.toBeInTheDocument();
  });
});

describe("Relay capability status", () => {
  it("renders authoritative health, issues, limits, usage, and measurement states", () => {
    const listenerOnly = relayHealth({
      status: "unknown",
      forwarding_observed: false,
      issues: ["forwarding_not_observed"],
      usage: { ...relayHealth().usage, last_forwarded_at_unix_ms: null },
    });
    const stalled = relayHealth({
      status: "degraded",
      issues: ["forwarding_stalled"],
      usage: {
        ...relayHealth().usage,
        last_forwarding_failure_at_unix_ms: Date.UTC(2026, 0, 2, 0, 0, 1),
      },
    });
    const quota = relayHealth({
      status: "quota_exhausted",
      quota_limited: true,
      issues: ["quota_exhausted"],
      usage: { ...relayHealth().usage, active_connections: 16 },
    });
    const unsupported = relayHealth({
      status: "degraded",
      issues: ["cpu_measurement_unsupported", "memory_measurement_unsupported"],
      usage: {
        ...relayHealth().usage,
        observed_cpu_percent: null,
        observed_memory_bytes: null,
        cpu_measurement: "unsupported",
        memory_measurement: "unsupported",
      },
    });
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      embedded_services: [
        ["listener-only", listenerOnly],
        ["healthy", relayHealth()],
        ["stalled", stalled],
        ["quota", quota],
        ["unsupported", unsupported],
      ].map(([network_name, health]) => ({
        network_name: network_name as string,
        status: "running",
        relay_status: "running",
        relay_addr: "127.0.0.1:6667",
        relay_health: health as RelayHealthSnapshot,
      })),
    };

    render(relayElement(snapshot));

    const listenerCard = screen
      .getAllByTestId("relay-health")
      .find((element) => element.dataset.network === "listener-only");
    expect(listenerCard).toHaveAttribute("data-relay-health", "unknown");
    expect(listenerCard).toHaveTextContent(translated("relay.health.unknown"));
    expect(listenerCard).not.toHaveTextContent(
      translated("relay.health.healthy"),
    );
    expect(listenerCard).toHaveTextContent(
      translated("relay.forwarding.not_observed"),
    );

    const healthyCard = screen
      .getAllByTestId("relay-health")
      .find((element) => element.dataset.network === "healthy");
    expect(healthyCard).toHaveAttribute("data-relay-health", "healthy");
    expect(healthyCard).toHaveTextContent(translated("relay.health.healthy"));
    expect(healthyCard).toHaveTextContent(
      translated("relay.reachability.reachable"),
    );
    expect(healthyCard).toHaveTextContent(
      translated("relay.authorization.valid"),
    );

    const stalledCard = screen
      .getAllByTestId("relay-health")
      .find((element) => element.dataset.network === "stalled");
    expect(stalledCard).toHaveAttribute("data-relay-health", "degraded");
    expect(stalledCard).toHaveTextContent(
      translated("relay.issue.forwarding_stalled"),
    );

    const quotaCard = screen
      .getAllByTestId("relay-health")
      .find((element) => element.dataset.network === "quota");
    expect(quotaCard).toHaveAttribute("data-relay-health", "quota_exhausted");
    expect(quotaCard).toHaveTextContent(translated("relay.quota.limited"));
    expect(quotaCard).toHaveTextContent(
      translated("relay.issue.quota_exhausted"),
    );

    const unsupportedCard = screen
      .getAllByTestId("relay-health")
      .find((element) => element.dataset.network === "unsupported");
    expect(unsupportedCard).toHaveTextContent(
      translated("relay.issue.cpu_measurement_unsupported"),
    );
    expect(unsupportedCard).toHaveTextContent(
      translated("relay.issue.memory_measurement_unsupported"),
    );
    expect(
      screen.getAllByText(translated("relay.measurement.unsupported")),
    ).toHaveLength(2);
    expect(
      screen.getAllByText(translated("relay.limit_source.network_acl")).length,
    ).toBeGreaterThan(0);
    const healthyUsage = screen
      .getAllByTestId("relay-usage")
      .find((element) => element.dataset.network === "healthy");
    expect(healthyUsage).toHaveTextContent("4096 B");
  });

  it("renders listener binding from health instead of the running service flag", () => {
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      embedded_services: [
        {
          network_name: "running-but-unbound",
          status: "running",
          relay_status: "running",
          relay_addr: "127.0.0.1:6667",
          relay_health: relayHealth({
            status: "unknown",
            listener_bound: false,
            listen_addr: "127.0.0.2:7777",
            forwarding_observed: false,
            issues: ["listener_unavailable", "forwarding_not_observed"],
          }),
        },
      ],
    };

    render(relayElement(snapshot));

    const health = screen.getByTestId("relay-health");
    const listener = health.querySelector("[data-listener-bound]");
    expect(listener).toHaveAttribute("data-listener-bound", "false");
    expect(listener).toHaveTextContent(translated("relay.listener.unbound"));
    expect(listener).toHaveTextContent("127.0.0.2:7777");
    expect(listener).not.toHaveTextContent(translated("relay.listener.bound"));
    expect(health).not.toHaveTextContent("127.0.0.1:6667");
  });

  it("explains the provider/consumer authorization intersection without exposing sensitive internals", () => {
    const authorization: RelayAuthorizationAuditSnapshot = {
      network_id: "net_owner_relay",
      provider_node_id: "relay-provider-01",
      policy_revision: 17,
      policy_updated_at_unix_ms: Date.UTC(2026, 0, 2, 0, 0, 0),
      existing_session_policy: "reauthorize",
      decisions: [
        {
          node_id: "node-member-allowed",
          allowed: true,
          provider: {
            allowed: true,
            reason: "allowed",
            layer: "network",
            network_acl_revision: 12,
            local_policy_revision: 4,
            reauthentication_satisfied: true,
          },
          consumer: {
            allowed: true,
            reason: "allowed",
            layer: "local",
            network_acl_revision: 12,
            local_policy_revision: 4,
            reauthentication_satisfied: true,
          },
          final_reason: null,
        },
        {
          node_id: "node-member-denied",
          allowed: false,
          provider: {
            allowed: true,
            reason: "allowed",
            layer: "network",
            network_acl_revision: 12,
            local_policy_revision: 4,
            reauthentication_satisfied: true,
          },
          consumer: {
            allowed: false,
            reason: "explicit_deny",
            layer: "local",
            network_acl_revision: 12,
            local_policy_revision: 4,
            reauthentication_satisfied: false,
          },
          final_reason: "explicit_deny",
        },
      ],
      truncated: false,
    };
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      embedded_services: [
        {
          network_name: "owner-relay",
          status: "running",
          relay_status: "running",
          relay_addr: "127.0.0.1:6667",
          relay_health: relayHealth(),
          relay_authorization: {
            ...authorization,
            decisions: authorization.decisions.map((decision) => ({
              ...decision,
              rule_id: "rule-must-not-render",
              grant_id: "grant-must-not-render",
              public_key: "public-key-must-not-render",
              virtual_ip: "2001:db8::relay-secret",
            })),
          } as RelayAuthorizationAuditSnapshot,
        },
      ],
    };

    render(relayElement(snapshot));

    const panel = screen.getByTestId("relay-authorization");
    expect(panel).toHaveAttribute("data-network", "owner-relay");
    expect(panel).toHaveTextContent(
      translated("surface.section.relay_authorization"),
    );
    expect(panel).toHaveTextContent("17");
    expect(panel).toHaveTextContent(
      translated("relay.authorization.snapshot_detail"),
    );

    const decisions = screen.getAllByTestId("relay-authorization-decision");
    expect(decisions).toHaveLength(2);
    expect(decisions[0]).toHaveAttribute("data-allowed", "true");
    expect(decisions[0]).toHaveTextContent(
      translated("relay.authorization.allowed"),
    );
    expect(decisions[1]).toHaveAttribute("data-allowed", "false");
    expect(decisions[1]).toHaveTextContent(
      translated("relay.authorization.denied"),
    );
    expect(decisions[1]).toHaveTextContent(
      translated("relay.authorization.decision_detail"),
    );
    expect(decisions[1]).toHaveAttribute(
      "data-provider-reason",
      "allowed",
    );
    expect(decisions[1]).toHaveAttribute(
      "data-consumer-reason",
      "explicit_deny",
    );
    expect(decisions[1]).toHaveAttribute("data-provider-layer", "network");
    expect(decisions[1]).toHaveAttribute("data-consumer-layer", "local");
    expect(decisions[1]).toHaveAttribute("data-consumer-reauth", "false");
    expect(decisions[1]).toHaveAttribute("data-consumer-allowed", "false");

    for (const secret of [
      "rule-must-not-render",
      "grant-must-not-render",
      "public-key-must-not-render",
      "2001:db8::relay-secret",
    ]) {
      expect(panel.innerHTML).not.toContain(secret);
    }
  });

  it("does not render owner-only authorization diagnostics for a member projection", () => {
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      embedded_services: [
        {
          network_name: "member-relay",
          status: "running",
          relay_status: "running",
          relay_addr: "127.0.0.1:6667",
          relay_health: relayHealth(),
        },
      ],
    };

    render(relayElement(snapshot));

    expect(screen.queryByTestId("relay-authorization")).not.toBeInTheDocument();
    expect(
      screen.queryByText(translated("surface.section.relay_authorization")),
    ).not.toBeInTheDocument();
  });

  it("renders the owner-only governance ledger with bounded payload-free fields", () => {
    const events = Array.from({ length: 52 }, (_, index) => ({
      action:
        index === 2
          ? ("session_rejected" as const)
          : ("recovered" as const),
      occurred_at_unix_ms: Date.UTC(2026, 0, 2, 0, 0, index),
      node_id: "node-member-01",
      reason_code:
        index === 2
          ? "relay.session.quota_exhausted.2"
          : `relay.recovered.${index}`,
      observed: index === 2 ? 16 : null,
      limit: index === 2 ? 16 : null,
      reset_at_unix_ms:
        index === 2 ? Date.UTC(2026, 0, 2, 0, 5, 0) : null,
      payload: "TOP_SECRET_PAYLOAD",
      destination: "2001:db8::secret",
    }));
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      embedded_services: [
        {
          network_name: "owner-relay",
          status: "running",
          relay_status: "running",
          relay_addr: "127.0.0.1:6667",
          relay_health: relayHealth(),
          relay_governance: {
            events,
            dropped_events: 7,
          } as RelayGovernanceAuditSnapshot,
        },
      ],
    };

    render(relayElement(snapshot));

    const governance = screen.getByTestId("relay-governance");
    expect(governance).toHaveAttribute("data-network", "owner-relay");
    expect(governance).toHaveTextContent(
      translated("surface.section.relay_governance"),
    );
    expect(governance).toHaveTextContent(
      translated("relay.governance.action.session_rejected"),
    );
    const renderedEvents = screen.getAllByTestId("relay-governance-event");
    expect(renderedEvents).toHaveLength(50);
    expect(
      renderedEvents.every((event) =>
        event.textContent?.includes(
          translated("relay.governance.event.reason"),
        ),
      ),
    ).toBe(true);
    expect(
      renderedEvents[0].textContent?.includes(
        translated("relay.governance.event.node"),
      ),
    ).toBe(true);
    expect(renderedEvents[0]).toHaveAttribute(
      "data-action",
      "session_rejected",
    );
    expect(renderedEvents[0]).toHaveAttribute(
      "data-occurred-at",
      String(Date.UTC(2026, 0, 2, 0, 0, 2)),
    );
    expect(renderedEvents[renderedEvents.length - 1]).toHaveAttribute(
      "data-occurred-at",
      String(Date.UTC(2026, 0, 2, 0, 0, 51)),
    );
    expect(governance).toHaveTextContent(
      translated("relay.governance.dropped"),
    );
    expect(governance).toHaveTextContent(
      translated("relay.governance.bounded"),
    );
    expect(screen.getAllByTestId("relay-governance-event")).toHaveLength(50);
    expect(governance).not.toHaveTextContent("TOP_SECRET_PAYLOAD");
    expect(governance).not.toHaveTextContent("2001:db8::secret");
    expect(governance).not.toHaveTextContent("private_key");
  });

  it("filters the live governance ledger by exact trimmed node id", async () => {
    const user = userEvent.setup();
    const events = Array.from({ length: 60 }, (_, index) => ({
      action:
        index % 2 === 0
          ? ("session_rejected" as const)
          : ("recovered" as const),
      occurred_at_unix_ms: Date.UTC(2026, 0, 2, 1, 0, index),
      node_id:
        index % 2 === 0 ? "node-member-01" : "node-member-02",
      reason_code: `relay.test.${index}`,
      observed: null,
      limit: null,
      reset_at_unix_ms: null,
      payload: "FILTER_SECRET_PAYLOAD",
      destination: "2001:db8::filter-secret",
    }));
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      embedded_services: [
        {
          network_name: "owner-relay",
          status: "running",
          relay_status: "running",
          relay_addr: "127.0.0.1:6667",
          relay_health: relayHealth(),
          relay_governance: {
            events,
            dropped_events: 0,
          } as RelayGovernanceAuditSnapshot,
        },
      ],
    };

    render(relayElement(snapshot));

    const governance = screen.getByTestId("relay-governance");
    const count = screen.getByTestId("relay-governance-count");
    const input = screen.getByTestId("relay-governance-node-filter");
    const clear = screen.getByTestId("relay-governance-clear-node-filter");
    expect(count).toHaveTextContent("60");
    expect(screen.getAllByTestId("relay-governance-event")).toHaveLength(50);
    expect(clear).toBeDisabled();

    await user.type(input, " node-member-01 ");
    expect(count).toHaveTextContent("30");
    expect(screen.getByTestId("relay-governance-filter-count")).toHaveTextContent(
      translated("relay.governance.node_filter.matches"),
    );
    const filteredEvents = screen.getAllByTestId("relay-governance-event");
    expect(filteredEvents).toHaveLength(30);
    expect(
      filteredEvents.every(
        (event) => event.dataset.nodeId === "node-member-01",
      ),
    ).toBe(true);

    await user.clear(input);
    await user.type(input, "node-missing");
    expect(count).toHaveTextContent("0");
    expect(screen.getByTestId("relay-governance-filter-empty")).toHaveTextContent(
      translated("relay.governance.node_filter.empty"),
    );
    expect(
      screen.queryByTestId("relay-governance-event"),
    ).not.toBeInTheDocument();

    await user.click(clear);
    expect(input).toHaveValue("");
    expect(count).toHaveTextContent("60");
    expect(screen.getAllByTestId("relay-governance-event")).toHaveLength(50);
    expect(
      screen.queryByTestId("relay-governance-filter-empty"),
    ).not.toBeInTheDocument();
    expect(governance).not.toHaveTextContent("FILTER_SECRET_PAYLOAD");
    expect(governance).not.toHaveTextContent("2001:db8::filter-secret");
  });

  it("exports durable Relay audit for the resolved network and selected time range", async () => {
    const user = userEvent.setup();
    const onExport = vi.fn(async () => ({
      filename: "owner-security-audit-export.json",
      record_count: 2,
    }));
    const from = Date.UTC(2026, 0, 1, 0, 0, 0);
    const to = Date.UTC(2026, 0, 2, 0, 0, 0);
    render(relayElement(relayAuditSnapshot(), onExport));

    const panel = screen.getByTestId("relay-durable-audit");
    expect(panel).toHaveAttribute("data-network", "owner-relay");
    expect(panel).toHaveTextContent(
      translated("relay.durable_audit.scope"),
    );
    expect(panel).toHaveTextContent(
      translated("relay.durable_audit.persistent"),
    );
    expect(panel).not.toHaveTextContent("AUDIT_PANEL_PAYLOAD_SENTINEL");
    expect(panel).not.toHaveTextContent("2001:db8::audit-panel-secret");

    fireEvent.change(
      screen.getByLabelText(translated("relay.durable_audit.from")),
      { target: { value: datetimeLocal(from) } },
    );
    fireEvent.change(
      screen.getByLabelText(translated("relay.durable_audit.to")),
      { target: { value: datetimeLocal(to) } },
    );
    expect(relayAuditExportButton()).toBeDisabled();
    await user.click(relayAuditCheckbox());
    await user.click(relayAuditExportButton());

    expect(onExport).toHaveBeenCalledOnce();
    expect(onExport).toHaveBeenCalledWith({
      network_id: "net_owner_relay",
      from_unix_ms: from,
      to_unix_ms: to,
    });
    const success = await screen.findByTestId("relay-durable-audit-success");
    expect(success).toHaveTextContent(
      translated("relay.durable_audit.success"),
    );
    expect(
      screen.getByTestId("relay-durable-audit-filename"),
    ).toHaveTextContent("owner-security-audit-export.json");
  });

  it("requires confirmation and a non-inverted time range before export", async () => {
    const user = userEvent.setup();
    const onExport = vi.fn(async () => ({
      filename: "owner-security-audit-export.json",
      record_count: 1,
    }));
    render(relayElement(relayAuditSnapshot(), onExport));

    expect(relayAuditExportButton()).toBeDisabled();
    await user.click(relayAuditCheckbox());
    expect(relayAuditExportButton()).toBeEnabled();

    fireEvent.change(
      screen.getByLabelText(translated("relay.durable_audit.from")),
      { target: { value: datetimeLocal(Date.UTC(2026, 0, 2)) } },
    );
    fireEvent.change(
      screen.getByLabelText(translated("relay.durable_audit.to")),
      { target: { value: datetimeLocal(Date.UTC(2026, 0, 1)) } },
    );
    await user.click(relayAuditExportButton());

    expect(onExport).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent(
      translated("relay.durable_audit.invalid_range"),
    );

    await user.click(relayAuditCheckbox());
    expect(relayAuditExportButton()).toBeDisabled();
  });

  it("renders verifiable empty exports and stable export failures without claiming success", async () => {
    const user = userEvent.setup();
    const onExport = vi
      .fn()
      .mockResolvedValueOnce({
        filename: "empty-owner-security-audit-export.json",
        record_count: 0,
      })
      .mockRejectedValueOnce(new Error("internal URL and payload"));
    render(relayElement(relayAuditSnapshot(), onExport));

    await user.click(relayAuditCheckbox());
    await user.click(relayAuditExportButton());
    const success = await screen.findByTestId("relay-durable-audit-success");
    expect(success).toHaveTextContent(
      translated("relay.durable_audit.empty_success"),
    );
    expect(
      screen.getByTestId("relay-durable-audit-filename"),
    ).toHaveTextContent("empty-owner-security-audit-export.json");

    await user.click(relayAuditCheckbox());
    await user.click(relayAuditExportButton());
    expect(
      await screen.findByTestId("relay-durable-audit-error"),
    ).toHaveTextContent(translated("relay.durable_audit.failed"));
    expect(screen.queryByTestId("relay-durable-audit-success")).not.toBeInTheDocument();
    expect(screen.queryByText(/internal URL and payload/)).not.toBeInTheDocument();
  });

  it("disables durable export when the network ID or callback is unavailable", () => {
    const onExport = vi.fn(async () => ({
      filename: "owner-security-audit-export.json",
      record_count: 0,
    }));
    const missingMembership = relayAuditSnapshot();
    missingMembership.memberships = [];
    const { rerender } = render(relayElement(missingMembership, onExport));
    expect(relayAuditExportButton()).toBeDisabled();
    expect(
      screen.getByTestId("relay-durable-audit-unavailable"),
    ).toHaveTextContent(translated("relay.durable_audit.network_unresolved"));

    rerender(relayElement(relayAuditSnapshot()));
    expect(relayAuditExportButton()).toBeDisabled();
    expect(
      screen.getByTestId("relay-durable-audit-unavailable"),
    ).toHaveTextContent(translated("relay.durable_audit.unavailable"));
  });

  it("does not infer healthy from a running listener without a health snapshot", () => {
    const snapshot: NodeSnapshot = {
      ...baseSnapshot,
      embedded_services: [
        {
          network_name: "listener-only",
          status: "running",
          relay_status: "running",
          relay_addr: "127.0.0.1:6667",
          relay_health: null,
        },
      ],
    };

    render(relayElement(snapshot));

    const missing = screen.getByTestId("relay-health-missing");
    expect(missing).toHaveTextContent(translated("relay.status.no_health"));
    expect(missing).toHaveTextContent(translated("relay.health.unknown"));
    expect(missing).not.toHaveTextContent(translated("relay.health.healthy"));
  });
});

describe("routing workspace", () => {
  it("shows the selected network exit policy, assigned interface, and route table together", () => {
    const routing = desktopPages(manifest).find(page => page.id === "routing") as NodeUiPage;
    render(
      <PageContent page={routing} snapshot={baseSnapshot} locale="zh-CN" selectedNetwork="home"
        recentDiagnostics={null} onSelectNetwork={() => {}} onNavigate={() => {}} onRequestAction={() => {}} />,
    );
    expect(screen.getByRole("heading", { name: translated("routing.workspace.interface") })).toBeInTheDocument();
    expect(screen.getByText("10.66.0.2")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: translated("routing.workspace.routes_title") })).toBeInTheDocument();
  });
});
