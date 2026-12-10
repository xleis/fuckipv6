import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import manifestFixture from "../../contracts/typescript/fixtures/node-manifest.json";
import productFixture from "../../contracts/typescript/fixtures/product-visual-snapshot.json";
import type {
  ConfigurationDocument,
  ConfigurationHistoryEntry,
  JoinRequest,
  NodeApiCommandResponse,
  NodeCommandOutcome,
  NodeDiagnosticsSnapshot,
  NodeDiscoveryIndexRecordSnapshot,
  NodeDiscoveryIndexSnapshot,
  NodeOperationSnapshot,
  NodeRoutingSummarySnapshot,
  NodeSnapshot,
  NodeUiManifest,
  ProjectedNodeCommandOutcome,
  TrafficRoutingPageModel,
} from "../../contracts/typescript/node-contract-v1";
import { App } from "./App";
import {
  AuthenticationError,
  cancelOperation,
  HttpError,
  NodeReadTimeoutError,
  ReauthenticationRequiredError,
  loadManifest,
  loadOperation,
  loadSnapshot,
  sendCommand,
  waitForOperation,
} from "./api/client";
import {
  loadLanguagePreference,
  loadOwnerSession,
  loginWithPassword,
  saveLanguagePreference,
  reauthenticateWithPassword,
} from "./api/session";
import {
  downloadOwnerAuditExport,
  requestOwnerAuditExport,
  type OwnerAuditExport,
} from "./api/owner-audit";
import { installTestI18nRuntime } from "./test/runtime";

function actionSubmitButton(
  container: HTMLElement,
  actionId: string,
): HTMLElement {
  return within(container)
    .getAllByRole("button", {
      name: `translated:action.${actionId}`,
    })
    .find((button) => !button.hasAttribute("aria-expanded"))!;
}

async function clickPageAction(
  user: ReturnType<typeof userEvent.setup>,
  actionId: string,
): Promise<void> {
  const actionName = `translated:action.${actionId}`;
  const surface = await screen.findByTestId("page-command-surface");
  const direct = within(surface)
    .getAllByRole("button")
    .find((button) => {
      const accessibleName =
        button.getAttribute("aria-label") ?? button.textContent?.trim();
      return accessibleName === actionName;
    });
  if (direct) {
    await user.click(direct);
    return;
  }
  const menuButton = within(surface).getByRole("button", {
    name: "translated:common.more_actions",
  });
  if (menuButton.getAttribute("aria-expanded") !== "true") {
    await user.click(menuButton);
  }
  const menuItem = await waitFor(() => {
    const menu = screen.getByRole("menu", {
      name: "translated:common.actions_panel_title",
    });
    const item = within(menu)
      .getAllByRole("menuitem")
      .find((candidate) => candidate.textContent?.includes(actionName));
    if (!item) throw new Error(`page action not found: ${actionId}`);
    return item;
  });
  await user.click(menuItem);
}
async function openPageAction(
  user: ReturnType<typeof userEvent.setup>,
  actionId: string,
): Promise<HTMLElement> {
  const existing = screen.queryByTestId(`action-card-${actionId}`);
  if (existing) return existing;
  await clickPageAction(user, actionId);
  return screen.findByTestId(`action-card-${actionId}`);
}

vi.mock("./api/client", async (importOriginal) => {
  const original = await importOriginal<typeof import("./api/client")>();
  return {
    ...original,
    cancelOperation: vi.fn(),
    loadManifest: vi.fn(),
    loadOperation: vi.fn(),
    loadSnapshot: vi.fn(),
    sendCommand: vi.fn(),
    waitForOperation: vi.fn(),
  };
});

vi.mock("./api/session", async (importOriginal) => {
  const original = await importOriginal<typeof import("./api/session")>();
  return {
    ...original,
    loadOwnerSession: vi.fn(),
    loginWithPassword: vi.fn(),
    loadLanguagePreference: vi.fn(),
    saveLanguagePreference: vi.fn(),
    logoutOwnerSession: vi.fn(),
    reauthenticateWithPassword: vi.fn(),
  };
});

vi.mock("./api/owner-audit", async (importOriginal) => {
  const original = await importOriginal<typeof import("./api/owner-audit")>();
  return {
    ...original,
    requestOwnerAuditExport: vi.fn(),
    downloadOwnerAuditExport: vi.fn(),
  };
});

const manifest = manifestFixture as NodeUiManifest;
const populatedSnapshot = productFixture.snapshot as NodeSnapshot;

function relayExportSnapshot(): NodeSnapshot {
  return {
    ...populatedSnapshot,
    memberships: [
      {
        network_name: "home",
        network_id: "net_home_relay",
        node_id: "node-visual-01",
        state: "active",
        role: "member",
        local_policy_revision: 4,
        network_policy_revision: 4,
        privacy_policy_revision: 2,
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
        network_name: "home",
        status: "running",
        relay_status: "running",
        relay_addr: "127.0.0.1:16667",
        relay_health: null,
        relay_governance: { events: [], dropped_events: 0 },
      },
    ],
  };
}

function ownerAuditExportFixture(): OwnerAuditExport {
  return {
    bundle: {
      manifest: {
        schema_version: 1,
        generated_at_unix_ms: 1_700_000_100_000,
        filter: {
          network_id: "net_home_relay",
          resource_prefix: "node_command:",
        },
        verification: {
          first_sequence: 1,
          last_sequence: 1,
          last_hash: "a".repeat(64),
          record_count: 1,
        },
        checkpoint: {
          schema_version: 1,
          sequence: 1,
          entry_hash: "a".repeat(64),
          record_count: 1,
        },
      },
      records: [
        {
          schema_version: 1,
          sequence: 1,
          previous_hash: "0".repeat(64),
          entry: {
            audit_id: "audit-relay-enable",
            actor: "node-owner",
            network_id: "net_home_relay",
            action: "relay.enable",
            resource: "node_command:enable_relay",
            outcome: "succeeded",
            occurred_at_unix_ms: 1_700_000_000_000,
            summary: "Relay enabled",
            details: {},
            sensitive_keys: [],
          },
          entry_hash: "b".repeat(64),
        },
      ],
    },
    filename: "owner-security-audit-export.json",
  };
}

function trafficRoutingPageFixture(): TrafficRoutingPageModel {
  return {
    authority_revision: 12,
    can_edit: true,
    default_policy: {
      action: { kind: "direct" },
      confirmed_at_unix_ms: 1_700_000_000_000,
      confirmed_by: "owner",
      target: { id: "direct", kind: "direct", resolved: true },
    },
    failure_policy: {},
    hard_constraints: {},
    node_id: "node-visual-01",
    rules: [
      {
        action: { kind: "network", value: "network-home" },
        description: "Home traffic",
        enabled: true,
        matcher: { domain_suffixes: ["example.com"] },
        move_down: null,
        move_up: null,
        priority: 1,
        risks: [],
        rule_id: "rule-home",
        target: { id: "network-home", kind: "network", resolved: true },
      },
    ],
    targets: [
      {
        id: "direct",
        kind: "direct",
        label: "Direct",
        search_terms: ["direct"],
      },
      {
        id: "network-home",
        kind: "network",
        label: "Home",
        navigation: {
          network_name: "home",
          object_id: "network-home",
          page_id: "networks",
        },
        search_terms: ["home"],
      },
    ],
    workflow: { revision: 12, status: "applied" },
  };
}

const snapshot: NodeSnapshot = {
  revision: 11,
  lifecycle: {
    active_networks: 0,
    configured_networks: 0,
    failed_networks: [],
    phase: "stopped",
  },
  networks: [],
  peers: [],
  logs: [],
  embedded_services: [],
  configuration: { networks: [] },
  permissions: {
    access_model: "trusted_control_plane",
    permissions: ["view_state", "manage_networks"],
  },
  tun_capabilities: {
    schema_version: 1,
    platform: "linux",
    supported: true,
    can_rebuild: true,
    reasons: [],
  },
  control_health: "available",
  identity: null,
  last_error: null,
  capabilities: { capabilities: [] },
};

class SilentWebSocket {
  static instances: SilentWebSocket[] = [];
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  readonly readyState = SilentWebSocket.CONNECTING;
  private readonly listeners = new Map<string, Array<(event: Event) => void>>();

  constructor() {
    SilentWebSocket.instances.push(this);
  }

  addEventListener(type: string, listener: (event: Event) => void): void {
    const listeners = this.listeners.get(type) ?? [];
    listeners.push(listener);
    this.listeners.set(type, listeners);
  }

  close(): void {}

  emit(type: string, event: Event = new Event(type)): void {
    for (const listener of this.listeners.get(type) ?? []) {
      listener(event);
    }
  }
}

function mockViewportWidth(width: number): void {
  vi.spyOn(document.documentElement, "clientWidth", "get").mockReturnValue(
    width,
  );
}

function renderApp() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  const view = render(
    <QueryClientProvider client={queryClient}>
      <App />
    </QueryClientProvider>,
  );
  return { ...view, queryClient };
}

function authenticate(snapshotValue: NodeSnapshot = snapshot): void {
  vi.mocked(loadOwnerSession).mockResolvedValue({ authenticated: true, password_configured: false });
  vi.mocked(loadLanguagePreference).mockResolvedValue("zh-CN");
  vi.mocked(loadManifest).mockResolvedValue(manifest);
  vi.mocked(loadSnapshot).mockResolvedValue(snapshotValue);
}

function discoveryRecord(
  name: string,
  overrides: {
    acceptedAtUnixMs?: number;
    visibility?: "public" | "unlisted" | "private";
    joinMode?: "open" | "approval_required" | "invite_only";
    language?: string;
    region?: string;
    tags?: string[];
  } = {},
): NodeDiscoveryIndexRecordSnapshot {
  const now = Date.now();
  return {
    accepted_at_unix_ms: overrides.acceptedAtUnixMs ?? now - 1_000,
    digest: `digest-${name}`,
    discoverable: true,
    invalid_reason: null,
    source: "network",
    record: {
      document: {
        schema_version: 3,
        network_id: `network-${name}`,
        public_key: `public-key-${name}`,
        publisher: `publisher-${name}`,
        administrators: [],
        policy_revision: 1,
        privacy_policy_revision: 1,
        member_limit: null,
        member_count: 1,
        exit_contribution: "not_required",
        privacy_changes: [],
        name,
        purpose: `${name} purpose`,
        language: overrides.language ?? "en",
        region: overrides.region ?? "US",
        tags: overrides.tags ?? ["community"],
        visibility: overrides.visibility ?? "public",
        join_mode: overrides.joinMode ?? "open",
        owner: `owner-${name}`,
        revision: 1,
        issued_at_unix_ms: now - 2_000,
        expires_at_unix_ms: now + 86_400_000,
        capability_summary: ["relay"],
        endpoints: [],
      },
      signature: `signature-${name}`,
    },
  };
}

function discoverySnapshot(
  records: NodeDiscoveryIndexRecordSnapshot[],
  overrides: Partial<NodeDiscoveryIndexSnapshot> = {},
): NodeSnapshot {
  return {
    ...snapshot,
    discovery_index: {
      data_plane_affected: false,
      index_url: "https://discovery.example.test/index",
      last_attempt_unix_ms: Date.now() - 500,
      last_error: null,
      last_success_unix_ms: Date.now() - 1_000,
      records,
      rejected_record_count: 0,
      search_history_stored: false,
      source: "network",
      metrics: {
        request_attempts: 1,
        requests_succeeded: 1,
        requests_failed: 0,
        retries_scheduled: 0,
        cancellations: 0,
        records_accepted: records.length,
        records_rejected: 0,
      },
      state: "ready",
      ...overrides,
    },
  };
}

function configurationDocument(revision: number): ConfigurationDocument {
  return {
    schema_version: 1,
    revision,
    networks: { home: { mtu: 1280 } },
  };
}

function configurationHistory(revision: number): ConfigurationHistoryEntry {
  return {
    transaction_id: `tx-${revision}`,
    revision,
    previous_revision: revision - 1,
    action: "apply",
    target_revision: null,
    actor: "owner",
    source: "webui",
    occurred_at: "2026-11-02T00:00:00Z",
    changed_paths: ["/networks/home/mtu"],
  };
}

function diagnosticsFixture(): NodeDiagnosticsSnapshot {
  return {
    diagnostic_id: "diagnostic-w7-05",
    started_at_unix_ms: 1_700_000_000_000,
    completed_at_unix_ms: 1_700_000_001_250,
    timed_out: false,
    lifecycle: snapshot.lifecycle,
    retained_owner_networks: [],
    cleanup_candidate_networks: ["home"],
    residue: {
      sessions_remaining: 1,
      listeners_remaining: 0,
      peers_remaining: 0,
      embedded_services_remaining: 0,
      configuration_retained: true,
      residual_networks: ["home"],
      cleanup_steps: [],
      issues: ["cleanup_incomplete"],
    },
    checks: [
      {
        layer: "exit",
        state: "failed",
        started_at_unix_ms: 1_700_000_000_900,
        duration_ms: 120,
        error_code: "diagnostic.exit.unreachable",
        message_key: "diagnostic.message.exit_failed",
        suggestion_key: "diagnostic.suggestion.exit_retry",
      },
      {
        layer: "network",
        state: "passed",
        started_at_unix_ms: 1_700_000_000_100,
        duration_ms: 15,
        error_code: null,
        message_key: "diagnostic.message.network_passed",
        suggestion_key: null,
      },
      {
        layer: "coordinator",
        state: "unsupported",
        started_at_unix_ms: 1_700_000_000_500,
        duration_ms: 30,
        error_code: "diagnostic.coordinator.unsupported",
        message_key: "diagnostic.message.coordinator_unsupported",
        suggestion_key: "diagnostic.suggestion.self_hosted",
      },
      {
        layer: "tun",
        state: "no_permission",
        started_at_unix_ms: 1_700_000_000_300,
        duration_ms: 45,
        error_code: "diagnostic.tun.permission_denied",
        message_key: "diagnostic.message.tun_no_permission",
        suggestion_key: "diagnostic.suggestion.tun_permission",
      },
      {
        layer: "relay",
        state: "passed",
        started_at_unix_ms: 1_700_000_000_700,
        duration_ms: 40,
        error_code: null,
        message_key: "diagnostic.message.relay_passed",
        suggestion_key: null,
      },
    ],
    exit_health: {
      evidence: [
        {
          layer: "process",
          state: "passed",
          source: "local_process",
          observed_at_unix_ms: 1_700_000_001_000,
          duration_ms: 1,
          target: null,
          protocol: null,
          error_code: null,
        },
        {
          layer: "listening",
          state: "passed",
          source: "local_socket",
          observed_at_unix_ms: 1_700_000_001_010,
          duration_ms: 2,
          target: null,
          protocol: null,
          error_code: null,
        },
        {
          layer: "network",
          state: "passed",
          source: "local_network",
          observed_at_unix_ms: 1_700_000_001_020,
          duration_ms: 3,
          target: null,
          protocol: null,
          error_code: null,
        },
        {
          layer: "dns",
          state: "degraded",
          source: "controlled_probe",
          observed_at_unix_ms: 1_700_000_001_030,
          duration_ms: 250,
          target: { kind: "dns_resolver" },
          protocol: "dns",
          error_code: "exit.health.dns_timeout",
        },
        {
          layer: "internet_reachability",
          state: "failed",
          source: "controlled_probe",
          observed_at_unix_ms: 1_700_000_001_040,
          duration_ms: 1500,
          target: { kind: "ipv6_internet" },
          protocol: "ipv6",
          error_code: "exit.health.ipv6_unreachable",
        },
      ],
      max_age_ms: 90_000,
      retest: {
        phase: "completed",
        requested_at_unix_ms: 1_700_000_000_500,
        started_at_unix_ms: 1_700_000_000_600,
        finished_at_unix_ms: 1_700_000_001_250,
      },
    },
    exit_health_assessment: {
      state: "degraded",
      default_candidate: false,
      reason_code: "exit.health.partially_available",
      affected_layers: ["dns", "internet_reachability"],
      affected_targets: [{ kind: "dns_resolver" }, { kind: "ipv6_internet" }],
      affected_protocols: ["dns", "ipv6"],
      fresh_evidence_count: 5,
      observed_at_unix_ms: 1_700_000_001_250,
      source: "controlled_probe",
    },
    leak_detection: {
      generated_at_unix_ms: 1_700_000_001_200,
      max_age_ms: 90_000,
      environment: {
        platform: "linux",
        dns_mode: "doh",
        protected_path_active: true,
        ipv4_carrier_available: true,
        ipv6_carrier_available: false,
      },
      evidence: [
        {
          target: "dns_resolver",
          state: "passed",
          source: "managed_doh",
          observed_at_unix_ms: 1_700_000_001_100,
          duration_ms: 2,
          error_code: null,
          isolation_action: null,
        },
        {
          target: "browser_application_dns",
          state: "not_tested",
          source: "application_behavior_probe",
          observed_at_unix_ms: 1_700_000_001_120,
          duration_ms: 0,
          error_code: "leak_detection.probe_not_configured",
          isolation_action: null,
        },
        {
          target: "ipv4_default_route",
          state: "failed",
          source: "local_routing_table",
          observed_at_unix_ms: 1_700_000_001_140,
          duration_ms: 3,
          error_code:
            "leak_detection.ipv4_default_route_outside_protected_path",
          isolation_action: null,
        },
        {
          target: "ipv6_carrier",
          state: "unsupported",
          source: "link_capability",
          observed_at_unix_ms: 1_700_000_001_160,
          duration_ms: 1,
          error_code: "leak_detection.ipv6_carrier_unavailable",
          isolation_action: "blocked_unavailable_ipv6",
        },
      ],
    },
    leak_detection_assessment: {
      state: "leak_detected",
      reason_code: "leak_detection.leak_detected",
      fail_closed_required: true,
      affected_protocols: ["ipv4", "ipv6"],
      affected_targets: ["ipv4_default_route", "ipv6_carrier"],
    },
    recovery_actions: [
      {
        action_id: "cleanup_residuals",
        impact_key: "diagnostic.recovery.impact.cleanup_residuals",
        confirmation_required: true,
      },
    ],
    sanitized_report:
      "diagnostic_id=diagnostic-w7-05\nnetwork=passed\ndns=not_tested\nexit=failed",
  };
}

function operationFixture(
  overrides: Partial<NodeOperationSnapshot> = {},
): NodeOperationSnapshot {
  return {
    operation_id: "op-w7-05-diagnostics",
    kind: "diagnostics",
    state: "succeeded",
    stage: "complete",
    attempt: 1,
    max_attempts: 1,
    cancellable: false,
    cancel_blocked_reason: "operation.cancel.not_supported",
    ...overrides,
  } as NodeOperationSnapshot;
}

function mockConfigurationCommands(): void {
  vi.mocked(sendCommand).mockImplementation(
    async (request): Promise<NodeApiCommandResponse> => {
      const command = request.request.command.command;
      let outcome: NodeCommandOutcome;
      if (command === "get_configuration") {
        outcome = { status: "configuration", data: configurationDocument(2) };
      } else if (command === "get_configuration_history") {
        outcome = {
          status: "configuration_history",
          data: [configurationHistory(2)],
        };
      } else {
        throw new Error(`unexpected command ${command}`);
      }
      return {
        schema_version: 1,
        request_id: request.request.request_id,
        server_time: "2026-11-02T00:00:00Z",
        result: { request_id: request.request.request_id, outcome },
      };
    },
  );
}

async function expectModulePages(
  user: ReturnType<typeof userEvent.setup>,
  module: string,
  pages: string[],
): Promise<void> {
  if (module === "features") {
    const buttons = Array.from(document.querySelectorAll<HTMLButtonElement>(".module-feature-list .module-button"));
    expect(buttons.map((button) => button.dataset.pageId)).toEqual(pages);
    await user.click(buttons[0]);
    expect(document.querySelector(".page-tabs")).toBeNull();
    return;
  }
  const moduleButton = document.querySelector<HTMLButtonElement>(`.module-button[aria-label="translated:nav.${module}"]`);
  if (!moduleButton) throw new Error(`module ${module} is not visible`);
  await user.click(moduleButton);
  expect(Array.from(document.querySelectorAll(".page-tabs .page-tab span"))
    .map((item) => item.textContent)).toEqual(pages.map((page) => `translated:nav.${page}`));
}

async function selectModulePage(
  user: ReturnType<typeof userEvent.setup>,
  module: string,
  page: string,
): Promise<void> {
  if (module === "features") {
    const button = document.querySelector<HTMLButtonElement>(`.module-feature-list [data-page-id="${page}"]`);
    if (!button) throw new Error(`page ${page} is not visible`);
    await user.click(button);
    return;
  }
  const moduleButton = document.querySelector<HTMLButtonElement>(`.module-button[aria-label="translated:nav.${module}"]`);
  if (!moduleButton) throw new Error(`module ${module} is not visible`);
  await user.click(moduleButton);
  const pageButton = await waitFor(() => {
    const button = document.querySelector<HTMLButtonElement>(`.page-tabs .page-tab[aria-label="translated:nav.${page}"]`)
      ?? Array.from(document.querySelectorAll<HTMLButtonElement>(".page-tabs .page-tab"))
        .find((candidate) => candidate.textContent?.includes(`translated:nav.${page}`));
    if (!button) throw new Error(`page ${page} is not visible`);
    return button;
  });
  await user.click(pageButton);
}

async function showJoinedNetworks(): Promise<HTMLElement> {
  const tab = await waitFor(() => {
    const button = screen.getByRole("button", { name: "translated:nav.networks" });
    expect(button).toBeEnabled();
    return button;
  });
  fireEvent.click(tab);
  fireEvent.click(await screen.findByRole("button", { name: "translated:network.view.list" }));
  return screen.findByTestId("joined-networks-section");
}

beforeEach(() => {
  vi.clearAllMocks();
  installTestI18nRuntime();
  SilentWebSocket.instances = [];
  vi.stubGlobal("WebSocket", SilentWebSocket);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("React WebUI shell", () => {
  it("uses the first live state when it arrives before the startup HTTP read", async () => {
    authenticate();
    let resolveRead!: (state: NodeSnapshot) => void;
    vi.mocked(loadSnapshot).mockReturnValueOnce(new Promise((resolve) => {
      resolveRead = resolve;
    }));
    const { queryClient } = renderApp();

    await screen.findByRole("heading", { name: "translated:state.initial_loading.title" });
    expect(loadSnapshot).toHaveBeenCalledOnce();
    const signal = vi.mocked(loadSnapshot).mock.calls[0]?.[1];
    const socket = SilentWebSocket.instances.at(-1)!;

    act(() => socket.emit("message", new MessageEvent("message", {
      data: JSON.stringify({ schema_version: 1, type: "snapshot", snapshot: populatedSnapshot }),
    })));
    await screen.findByTestId("overview-connections");
    expect(signal?.aborted).toBe(true);

    await act(async () => resolveRead(snapshot));
    expect(queryClient.getQueryState(["node-snapshot", 1])).toMatchObject({
      data: expect.objectContaining({ networks: populatedSnapshot.networks }),
      error: null,
      fetchStatus: "idle",
    });
    expect(screen.queryByText("translated:common.operation_failed_generic")).not.toBeInTheDocument();
  });

  it("keeps the startup animation visible while retrying an unavailable node", async () => {
    authenticate();
    vi.mocked(loadSnapshot).mockRejectedValueOnce(new HttpError(503, null));
    renderApp();

    const loading = await screen.findByRole("heading", { name: "translated:state.initial_loading.title" });
    expect(loading.closest("[aria-busy]")).toHaveAttribute("aria-busy", "true");
    expect(loading.parentElement?.parentElement?.querySelector(".spin")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "translated:state.error.title" })).not.toBeInTheDocument();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    expect(loadSnapshot).toHaveBeenCalledTimes(2);
  });

  it("offers manual retry after the startup reads keep failing", async () => {
    authenticate();
    vi.mocked(loadSnapshot).mockRejectedValue(new HttpError(503, null));
    renderApp();

    expect(await screen.findByRole("heading", { name: "translated:state.error.title" }))
      .toBeInTheDocument();
    expect(loadSnapshot).toHaveBeenCalledTimes(3);
    expect(screen.getByRole("button", { name: "translated:common.retry" })).toBeInTheDocument();
  });

  it("offers a retry when node status times out during startup", async () => {
    authenticate();
    vi.mocked(loadSnapshot).mockRejectedValueOnce(new HttpError(504, null));
    renderApp();

    expect(await screen.findByRole("heading", { name: "translated:state.error.title" }))
      .toBeInTheDocument();
    expect(screen.getByText("translated:state.error.read_timeout")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "translated:common.retry" }));

    await screen.findByTestId("page-command-surface");
    expect(screen.queryByText("translated:state.error.read_timeout")).not.toBeInTheDocument();
  });

  it("shows the owner password login surface before authentication", async () => {
    vi.mocked(loadOwnerSession).mockResolvedValue({ authenticated: false });
    renderApp();

    expect(
      await screen.findByRole("heading", {
        name: "translated:owner_auth.login.title",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", {
        name: "translated:owner_auth.password.login",
      }),
    ).toBeDisabled();
    expect(loadManifest).not.toHaveBeenCalled();
    expect(loadSnapshot).not.toHaveBeenCalled();
  });

  it("never shows an owner login in the desktop OS-owner surface", async () => {
    authenticate();
    vi.mocked(loadOwnerSession).mockResolvedValue({
      authenticated: true,
      password_configured: true,
      desktop_os_owner: true,
    });
    renderApp();

    expect(
      await screen.findByRole("heading", { name: "translated:page.overview" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "translated:owner_auth.login.title" }),
    ).not.toBeInTheDocument();
    expect(loadManifest).toHaveBeenCalledOnce();
  });

  it("renews an expired desktop owner session without showing owner login", async () => {
    authenticate();
    const desktopSession = {
      authenticated: true,
      password_configured: true,
      desktop_os_owner: true,
    };
    vi.mocked(loadOwnerSession).mockResolvedValue(desktopSession);
    vi.mocked(loadSnapshot)
      .mockRejectedValueOnce(new AuthenticationError())
      .mockResolvedValue(snapshot);
    renderApp();

    expect(
      await screen.findByRole("heading", { name: "translated:page.overview" }),
    ).toBeInTheDocument();
    expect(loadOwnerSession).toHaveBeenCalledTimes(2);
    expect(
      screen.queryByRole("heading", { name: "translated:owner_auth.login.title" }),
    ).not.toBeInTheDocument();
  });

  it("renews an expired passwordless owner session without showing owner login", async () => {
    authenticate();
    vi.mocked(loadOwnerSession).mockResolvedValue({
      authenticated: true,
      password_configured: false,
      passwordless_login: true,
    });
    vi.mocked(loadManifest).mockRejectedValueOnce(new AuthenticationError());
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    expect(loadOwnerSession).toHaveBeenCalledTimes(2);
    expect(loginWithPassword).not.toHaveBeenCalled();
    expect(screen.queryByRole("heading", { name: "translated:owner_auth.login.title" })).not.toBeInTheDocument();
  });

  it("keeps local endpoint errors out of the authentication screen", async () => {
    vi.mocked(loadOwnerSession).mockRejectedValue(
      new Error("request failed at http://127.0.0.1:8080/internal"),
    );
    renderApp();

    expect(
      await screen.findByRole("heading", {
        name: "translated:owner_auth.session.auth_failed",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("translated:common.operation_failed_generic"))
      .toBeInTheDocument();
    expect(screen.queryByText(/127\.0\.0\.1:8080/)).not.toBeInTheDocument();
    expect(screen.queryByText(/internal/)).not.toBeInTheDocument();
  });

  it("renders the main sections and their independent icon tabs in order", async () => {
    authenticate();
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    const sidebar = within(screen.getByRole("navigation", { name: "translated:common.main_navigation" }));
    expect(Array.from(sidebar.getByRole("button", { name: "translated:nav.overview" }).closest("nav")!.querySelectorAll(".module-button")).map((button) => button.getAttribute("aria-label"))).toEqual([
      "translated:nav.overview", "translated:nav.networks", "translated:nav.nodes", "translated:nav.mesh_network", "translated:nav.exit_node", "translated:nav.files", "translated:nav.relay", "translated:nav.routing", "translated:nav.settings",
    ]);
    await expectModulePages(user, "overview", []);
    await expectModulePages(user, "nodes", ["node_runtime", "identity", "logs"]);
    expect(screen.getByRole("heading", { name: "translated:page.node_runtime" })).toBeInTheDocument();
    await expectModulePages(user, "routing", ["routing", "mesh_dns", "traffic"]);
    expect(screen.getByRole("heading", { name: "translated:page.routing" })).toBeInTheDocument();
    expect(sidebar.getByText("translated:nav.features")).toHaveClass("module-group-label");
    expect(sidebar.queryByRole("button", { name: "translated:nav.features" })).not.toBeInTheDocument();
    await expectModulePages(user, "features", ["mesh_network", "exit_node", "files", "relay"]);
    await selectModulePage(user, "features", "files");
    expect(sidebar.getByRole("button", { name: "translated:nav.files" })).toHaveAttribute("aria-current", "page");
    expect(sidebar.getByRole("button", { name: "translated:nav.files" }).querySelector("svg")).toBeInTheDocument();
    await expectModulePages(user, "settings", ["settings", "configuration"]);
  });

  it("opens the network topology first and reaches discovery from a labeled icon", async () => {
    authenticate();
    const user = userEvent.setup();
    const { container } = renderApp();
    await screen.findByRole("heading", { name: "translated:page.overview", level: 1 });
    await user.click(screen.getByRole("button", { name: "translated:nav.networks" }));

    await screen.findByRole("heading", { name: "translated:network.tab.mine", level: 1 });
    const stage = container.querySelector(".topology-stage");
    const joined = screen.getByTestId("joined-networks-section");
    expect(stage).toBeInTheDocument();
    expect(stage!.compareDocumentPosition(joined) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.queryByTestId("discovery-results-section")).not.toBeInTheDocument();
    const discover = screen.getByRole("button", { name: "translated:nav.network_discovery" });
    expect(discover).toHaveTextContent(/^$/);
    discover.focus();
    await user.keyboard("{Enter}");
    expect(await screen.findByTestId("discovery-results-section")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "translated:nav.networks" })).toHaveAttribute("aria-current", "page");
  });

  it("shows verifiable identity details with rotation impact and a recovery entry", async () => {
    authenticate({
      ...snapshot,
      identity: {
        node_id: "node-current",
        display_name: "Home node",
        public_key_fingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        created_at_unix_ms: 1_700_000_000_000,
      },
    });
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "identity");

    expect(
      await screen.findByRole("heading", { name: "translated:page.identity" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Home node")).toBeInTheDocument();
    expect(screen.getByText("node-current")).toBeInTheDocument();
    expect(
      screen.getByText("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("translated:identity.rotation.title"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("translated:identity.rotation.impact"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("translated:identity.security.detail"),
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", {
        name: "translated:identity.security.settings_button",
      }),
    );
    expect(
      await screen.findByRole("heading", { name: "translated:nav.settings" }),
    ).toBeInTheDocument();
  });

  it.each([false, true])("keeps a successful rename when the activity record could not be saved (polled: %s)", async (polled) => {
    const current = { ...populatedSnapshot, embedded_services: [] };
    authenticate(current);
    const renamed = {
      ...current,
      revision: populatedSnapshot.revision + 1,
      identity: { ...populatedSnapshot.identity!, display_name: "Travel node" },
    };
    vi.mocked(sendCommand).mockImplementationOnce(async ({ request }) => {
      const result = {
        request_id: request.request_id,
        outcome: { status: "snapshot", data: renamed } as unknown as ProjectedNodeCommandOutcome,
        warning: "activity_not_saved" as const,
      };
      const operation = operationFixture({ operation_id: "op-rename", result });
      if (polled) vi.mocked(waitForOperation).mockResolvedValueOnce(operation);
      return {
        schema_version: 1,
        request_id: request.request_id,
        server_time: "2026-12-03T00:00:00Z",
        ...(polled
          ? { operation: { ...operation, state: "running", result: undefined } }
          : { result }),
      };
    });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "identity");
    const form = await openPageAction(user, "set_node_display_name");
    const name = within(form).getByRole("textbox", { name: "translated:field.display_name" });
    await user.clear(name);
    await user.type(name, "Travel node");
    await user.click(actionSubmitButton(form, "set_node_display_name"));
    const confirmation = await screen.findByTestId("action-confirmation");
    await user.click(within(confirmation).getByRole("button", { name: "translated:common.confirm_action" }));
    expect(vi.mocked(sendCommand).mock.calls[0][0].request.command).toEqual({
      command: "set_node_display_name", payload: { display_name: "Travel node" },
    });
    expect(await screen.findByRole("heading", { name: "Travel node" })).toBeInTheDocument();
    expect(screen.getByText("translated:operation.activity_not_saved").closest('[role="status"]')).toBeInTheDocument();
    if (polled) {
      expect(screen.getByTestId("operation-status")).toHaveTextContent("translated:operation.state.succeeded");
      expect(screen.queryByRole("button", { name: "translated:operation.retry" })).not.toBeInTheDocument();
    }
    expect(sendCommand).toHaveBeenCalledTimes(1);
  });

  it("applies a one-POST identity rotation without polling or a stale refresh", async () => {
    const oldFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const newFingerprint = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    authenticate({
      ...snapshot,
      identity: {
        node_id: "node-current",
        display_name: "Home node",
        public_key_fingerprint: oldFingerprint,
        created_at_unix_ms: 1_700_000_000_000,
      },
    });
    const outcome: NodeCommandOutcome = {
      status: "identity_rotated",
      data: {
        old_node_id: "node-current",
        new_node_id: "node-rotated",
        old_fingerprint: oldFingerprint,
        new_fingerprint: newFingerprint,
        created_at_unix_ms: 1_700_000_100_000,
        affected_configured_network_count: 0,
        owner_initialized: true,
        owner_sessions_invalidated: true,
      },
    };
    vi.mocked(sendCommand).mockImplementation(
      async (request): Promise<NodeApiCommandResponse> => ({
        schema_version: 1,
        request_id: request.request.request_id,
        server_time: "2026-11-02T00:00:00Z",
        result: { request_id: request.request.request_id, outcome },
        operation: {
          operation_id: "op-identity-rotation",
          state: "succeeded",
          stage: "complete",
          attempt: 1,
          max_attempts: 1,
          cancellable: false,
          cancel_blocked_reason: "operation.cancel.not_supported",
          result: { request_id: request.request.request_id, outcome },
        } as NodeOperationSnapshot,
      }),
    );
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "identity");
    await clickPageAction(user, "rotate_node_identity");
    const dialog = await screen.findByTestId("action-confirmation");
    expect(
      within(dialog).queryByRole("textbox", {
        name: "translated:field.expected_fingerprint",
      }),
    ).not.toBeInTheDocument();
    await user.click(
      within(dialog).getByRole("button", {
        name: "translated:common.confirm_action",
      }),
    );

    const operationStatus = await screen.findByTestId("operation-status");
    expect(operationStatus).toHaveTextContent(
      "translated:operation.state.succeeded",
    );
    expect(screen.getByText("node-rotated")).toBeInTheDocument();
    expect(screen.getByText(newFingerprint)).toBeInTheDocument();
    expect(screen.queryByText("node-current")).not.toBeInTheDocument();
    expect(sendCommand).toHaveBeenCalledTimes(1);
    expect(loadOperation).not.toHaveBeenCalled();
    expect(loadSnapshot).toHaveBeenCalledTimes(1);
    expect(vi.mocked(sendCommand).mock.calls[0][0].request.command).toEqual({
      command: "rotate_node_identity",
      payload: { expected_fingerprint: oldFingerprint },
    });
    await user.click(screen.getByRole("button", { name: "translated:nav.settings" }));
    expect(screen.queryByTestId("operation-status")).not.toBeInTheDocument();
  });

  it("renders authoritative interfaces and diagnostics on node runtime", async () => {
    if (!window.FuckIPV6I18n) throw new Error("i18n runtime is missing");
    window.FuckIPV6I18n.tr = (_locale, key, params) =>
      `translated:${key}:${JSON.stringify(params ?? {})}`;
    authenticate({
      ...snapshot,
      lifecycle: { ...snapshot.lifecycle, phase: "running" },
      tun_capabilities: {
        schema_version: 1,
        platform: "linux",
        supported: true,
        can_rebuild: false,
        reasons: ["permission_denied", "device_unavailable"],
      },
      interfaces: [
        {
          index: 7,
          name: "fk-home",
          kind: "tun",
          ownership: "product",
          status: "up",
          mtu: 1420,
          addresses: [{ address: "fd00::2", prefix_len: 64 }],
          default_ipv4: false,
          default_ipv6: true,
        },
      ],
      interface_problems: [
        {
          code: "unavailable",
          category: "dependency",
          message: "raw host interface error",
          message_key: "error.operation_unavailable",
          params: {},
          network_name: "home",
          retryable: true,
        },
      ],
    });
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");

    const interfaces = await screen.findByTestId("runtime-interfaces");
    expect(within(interfaces).getByText("fk-home")).toBeInTheDocument();
    expect(interfaces).toHaveTextContent(
      '"kind":"translated:interface.kind.tun"',
    );
    expect(interfaces).toHaveTextContent(
      '"ownership":"translated:interface.ownership.product"',
    );
    expect(interfaces).toHaveTextContent('"addresses":"fd00::2/64"');
    expect(interfaces).toHaveTextContent(
      "translated:runtime.row.interface_defaults",
    );

    const problems = screen.getByTestId("runtime-interface-problems");
    expect(within(problems).getByText("home")).toBeInTheDocument();
    expect(problems).toHaveTextContent(
      "translated:error.operation_unavailable",
    );
    expect(problems).not.toHaveTextContent("raw host interface error");

    const tun = screen.getByTestId("runtime-tun");
    expect(tun).toHaveTextContent("translated:runtime.row.tun_platform");
    expect(tun).toHaveTextContent(
      "translated:runtime.value.tun_platform.linux",
    );
    expect(tun).toHaveTextContent(
      "translated:runtime.value.tun_reason.permission_denied",
    );
    expect(tun).toHaveTextContent(
      "translated:runtime.value.tun_reason.device_unavailable",
    );
    // Linux is the only platform with device evidence, so its snapshot must not carry the
    // "not verified on device" marker.
    expect(
      within(tun).queryByTestId("tun-unverified-platform"),
    ).not.toBeInTheDocument();
  });

  it("renders a fixed, sanitized diagnostic report with explicit recovery impact", async () => {
    const writeText = vi
      .spyOn(navigator.clipboard, "writeText")
      .mockResolvedValue(undefined);
    authenticate({
      ...snapshot,
      lifecycle: { ...snapshot.lifecycle, phase: "running" },
    });
    const diagnostics = diagnosticsFixture();
    vi.mocked(sendCommand).mockImplementation(
      async (request): Promise<NodeApiCommandResponse> => {
        const outcome: NodeCommandOutcome = {
          status: "diagnostics",
          data: diagnostics,
        };
        const operation = operationFixture({
          result: {
            request_id: request.request.request_id,
            outcome,
          },
        });
        return {
          schema_version: 1,
          request_id: request.request.request_id,
          server_time: "2026-11-03T00:00:00Z",
          result: { request_id: request.request.request_id, outcome },
          operation,
        };
      },
    );
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");
    await clickPageAction(user, "get_node_diagnostics");
    expect(screen.queryByTestId("action-card-get_node_diagnostics")).not.toBeInTheDocument();
    const diagnosticsPanel = await screen.findByTestId("runtime-diagnostics");
    await waitFor(() =>
      expect(diagnosticsPanel).toHaveTextContent("diagnostic-w7-05"),
    );
    expect(
      Array.from(
        diagnosticsPanel.querySelectorAll("[data-diagnostic-layer]"),
      ).map((row) => [
        row.getAttribute("data-diagnostic-layer"),
        row.getAttribute("data-diagnostic-state"),
      ]),
    ).toEqual([
      ["network", "passed"],
      ["dns", "not_tested"],
      ["tun", "no_permission"],
      ["coordinator", "unsupported"],
      ["relay", "passed"],
      ["exit", "failed"],
    ]);
    expect(diagnosticsPanel).toHaveTextContent(
      "translated:diagnostic.message.tun_no_permission",
    );
    expect(diagnosticsPanel).toHaveTextContent(
      "translated:diagnostic.suggestion.exit_retry",
    );

    const exitHealth = within(diagnosticsPanel).getByTestId(
      "diagnostic-exit-health",
    );
    expect(exitHealth).toHaveAttribute("data-exit-health-state", "degraded");
    expect(exitHealth).toHaveAttribute(
      "data-exit-health-default-candidate",
      "false",
    );
    expect(exitHealth).toHaveTextContent(
      "translated:diagnostic.exit_health.state.degraded",
    );
    expect(exitHealth).toHaveTextContent("exit.health.partially_available");
    expect(exitHealth).toHaveTextContent(
      "translated:diagnostic.exit_health.retest_phase.completed",
    );
    expect(
      Array.from(exitHealth.querySelectorAll("[data-exit-health-layer]")).map(
        (row) => [
          row.getAttribute("data-exit-health-layer"),
          row.getAttribute("data-exit-health-state"),
        ],
      ),
    ).toEqual([
      ["process", "passed"],
      ["listening", "passed"],
      ["network", "passed"],
      ["dns", "degraded"],
      ["internet_reachability", "failed"],
    ]);

    const leakDetection = within(diagnosticsPanel).getByTestId(
      "diagnostic-leak-detection",
    );
    expect(leakDetection).toHaveAttribute(
      "data-leak-detection-state",
      "leak_detected",
    );
    expect(leakDetection).toHaveAttribute(
      "data-leak-detection-fail-closed",
      "true",
    );
    expect(leakDetection).toHaveTextContent(
      "translated:diagnostic.leak_detection.state.leak_detected",
    );
    expect(leakDetection).toHaveTextContent("leak_detection.leak_detected");
    expect(
      Array.from(leakDetection.querySelectorAll("[data-leak-target]")).map(
        (row) => [
          row.getAttribute("data-leak-target"),
          row.getAttribute("data-leak-state"),
        ],
      ),
    ).toEqual([
      ["dns_resolver", "passed"],
      ["browser_application_dns", "not_tested"],
      ["ipv4_default_route", "failed"],
      ["ipv6_carrier", "unsupported"],
    ]);
    expect(leakDetection).toHaveTextContent(
      "translated:diagnostic.leak_detection.evidence_state.not_tested",
    );
    expect(leakDetection).toHaveTextContent(
      "translated:diagnostic.leak_detection.evidence_state.unsupported",
    );
    expect(leakDetection).toHaveTextContent(
      "translated:diagnostic.leak_detection.isolation_action.blocked_unavailable_ipv6",
    );

    const recovery = diagnosticsPanel.querySelector(
      '[data-recovery-action-id="cleanup_residuals"]',
    );
    expect(recovery).toHaveTextContent(
      "translated:diagnostic.recovery.impact.cleanup_residuals",
    );
    expect(recovery).toHaveTextContent(
      "translated:diagnostic.recovery.confirmation_required",
    );
    expect(diagnosticsPanel).not.toHaveTextContent(
      /Bearer|secret|password|token|raw stderr|\/home\//i,
    );

    await user.click(
      within(diagnosticsPanel).getByText("translated:diagnostic.report"),
    );
    await user.click(
      within(diagnosticsPanel).getByRole("button", {
        name: "translated:diagnostic.copy_report",
      }),
    );
    await waitFor(() =>
      expect(writeText).toHaveBeenCalledWith(diagnostics.sanitized_report),
    );
    expect(within(diagnosticsPanel).getByRole("status")).toHaveTextContent(
      "translated:diagnostic.report_copied",
    );
    expect(loadSnapshot).toHaveBeenCalledTimes(1);
    expect(loadManifest).toHaveBeenCalledTimes(1);
    expect(sendCommand).toHaveBeenCalledTimes(1);
  });

  it("keeps diagnostics and restart independent and follows both operations across navigation", async () => {
    authenticate({ ...snapshot, lifecycle: { ...snapshot.lifecycle, phase: "running" } });
    const finish = new Map<string, (operation: NodeOperationSnapshot) => void>();
    vi.mocked(waitForOperation).mockImplementation((id) => new Promise((resolve) => finish.set(id, resolve)));
    vi.mocked(sendCommand).mockImplementation(async ({ request }) => ({
      schema_version: 1,
      request_id: request.request_id,
      server_time: "2026-11-03T00:00:00Z",
      operation: operationFixture({ operation_id: request.command.command, state: "running" }),
    }));
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");
    await clickPageAction(user, "get_node_diagnostics");
    await screen.findByTestId("operation-status");
    await clickPageAction(user, "restart_node");
    const confirmation = await screen.findByTestId("action-confirmation");
    await user.click(within(confirmation).getByRole("button", { name: "translated:common.confirm_action" }));
    expect(await screen.findAllByTestId("operation-status")).toHaveLength(2);

    await selectModulePage(user, "nodes", "identity");
    expect(screen.queryByTestId("operation-status")).not.toBeInTheDocument();
    await selectModulePage(user, "nodes", "node_runtime");
    expect(await screen.findAllByTestId("operation-status")).toHaveLength(2);
    await clickPageAction(user, "get_node_diagnostics");
    await clickPageAction(user, "restart_node");
    expect(screen.queryByTestId("action-confirmation")).not.toBeInTheDocument();
    expect(sendCommand).toHaveBeenCalledTimes(2);

    await act(async () => {
      for (const [id, resolve] of finish) resolve(operationFixture({ operation_id: id, state: "cancelled" }));
    });
    for (const status of screen.getAllByTestId("operation-status")) {
      expect(status).toHaveTextContent("translated:operation.state.cancelled");
    }
  });

  it("shows a network operation only for the network that submitted it", async () => {
    authenticate({
      ...populatedSnapshot,
      embedded_services: [],
      memberships: ["home", "studio"].map((network_name) => ({
        network_name,
        network_id: `net_${network_name}`,
        node_id: "node-visual-01",
        state: "active" as const,
        role: "owner" as const,
        local_policy_revision: 1,
        created_at_unix_ms: 1_700_000_000_000,
        updated_at_unix_ms: 1_700_000_000_000,
      })),
    });
    const pending = operationFixture({ operation_id: "home-invitation", state: "running" });
    let finish!: (operation: NodeOperationSnapshot) => void;
    vi.mocked(waitForOperation).mockImplementation(() => new Promise((resolve) => { finish = resolve; }));
    vi.mocked(sendCommand).mockImplementation(async ({ request }) => ({
      schema_version: 1, request_id: request.request_id,
      server_time: "2026-11-03T00:00:00Z", operation: pending,
    }));
    const user = userEvent.setup();
    renderApp();
    const openNetwork = async (name: string) => {
      const joined = await showJoinedNetworks();
      await user.click(within(joined).getByText(name));
    };
    await openNetwork("home");
    await user.click(screen.getByRole("button", { name: "translated:action.create_invitation" }));
    const form = await screen.findByTestId("action-card-create_invitation");
    await user.click(actionSubmitButton(form, "create_invitation"));
    const confirmation = await screen.findByTestId("action-confirmation");
    await user.click(within(confirmation).getByRole("button", { name: "translated:common.confirm_action" }));
    await user.keyboard("{Escape}");
    await screen.findByTestId("operation-status");

    await openNetwork("studio");
    expect(screen.queryByTestId("operation-status")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "translated:action.create_invitation" })).toBeEnabled();
    await openNetwork("home");
    expect(await screen.findByTestId("operation-status")).toHaveTextContent("translated:operation.state.running");
    expect(sendCommand).toHaveBeenCalledTimes(1);
    await act(async () => { finish({ ...pending, state: "cancelled" }); });
  });

  it("reuses an unconfirmed submission key only until an authoritative reply arrives", async () => {
    authenticate({ ...snapshot, lifecycle: { ...snapshot.lifecycle, phase: "running" } });
    const diagnostic = diagnosticsFixture();
    vi.mocked(sendCommand).mockRejectedValueOnce(new TypeError("response lost"));
    vi.mocked(sendCommand).mockImplementation(async ({ request }) => ({
      schema_version: 1,
      request_id: request.request_id,
      server_time: "2026-12-08T00:00:00Z",
      result: { request_id: request.request_id, outcome: { status: "diagnostics", data: diagnostic } as ProjectedNodeCommandOutcome },
    }));
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");
    await clickPageAction(user, "get_node_diagnostics");
    expect(await within(screen.getByTestId("page-command-surface")).findByRole("alert")).toBeInTheDocument();
    await clickPageAction(user, "get_node_diagnostics");
    await screen.findByTestId("runtime-diagnostics");
    await clickPageAction(user, "get_node_diagnostics");
    const [first, second, third] = vi.mocked(sendCommand).mock.calls.map(([payload]) => payload.idempotency_key);
    expect(second).toBe(first);
    expect(third).toBeTruthy();
    expect(third).not.toBe(first);
  });

  it("checks the accepted operation again without dispatching another command", async () => {
    authenticate({ ...snapshot, lifecycle: { ...snapshot.lifecycle, phase: "running" } });
    const running = operationFixture({ operation_id: "op-follow-up", state: "running" });
    vi.mocked(sendCommand).mockImplementation(async ({ request }) => ({
      schema_version: 1, request_id: request.request_id,
      server_time: "2026-12-08T00:00:00Z", operation: running,
    }));
    vi.mocked(waitForOperation).mockRejectedValueOnce(new NodeReadTimeoutError())
      .mockResolvedValueOnce({ ...running, state: "cancelled" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");
    await clickPageAction(user, "get_node_diagnostics");
    const check = await screen.findByRole("button", { name: "translated:operation.check_again" });
    await user.click(check);
    expect(await screen.findByTestId("operation-status")).toHaveTextContent("translated:operation.state.cancelled");
    expect(waitForOperation).toHaveBeenCalledTimes(2);
    expect(sendCommand).toHaveBeenCalledTimes(1);
  });

  it("uses distinct keys for consecutive batches of join-request approvals", async () => {
    const network_id = `net_${"A".repeat(43)}`;
    const requests: JoinRequest[] = ["B", "C", "D", "E"].map((id) => ({
      schema_version: 1, request_id: `join_${id.repeat(43)}`, network_id,
      applicant: { node_id: `node_${id.repeat(43)}`, display_name: `Device ${id}`, public_key_fingerprint: id },
      reason: "", reason_visibility: "owners_and_administrators", state: "pending", revision: 1,
      terms: { network_policy_revision: 1, privacy_policy_revision: 1, exit_contribution: "not_required" },
      grant_preview: { role: "member", capabilities: [], exit_contribution: "not_required", file_access: false, grants_data_plane_access: true },
      created_at_unix_ms: Date.now() - 1000, updated_at_unix_ms: Date.now() - 1000,
      expires_at_unix_ms: Date.now() + 60_000, reason_retention_until_unix_ms: Date.now() + 60_000,
    }));
    authenticate({ ...populatedSnapshot, embedded_services: [], memberships: [{
      network_name: "home", network_id, node_id: "node-owner", state: "active", role: "owner",
      local_policy_revision: 1, created_at_unix_ms: 1, updated_at_unix_ms: 1,
    }] });
    vi.mocked(sendCommand).mockImplementation(async ({ request }) => {
      const command = request.command;
      let outcome: NodeCommandOutcome;
      if (command.command === "list_join_requests") {
        outcome = { status: "join_requests", data: { network_id, requests } };
      } else if (command.command === "batch_review_join_requests") {
        outcome = { status: "join_requests_reviewed", data: { network_id, reviews: command.payload.reviews.map(({ request_id }) => ({
          request_id, revision: 2, state: "approved",
        })) } };
      } else throw new Error(`Unexpected command ${command.command}`);
      return { schema_version: 1, request_id: request.request_id, server_time: "2026-12-08T00:00:00Z",
        result: { request_id: request.request_id, outcome: outcome as ProjectedNodeCommandOutcome } };
    });
    const user = userEvent.setup();
    renderApp();
    const joined = await showJoinedNetworks();
    await user.click(within(joined).getByText("home"));
    await clickPageAction(user, "list_join_requests");
    const list = await screen.findByTestId("join-request-list");
    const approve = async () => {
      const rows = within(list).getAllByRole("checkbox").filter((box) => box !== within(list).getByRole("checkbox", { name: "translated:join_requests.select_all" }));
      await user.click(rows[0]);
      await user.click(rows[1]);
      await user.click(within(list).getByRole("button", { name: "translated:join_requests.batch.approve" }));
      const dialog = await screen.findByTestId("join-request-review-dialog");
      await user.click(within(dialog).getByRole("button", { name: "translated:join_requests.confirm_review" }));
      await waitFor(() => expect(dialog).not.toBeInTheDocument());
    };
    await approve();
    await approve();
    const batches = vi.mocked(sendCommand).mock.calls.map(([payload]) => payload)
      .filter(({ request }) => request.command.command === "batch_review_join_requests");
    expect(batches).toHaveLength(2);
    expect(batches[0].idempotency_key).not.toBe(batches[1].idempotency_key);
  });

  it("keeps cancellation non-terminal until the authoritative operation lookup finishes", async () => {
    authenticate({
      ...snapshot,
      lifecycle: { ...snapshot.lifecycle, phase: "running" },
    });
    const running = operationFixture({
      operation_id: "op-cancel-diagnostics",
      state: "running",
      cancellable: true,
      cancel_blocked_reason: null,
    });
    let resolveLookup!: (operation: NodeOperationSnapshot) => void;
    const lookup = new Promise<NodeOperationSnapshot>((resolve) => {
      resolveLookup = resolve;
    });
    vi.mocked(sendCommand).mockImplementation(
      async (request): Promise<NodeApiCommandResponse> => ({
        schema_version: 1,
        request_id: request.request.request_id,
        server_time: "2026-11-03T00:00:00Z",
        operation: running,
      }),
    );
    vi.mocked(waitForOperation).mockReturnValue(lookup);
    vi.mocked(cancelOperation).mockResolvedValue(running);
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");
    await clickPageAction(user, "get_node_diagnostics");
    expect(screen.queryByTestId("action-card-get_node_diagnostics")).not.toBeInTheDocument();
    await waitFor(() =>
      expect(waitForOperation).toHaveBeenCalledWith(
        "op-cancel-diagnostics",
        expect.objectContaining({ intervalMs: 1000 }),
      ),
    );
    const status = await screen.findByTestId("operation-status");
    expect(status).toHaveTextContent("translated:operation.state.running");
    await user.click(
      within(status).getByRole("button", {
        name: "translated:operation.cancel",
      }),
    );
    await waitFor(() =>
      expect(cancelOperation).toHaveBeenCalledWith("op-cancel-diagnostics"),
    );
    expect(status).toHaveTextContent("translated:operation.state.running");

    await act(async () => {
      resolveLookup({
        ...running,
        state: "cancelled",
        stage: "cancelled",
      });
      await lookup;
    });

    await waitFor(() =>
      expect(status).toHaveTextContent("translated:operation.state.cancelled"),
    );
    expect(
      within(status).queryByRole("button", {
        name: "translated:operation.cancel",
      }),
    ).not.toBeInTheDocument();
    expect(sendCommand).toHaveBeenCalledTimes(1);
  });

  it("renders authoritative routing summaries and navigates with the route identity", async () => {
    if (!window.FuckIPV6I18n) throw new Error("i18n runtime is missing");
    window.FuckIPV6I18n.tr = (_locale, key, params) =>
      `translated:${key}:${JSON.stringify(params ?? {})}`;

    const sourceNetwork = populatedSnapshot.networks[1];
    const sourceConfig = populatedSnapshot.configuration?.networks[1];
    if (!sourceNetwork || !sourceConfig)
      throw new Error("network fixture is missing");
    const officeNetwork = {
      ...sourceNetwork,
      name: "office",
      tun_name: "fk-office",
    };
    const rejectNetwork = {
      ...sourceNetwork,
      name: "reject",
      tun_name: "fk-reject",
    };
    const officeConfig = {
      ...sourceConfig,
      network_name: "office",
      tun_name: "fk-office",
    };
    const rejectConfig = {
      ...sourceConfig,
      network_name: "reject",
      tun_name: "fk-reject",
    };
    const routingSummaries: NodeRoutingSummarySnapshot[] = [
      {
        network_name: "home",
        default_action: { kind: "direct" },
        effective_target: null,
        enabled_rule_count: 2,
        last_applied_revision: 7,
        last_applied_at_unix_ms: 1_700_000_000_000,
        status: "current",
        problem: null,
      },
      {
        network_name: "studio",
        default_action: { kind: "network" },
        effective_target: { kind: "network", network_name: "studio" },
        enabled_rule_count: 3,
        last_applied_revision: 8,
        last_applied_at_unix_ms: 1_700_000_001_000,
        status: "stale",
        problem: {
          code: "unavailable",
          category: "dependency",
          message: "raw stopped",
          message_key: "runtime.routing.problem.stopped",
          params: {},
          network_name: "studio",
          retryable: true,
        },
      },
      {
        network_name: "office",
        default_action: { kind: "exit", value: "peer-1" },
        effective_target: { kind: "exit", node_id: "peer-1" },
        enabled_rule_count: 4,
        last_applied_revision: 9,
        last_applied_at_unix_ms: 1_700_000_002_000,
        status: "invalid",
        problem: {
          code: "invalid_request",
          category: "validation",
          message: "raw invalid",
          message_key: "runtime.routing.problem.invalid",
          params: {},
          network_name: "office",
          retryable: false,
        },
      },
      {
        network_name: "reject",
        default_action: { kind: "reject" },
        effective_target: null,
        enabled_rule_count: 5,
        last_applied_revision: 10,
        last_applied_at_unix_ms: 1_700_000_003_000,
        status: "apply_failed",
        problem: {
          code: "internal",
          category: "internal",
          message: "raw rollback",
          message_key: "runtime.routing.problem.rollback_failed",
          params: {},
          network_name: "reject",
          retryable: true,
        },
      },
    ];

    authenticate({
      ...populatedSnapshot,
      lifecycle: { ...populatedSnapshot.lifecycle, phase: "running" },
      memberships: [
        {
          network_name: "home",
          network_id: "net_home_routing",
          node_id: "node-visual-01",
          state: "active",
          role: "member",
          local_policy_revision: 4,
          network_policy_revision: 4,
          privacy_policy_revision: 2,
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
        {
          network_name: "studio",
          network_id: "net_studio_routing",
          node_id: "node-visual-01",
          state: "active",
          role: "member",
          local_policy_revision: 4,
          network_policy_revision: 4,
          privacy_policy_revision: 2,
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
      networks: [...populatedSnapshot.networks, officeNetwork, rejectNetwork],
      configuration: {
        networks: [
          ...(populatedSnapshot.configuration?.networks ?? []),
          officeConfig,
          rejectConfig,
        ],
      },
      routing_summaries: routingSummaries,
      traffic_routing_page: trafficRoutingPageFixture(),
    });
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");

    const routing = await screen.findByTestId("runtime-routing");
    expect(routing.querySelectorAll("[data-routing-network]")).toHaveLength(4);
    expect(
      Array.from(routing.querySelectorAll("[data-routing-status]")).map((row) =>
        row.getAttribute("data-routing-status"),
      ),
    ).toEqual(["current", "stale", "invalid", "apply_failed"]);

    const home = routing.querySelector('[data-routing-network="home"]');
    expect(home).toHaveTextContent("translated:routing.status.current");
    expect(home).toHaveTextContent("translated:routing.action.direct");
    expect(home).toHaveTextContent('"target":"translated:common.none"');
    expect(home).toHaveTextContent('"rules":"2"');
    expect(home).toHaveTextContent('"revision":"7"');
    expect(home).toHaveTextContent('"applied":"2023-11-14T22:13:20.000Z"');

    const studio = routing.querySelector('[data-routing-network="studio"]');
    expect(studio).toHaveTextContent("translated:routing.action.network");
    expect(studio).toHaveTextContent(/translated:routing\.target\.network/);
    expect(studio).toHaveTextContent("studio");
    expect(studio).toHaveTextContent(
      "translated:runtime.routing.problem.stopped",
    );

    const office = routing.querySelector('[data-routing-network="office"]');
    expect(office).toHaveTextContent("translated:routing.action.exit");
    expect(office).toHaveTextContent(/translated:routing\.target\.exit/);
    expect(office).toHaveTextContent("peer-1");
    expect(office).toHaveTextContent(
      "translated:runtime.routing.problem.invalid",
    );

    const reject = routing.querySelector('[data-routing-network="reject"]');
    expect(reject).toHaveTextContent("translated:routing.action.reject");
    expect(reject).toHaveTextContent(
      "translated:runtime.routing.problem.rollback_failed",
    );
    expect(routing).not.toContainElement(
      routing.querySelector('[data-testid="configuration-workspace"]'),
    );

    await user.click(
      within(studio as HTMLElement).getByRole("button", {
        name: "translated:routing.manage",
      }),
    );
    expect(
      await screen.findByRole("heading", { name: "translated:page.routing" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("combobox", {
        name: "translated:traffic.routing.test.network",
      }),
    ).toHaveValue("net_studio_routing");
  });

  it("mounts one authoritative traffic workflow and no duplicate exit-node editor", async () => {
    const user = userEvent.setup();
    authenticate({
      ...populatedSnapshot,
      traffic_routing_page: trafficRoutingPageFixture(),
    });
    const { container } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await user.click(container.querySelector<HTMLButtonElement>('.module-button[aria-label="translated:nav.routing"]')!);
    await user.click(container.querySelector<HTMLButtonElement>('.page-tabs .page-tab[aria-label="translated:nav.routing"]')!);

    expect(
      await screen.findByRole("heading", { name: "translated:page.routing" }),
    ).toBeInTheDocument();
    expect(
      container.querySelectorAll(".traffic-routing-workspace"),
    ).toHaveLength(1);
    const commandSurface = await screen.findByTestId("page-command-surface");
    expect(commandSurface).toBeInTheDocument();
    expect(
      container.querySelector('[data-ui-region="action-panel"]'),
    ).toBeNull();
    const routingPage = manifest.pages.find((page) => page.id === "routing");
    const trafficActionLabels = (routingPage?.actions ?? [])
      .filter((action) => action.id.includes("traffic_policy"))
      .map((action) => `translated:${action.label_key}`);
    for (const label of trafficActionLabels) {
      expect(within(commandSurface).queryByText(label)).toBeNull();
    }

    await selectModulePage(user, "features", "exit_node");
    await screen.findByRole("heading", { name: "translated:page.exit_node" });
    expect(container.querySelector(".traffic-routing-workspace")).toBeNull();
    expect(container.querySelector("[data-routing-authority]")).toBeNull();
  });

  it("renders one authoritative page state with node failure ahead of control failure", async () => {
    authenticate({
      ...populatedSnapshot,
      control_health: "unavailable",
      lifecycle: {
        ...populatedSnapshot.lifecycle,
        failed_networks: ["home"],
        phase: "failed",
      },
    });
    const { container } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    const notices = container.querySelectorAll("[data-page-state]");
    expect(notices).toHaveLength(1);
    expect(notices[0]).toHaveAttribute("data-page-state", "node_failed");
    expect(
      container.querySelector('[data-page-state="degraded"]'),
    ).not.toBeInTheDocument();
    expect(
      container.querySelector('[data-page-state="control_unavailable"]'),
    ).not.toBeInTheDocument();
  });

  it.each([
    {
      name: "control service failure",
      value: { ...populatedSnapshot, control_health: "unavailable" as const },
      expected: "control_unavailable",
    },
    {
      name: "degraded operation",
      value: {
        ...populatedSnapshot,
        lifecycle: {
          ...populatedSnapshot.lifecycle,
          failed_networks: ["home"],
        },
      },
      expected: "degraded",
    },
    {
      name: "missing view permission",
      value: {
        ...populatedSnapshot,
        permissions: {
          access_model: "trusted_control_plane" as const,
          permissions: [],
        },
      },
      expected: "permission_denied",
    },
  ])(
    "renders the $name as the single primary state",
    async ({ value, expected }) => {
      authenticate(value);
      const { container } = renderApp();

      await screen.findByRole("heading", { name: "translated:page.overview" });
      await waitFor(() => {
        expect(container.querySelectorAll("[data-page-state]")).toHaveLength(1);
      });
      expect(container.querySelector("[data-page-state]")).toHaveAttribute(
        "data-page-state",
        expected,
      );
    },
  );

  it("keeps an open invitation draft usable through event loss and a failed state read", async () => {
    const user = userEvent.setup();
    authenticate({
      ...populatedSnapshot,
      embedded_services: [],
      memberships: [{
        network_name: "home",
        network_id: "net_home",
        node_id: "node-visual-01",
        state: "active",
        role: "owner",
        local_policy_revision: 1,
        created_at_unix_ms: 1_700_000_000_000,
        updated_at_unix_ms: 1_700_000_000_000,
      }],
    });
    vi.mocked(sendCommand).mockImplementation(async ({ request }) => ({
      schema_version: 1,
      request_id: request.request_id,
      server_time: "2026-11-04T00:00:00Z",
      result: { request_id: request.request_id, outcome: { status: "completed", data: { message: "ok" } } },
    }));
    const { container } = renderApp();

    const joined = await showJoinedNetworks();
    await user.click(within(joined).getByText("home"));
    await user.click(await screen.findByRole("button", { name: "translated:action.create_invitation" }));
    const form = await screen.findByTestId("action-card-create_invitation");
    await user.click(within(form).getByText("translated:common.advanced_options"));
    const maxUses = within(form).getByLabelText("translated:field.invitation_max_uses");
    await user.selectOptions(maxUses, "3");
    const submit = actionSubmitButton(form, "create_invitation");
    expect(submit).toBeEnabled();
    vi.mocked(loadSnapshot).mockRejectedValueOnce(new HttpError(504, null));

    const socket = SilentWebSocket.instances.at(-1);
    if (!socket) throw new Error("WebSocket was not created");
    act(() => socket.emit("close"));
    expect(submit).toBeEnabled();

    await waitFor(() => {
      expect(container.querySelector("[data-page-state]")).toHaveAttribute(
        "data-page-state",
        "error",
      );
    });
    expect(maxUses).toHaveValue("3");
    await user.click(submit);
    const confirmation = await screen.findByTestId("action-confirmation");
    await user.click(within(confirmation).getByRole("button", { name: "translated:common.confirm_action" }));
    await waitFor(() => expect(sendCommand).toHaveBeenCalledOnce());
    expect(vi.mocked(sendCommand).mock.calls[0][0].request.command).toMatchObject({
      command: "create_invitation",
      payload: { network_id: "net_home", max_uses: 3 },
    });
  }, 10_000);

  it("fetches an authoritative snapshot after the event stream reconnects", async () => {
    authenticate(populatedSnapshot);
    const { container } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    expect(loadSnapshot).toHaveBeenCalledTimes(1);
    expect(loadManifest).toHaveBeenCalledTimes(1);
    const firstSocket = SilentWebSocket.instances.at(-1);
    if (!firstSocket) throw new Error("WebSocket was not created");
    const refreshedSnapshot = {
      ...populatedSnapshot,
      connections: [{ network_name: "home", source_ip: "10.0.0.77", destination_ip: "10.0.0.2", protocol: 6, bytes: 42, last_seen_unix_ms: 1000 }],
    };
    vi.mocked(loadSnapshot).mockResolvedValue(refreshedSnapshot);

    act(() => firstSocket.emit("open"));
    act(() => firstSocket.emit("close"));
    await waitFor(() => expect(SilentWebSocket.instances).toHaveLength(2), {
      timeout: 3_000,
      interval: 100,
    });
    const reconnectSocket = SilentWebSocket.instances.at(-1);
    if (!reconnectSocket)
      throw new Error("Reconnect WebSocket was not created");

    act(() => reconnectSocket.emit("open"));
    await waitFor(() => {
      expect(loadSnapshot).toHaveBeenCalledTimes(2);
      expect(loadManifest).toHaveBeenCalledTimes(1);
    });
    await waitFor(() => expect(within(screen.getByTestId("overview-connections")).getByText("10.0.0.77")).toBeInTheDocument());
    expect(container.querySelector(".stale-indicator")).toHaveTextContent("translated:state.events.polling");

    act(() =>
      reconnectSocket.emit(
        "message",
        new MessageEvent("message", {
          data: JSON.stringify({
            schema_version: 1,
            type: "snapshot",
            snapshot: refreshedSnapshot,
          }),
        }),
      ),
    );
    await waitFor(() => {
      expect(container.querySelector(".stale-indicator")).not.toHaveClass(
        "active",
      );
    });
  });

  it("renders live snapshots that omit empty collections", async () => {
    authenticate(populatedSnapshot);
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    const socket = SilentWebSocket.instances.at(-1);
    if (!socket) throw new Error("WebSocket was not created");

    act(() =>
      socket.emit(
        "message",
        new MessageEvent("message", {
          data: JSON.stringify({
            schema_version: 1,
            type: "snapshot",
            snapshot: {
              ...populatedSnapshot,
              networks: undefined,
              peers: undefined,
              logs: undefined,
              connections: [{ network_name: "home", source_ip: "10.0.0.78", destination_ip: "10.0.0.2", protocol: 6, bytes: 42, last_seen_unix_ms: 1000 }],
            },
          }),
        }),
      ),
    );
    await waitFor(() => expect(within(screen.getByTestId("overview-connections")).getByText("10.0.0.78")).toBeInTheDocument());
  });

  it("coalesces ordinary events into one state read and refreshes actions on permission changes", async () => {
    authenticate(populatedSnapshot);
    renderApp();
    await screen.findByRole("heading", { name: "translated:page.overview" });
    const socket = SilentWebSocket.instances.at(-1);
    if (!socket) throw new Error("WebSocket was not created");
    const emit = (data: object) => socket.emit("message", new MessageEvent("message", {
      data: JSON.stringify({ schema_version: 1, ...data }),
    }));
    const revision = populatedSnapshot.revision + 1;
    const latest = { ...populatedSnapshot, revision, connections: [{ network_name: "home", source_ip: "10.0.0.81", destination_ip: "10.0.0.2", protocol: 6, bytes: 42, last_seen_unix_ms: 1000 }] };
    vi.mocked(loadSnapshot).mockResolvedValue(latest);
    act(() => {
      for (let sequence = 1; sequence < 20; sequence++) emit({
        type: "event", event: { kind: { type: "state_changed", data: { revision } }, sequence, snapshot_revision: revision },
      });
      emit({ type: "event", event: { kind: { type: "command_completed", data: { request_id: 1, success: true } }, sequence: 20, snapshot_revision: revision } });
    });
    await waitFor(() => expect(within(screen.getByTestId("overview-connections")).getByText("10.0.0.81")).toBeInTheDocument());
    expect(loadSnapshot).toHaveBeenCalledTimes(2);
    expect(loadManifest).toHaveBeenCalledTimes(1);

    act(() => emit({ type: "snapshot", snapshot: { ...latest, permissions: { access_model: "trusted_control_plane", permissions: ["view_state"] } } }));
    await waitFor(() => expect(loadManifest).toHaveBeenCalledTimes(2));
    expect(loadSnapshot).toHaveBeenCalledTimes(2);
  });

  it("maps a temporary control rejection to maintenance while keeping the snapshot", async () => {
    const user = userEvent.setup();
    authenticate(populatedSnapshot);
    const { container } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    vi.mocked(loadSnapshot).mockRejectedValueOnce(new HttpError(503, null));
    await user.click(
      screen.getByRole("button", { name: "translated:common.refresh" }),
    );

    await waitFor(() => {
      expect(container.querySelector("[data-page-state]")).toHaveAttribute(
        "data-page-state",
        "maintenance",
      );
    });
    expect(
      screen.getByRole("heading", { name: "translated:page.overview" }),
    ).toBeInTheDocument();
    expect(container.querySelector(".app-banner")).not.toBeInTheDocument();
  });

  it("shows browser offline as the authoritative state", async () => {
    vi.spyOn(navigator, "onLine", "get").mockReturnValue(false);
    authenticate(populatedSnapshot);
    const { container } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    expect(container.querySelector("[data-page-state]")).toHaveAttribute(
      "data-page-state",
      "offline",
    );
  });

  it("omits unsupported platform capabilities from network features", async () => {
    const user = userEvent.setup();
    authenticate({
      ...populatedSnapshot,
      capabilities: {
        capabilities:
          populatedSnapshot.capabilities?.capabilities.map((capability) =>
            capability.kind === "exit"
              ? { ...capability, state: "unsupported" as const }
              : capability,
          ) ?? [],
      },
    });
    const { container } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await user.click(screen.getByRole("button", { name: "translated:nav.mesh_network" }));
    expect(screen.queryByRole("button", { name: "translated:nav.exit_node" })).not.toBeInTheDocument();
    expect(container.querySelector('[data-page="mesh_network"]')).toBeInTheDocument();
  });

  it("keeps an unsaved configuration draft across an expired session", async () => {
    const user = userEvent.setup();
    authenticate(populatedSnapshot);
    vi.mocked(loadOwnerSession).mockResolvedValue({ authenticated: true, password_configured: true });
    vi.mocked(loginWithPassword).mockResolvedValue({ authenticated: true, password_configured: true });
    mockConfigurationCommands();
    const { queryClient } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "settings", "configuration");
    await user.click(screen.getByRole("button", { name: "translated:settings.json_editor" }));
    const editor = await screen.findByRole("textbox", {
      name: "translated:configuration.editor.label",
    });
    await waitFor(() => expect(queryClient.isFetching()).toBe(0));
    const draft = JSON.stringify({ home: { mtu: 1400 } }, null, 2);
    fireEvent.change(editor, { target: { value: draft } });
    expect(editor).toHaveValue(draft);

    vi.mocked(loadSnapshot).mockRejectedValueOnce(new AuthenticationError());
    await user.click(
      screen.getByRole("button", { name: "translated:common.refresh" }),
    );
    expect(
      await screen.findByRole("heading", {
        name: "translated:owner_auth.login.title",
      }),
    ).toBeInTheDocument();

    await user.type(screen.getByLabelText("translated:owner_auth.password.label"), "owner-password");
    await user.click(screen.getByRole("button", { name: "translated:owner_auth.password.login" }));

    expect(
      await screen.findByRole("heading", { name: "translated:page.configuration" }),
    ).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "translated:settings.json_editor" }));
    const restored = await screen.findByRole("textbox", {
      name: "translated:configuration.editor.label",
    });
    await waitFor(() => expect(restored).toHaveValue(draft));
  });

  it("exposes editable local preferences without the unsupported-settings inventory", async () => {
    authenticate(populatedSnapshot);
    vi.mocked(saveLanguagePreference).mockResolvedValue("en");
    const user = userEvent.setup();
    const { container } = renderApp();
    await screen.findByRole("heading", { name: "translated:page.overview" });
    await user.click(screen.getByRole("button", { name: "translated:nav.settings" }));
    const settings = container.querySelector<HTMLElement>(".settings-content")!;
    await user.selectOptions(within(settings).getByRole("combobox", { name: "translated:common.language" }), "en");
    await waitFor(() => expect(saveLanguagePreference).toHaveBeenCalledWith("en", expect.anything()));
    expect(settings.querySelectorAll('input[type="password"]')).toHaveLength(2);
    expect(within(settings).queryByRole("button", { name: "translated:action.set_node_display_name" })).not.toBeInTheDocument();
    expect(container.querySelector(".advanced-settings")).toBeNull();
    expect(container.querySelector(".configuration-workspace")).toBeNull();
    expect(container.querySelector(".policy-workspace")).toBeNull();
    expect(container.querySelector(".global-bar .language-control")).toBeNull();
  });

  it("uses the desktop sidebar at the 1024px navigation breakpoint", async () => {
    mockViewportWidth(1024);
    authenticate();
    const { container } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    const shell = container.querySelector<HTMLElement>(".app-shell");
    expect(shell).toHaveAttribute("data-navigation-mode", "desktop");
    expect(shell?.querySelector(".primary-nav:not(.drawer)")).toBeInTheDocument();
    expect(container.querySelector(".bottom-navigation")).toBeNull();
    expect(
      screen.queryByRole("button", {
        name: "translated:common.open_navigation",
      }),
    ).toBeNull();
  });

  it("uses a dismissible navigation drawer on compact viewports", async () => {
    mockViewportWidth(960);
    authenticate();
    const user = userEvent.setup();
    const { container } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    const shell = container.querySelector<HTMLElement>(".app-shell");
    expect(shell).toHaveAttribute("data-navigation-mode", "compact");
    expect(shell?.querySelector(".primary-nav:not(.drawer)")).toBeNull();
    expect(container.querySelector(".bottom-navigation")).toBeNull();

    const trigger = screen.getByRole("button", {
      name: "translated:common.open_navigation",
    });
    await user.click(trigger);
    expect(
      screen.getByRole("dialog", {
        name: "translated:common.main_navigation",
      }),
    ).toBeInTheDocument();
    expect(trigger).toHaveAttribute("aria-expanded", "true");

    await user.keyboard("{Escape}");
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", {
          name: "translated:common.main_navigation",
        }),
      ).toBeNull(),
    );
    await waitFor(() => expect(trigger).toHaveFocus());

    await user.click(trigger);
    const backdrop = container.querySelector<HTMLElement>(
      ".navigation-backdrop",
    );
    expect(backdrop).toBeInTheDocument();
    fireEvent.click(backdrop as HTMLElement);
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", {
          name: "translated:common.main_navigation",
        }),
      ).toBeNull(),
    );
  });

  it("uses bottom navigation below the mobile breakpoint", async () => {
    mockViewportWidth(599);
    authenticate();
    const { container } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    const shell = container.querySelector<HTMLElement>(".app-shell");
    expect(shell).toHaveAttribute("data-navigation-mode", "mobile");
    expect(shell?.querySelector(".primary-nav")).toBeNull();
    expect(container.querySelector(".bottom-navigation")).toBeInTheDocument();
    expect(
      within(
        container.querySelector<HTMLElement>(
          ".bottom-navigation",
        ) as HTMLElement,
      ).getAllByRole("button"),
    ).toHaveLength(6);
    expect(
      screen.queryByRole("button", {
        name: "translated:common.open_navigation",
      }),
    ).toBeNull();
  });

  it("keeps loading navigation responsive and dismissible", async () => {
    mockViewportWidth(960);
    authenticate();
    vi.mocked(loadSnapshot).mockReturnValue(new Promise(() => undefined));
    renderApp();

    const trigger = await screen.findByRole("button", {
      name: "translated:common.open_navigation",
    });
    expect(trigger.closest(".app-shell")).toHaveAttribute(
      "data-navigation-mode",
      "compact",
    );
    fireEvent.click(trigger);
    expect(
      screen.getByRole("dialog", {
        name: "translated:common.main_navigation",
      }),
    ).toBeInTheDocument();
  });

  it("exposes a single-column three-region shell without a persistent action panel", async () => {
    authenticate();
    const { container } = renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    const regions = Array.from(
      container.querySelectorAll<HTMLElement>("[data-ui-region]"),
    ).map((element) => element.dataset.uiRegion);

    expect(regions).toEqual(["sidebar", "topbar", "content"]);
    const workspace = container.querySelector<HTMLElement>(".workspace");
    const content = workspace?.querySelector<HTMLElement>(
      '[data-ui-region="content"]',
    );
    expect(content).toBeInTheDocument();
    expect(workspace?.querySelector(".actions-panel")).toBeNull();
    expect(
      workspace?.querySelector('[data-ui-region="action-panel"]'),
    ).toBeNull();
    expect(
      content?.querySelectorAll(".page-heading-actions .primary-button").length,
    ).toBeLessThanOrEqual(1);
    expect(
      await screen.findByTestId("page-command-surface"),
    ).toBeInTheDocument();
  });

  it("searches objects locally and navigates to their pages", async () => {
    authenticate(populatedSnapshot);
    const user = userEvent.setup();
    renderApp();

    const search = await screen.findByRole("textbox", {
      name: "translated:common.search",
    });
    await user.type(search, "home");
    const results = screen.getByRole("list", {
      name: "translated:common.search_results",
    });
    expect(within(results).getAllByRole("listitem").length).toBeGreaterThan(1);

    await user.click(
      within(results).getByRole("button", {
        name: /translated:search\.kind\.network · home/,
      }),
    );
    expect(await screen.findByRole("heading", { name: "home", level: 1 })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "translated:nav.networks" })).toHaveAttribute("aria-current", "page");
    expect(search).toHaveValue("");

    await user.type(search, "peer-tokyo");
    await user.click(
      screen.getByRole("button", {
        name: /translated:search\.kind\.peer · peer-tokyo/,
      }),
    );
    expect(await screen.findByRole("button", { name: "translated:network.tab.members" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByText("peer-tokyo")).toBeInTheDocument();
  });

  it("shows classified host permission failures with actionable recovery", async () => {
    authenticate({
      ...snapshot,
      lifecycle: { ...snapshot.lifecycle, phase: "failed" },
      last_error: {
        code: "permission_denied",
        category: "authorization",
        message: "open /run/fuckipv6-dns.lock: Permission denied",
        message_key: "error.network.permission_denied",
        params: {},
        network_name: "home",
        retryable: false,
        recovery: {
          kind: "request_access",
          hint_key: "recovery.request_access",
        },
      },
    });
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    expect(
      screen.getByText(
        "translated:error.network.permission_denied · translated:recovery.request_access",
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("translated:error.operation_unavailable"),
    ).toBeNull();
  });

  it("supports global search keyboard focus, empty state, and clearing", async () => {
    authenticate(populatedSnapshot);
    const user = userEvent.setup();
    renderApp();

    const search = await screen.findByRole("textbox", {
      name: "translated:common.search",
    });
    await user.keyboard("{Control>}k{/Control}");
    expect(search).toHaveFocus();

    await user.type(search, "no-such-object");
    expect(
      screen.getByText("translated:common.search_no_results"),
    ).toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "translated:common.search_clear" }),
    );
    expect(search).toHaveValue("");
    expect(search).toHaveFocus();
    expect(
      screen.queryByRole("list", { name: "translated:common.search_results" }),
    ).toBeNull();
  });

  it("finds editable connection settings and navigates to their page", async () => {
    authenticate(populatedSnapshot);
    const user = userEvent.setup();
    renderApp();

    const search = await screen.findByRole("textbox", {
      name: "translated:common.search",
    });
    await user.type(search, "listen_port");
    await user.click(
      screen.getByRole("button", {
        name: /translated:search\.kind\.setting · translated:settings\.connection\.listen_port/,
      }),
    );

    expect(
      await screen.findByRole("heading", { name: "translated:page.configuration" }),
    ).toBeInTheDocument();
    expect(search).toHaveValue("");
  });

  it("uses the shared single-column shell and page-command styles", () => {
    const styles = readFileSync(
      resolve(process.cwd(), "src/styles.css"),
      "utf8",
    );
    expect(styles).toContain(
      "grid-template-columns: var(--sidebar-w) minmax(0, 1fr)",
    );
    expect(styles).toContain(
      "grid-template-rows: var(--topbar-h) auto minmax(0, 1fr)",
    );
    expect(styles).toMatch(
      /\.workspace\s*\{[^}]*grid-template-columns: minmax\(0, 1fr\)/s,
    );
    expect(styles).toContain(".page-command-surface");
    expect(styles).toContain(".action-workspace");
    expect(styles).not.toContain("action-panel");
    expect(styles).not.toContain("--sidebar-width");
    expect(styles).not.toContain("--topbar-height");
  });

  it.each([
    {
      status: "uninitialized",
      value: snapshot,
      action: "start_node",
      quickAction: null,
    },
    {
      status: "failed",
      value: {
        ...snapshot,
        control_health: "available" as const,
        lifecycle: { ...snapshot.lifecycle, phase: "failed" as const },
      },
      action: "start_node",
      quickAction: null,
    },
    {
      status: "running",
      value: {
        ...snapshot,
        lifecycle: { ...snapshot.lifecycle, phase: "running" as const },
        permissions: {
          access_model: "trusted_control_plane",
          permissions: ["view_state", "manage_networks", "stop_node"],
        },
      },
      action: "restart_node",
      quickAction: "get_node_diagnostics",
    },
    {
      status: "degraded",
      value: {
        ...snapshot,
        lifecycle: { ...snapshot.lifecycle, phase: "running" as const },
        last_error: {
          code: "unavailable" as const,
          category: "dependency" as const,
          message: "raw backend summary",
          message_key: "error.operation_unavailable",
          retryable: true,
        },
      },
      action: "restart_node",
      quickAction: "get_node_diagnostics",
    },
  ])(
    "navigates from overview to the executable runtime action for $status",
    async ({ value, action, quickAction }) => {
      authenticate(value as NodeSnapshot);
      const user = userEvent.setup();
      renderApp();

      await screen.findByRole("heading", { name: "translated:page.overview" });
      await selectModulePage(user, "nodes", "node_runtime");

      expect(
        await screen.findByRole("heading", {
          name: "translated:page.node_runtime",
        }),
      ).toBeInTheDocument();
      const primaryAction = await waitFor(() => {
        const button = document.querySelector<HTMLButtonElement>(
          ".page-command-primary",
        );
        if (!button) throw new Error("runtime primary action is missing");
        return button;
      });
      expect(primaryAction).toHaveTextContent(`translated:action.${action}`);
      const runtimeStatus = screen.getByTestId("runtime-status");
      expect(runtimeStatus.querySelector("button")).not.toBeInTheDocument();
      expect(
        screen.getByTestId("runtime-diagnostics").querySelector("button"),
      ).not.toBeInTheDocument();
      if (quickAction) {
        expect(
          screen.getByRole("button", {
            name: `translated:action.${quickAction}`,
          }),
        ).toHaveClass("page-command-icon");
      }
      expect(
        document.querySelector(
          '.page-command-icon[aria-label="translated:action.start_node"]',
        ),
      ).not.toBeInTheDocument();
      expect(
        document.querySelector(
          '.page-command-icon[aria-label="translated:action.stop_node"]',
        ),
      ).not.toBeInTheDocument();
      await user.click(primaryAction);

      expect(screen.queryByTestId(`action-card-${action}`)).not.toBeInTheDocument();
      if (action === "restart_node") {
        expect(await screen.findByTestId("action-confirmation")).toBeInTheDocument();
        expect(sendCommand).not.toHaveBeenCalled();
      } else {
        await waitFor(() => expect(sendCommand).toHaveBeenCalledOnce());
        expect(vi.mocked(sendCommand).mock.calls[0][0].request.command).toEqual({ command: "start_node" });
        expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
      }
    },
  );

  it("uses a fresh operation key to retry a terminal failure", async () => {
    authenticate({
      ...snapshot,
      lifecycle: { ...snapshot.lifecycle, phase: "running" },
      permissions: {
        access_model: "trusted_control_plane",
        permissions: ["view_state", "manage_networks", "stop_node"],
      },
    });
    const failedOperation = {
      operation_id: "op-restart-failed",
      state: "failed",
      stage: "cleanup",
      attempt: 1,
      max_attempts: 3,
      cancellable: false,
      cancel_blocked_reason: "operation.cancel.not_supported",
      error: {
        code: "node.restart_failed",
        message_key: "error.node_restart_failed",
        retryable: true,
        recovery: { kind: "retry", hint_key: "recovery.retry" },
      },
    } as NodeOperationSnapshot;
    vi.mocked(sendCommand).mockImplementation(
      async (request): Promise<NodeApiCommandResponse> => ({
        schema_version: 1,
        request_id: request.request.request_id,
        server_time: "2026-11-02T00:00:00Z",
        operation: failedOperation,
      }),
    );
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");
    const primaryAction = await waitFor(() => {
      const button = document.querySelector<HTMLButtonElement>(
        ".page-command-primary",
      );
      if (!button) throw new Error("runtime restart action is missing");
      return button;
    });
    expect(primaryAction).toHaveTextContent("translated:action.restart_node");
    await user.click(primaryAction);

    expect(screen.queryByTestId("action-card-restart_node")).not.toBeInTheDocument();
    const dialog = await screen.findByTestId("action-confirmation");
    await user.click(
      within(dialog).getByRole("button", {
        name: "translated:common.confirm_action",
      }),
    );
    await waitFor(() => {
      expect(within(screen.getByTestId("page-command-surface")).getByRole("alert")).toHaveTextContent(
        "translated:error.node_restart_failed",
      );
    });
    const operationStatus = await screen.findByTestId("operation-status");
    expect(operationStatus).not.toHaveTextContent("op-restart-failed");

    await user.click(
      within(operationStatus).getByRole("button", {
        name: "translated:operation.retry",
      }),
    );
    await waitFor(() => expect(sendCommand).toHaveBeenCalledTimes(2));

    const first = vi.mocked(sendCommand).mock.calls[0][0];
    const second = vi.mocked(sendCommand).mock.calls[1][0];
    expect(second.request.command).toEqual(first.request.command);
    expect(second.idempotency_key).not.toBe(first.idempotency_key);
  });

  it("reauthenticates a stale WebUI session and retries the original command", async () => {
    authenticate({
      ...snapshot,
      lifecycle: { ...snapshot.lifecycle, phase: "running" },
      permissions: {
        access_model: "trusted_control_plane",
        permissions: ["view_state", "manage_networks", "stop_node"],
      },
    });
    vi.mocked(sendCommand)
      .mockRejectedValueOnce(new ReauthenticationRequiredError())
      .mockImplementationOnce(async (request) => ({
        schema_version: 1,
        request_id: request.request.request_id,
        server_time: "2026-11-02T00:00:00Z",
        result: {
          request_id: request.request.request_id,
          outcome: {
            status: "completed",
            data: { message: "node restarted" },
          },
        },
      }));
    vi.mocked(reauthenticateWithPassword).mockResolvedValue({
      authenticated: true,
    });
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");
    const primaryAction = await waitFor(() => {
      const button = document.querySelector<HTMLButtonElement>(
        ".page-command-primary",
      );
      if (!button) throw new Error("runtime restart action is missing");
      return button;
    });
    await user.click(primaryAction);

    expect(screen.queryByTestId("action-card-restart_node")).not.toBeInTheDocument();
    const confirmation = await screen.findByTestId("action-confirmation");
    await user.click(
      within(confirmation).getByRole("button", {
        name: "translated:common.confirm_action",
      }),
    );

    const reauthHeading = await screen.findByRole("heading", {
      name: "translated:owner_auth.reauth.title",
    });
    const reauthDialog = reauthHeading.closest<HTMLElement>('[role="dialog"]');
    expect(reauthDialog).not.toBeNull();
    await user.click(
      within(reauthDialog!).getByRole("button", {
        name: "translated:owner_auth.password.confirm",
      }),
    );

    await waitFor(() => expect(sendCommand).toHaveBeenCalledTimes(2));
    expect(reauthenticateWithPassword).toHaveBeenCalledTimes(1);
    const first = vi.mocked(sendCommand).mock.calls[0][0];
    const second = vi.mocked(sendCommand).mock.calls[1][0];
    expect(second).toEqual(first);
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
  });

  it("retries Relay durable audit export after password confirmation and downloads once", async () => {
    authenticate(relayExportSnapshot());
    vi.mocked(requestOwnerAuditExport)
      .mockRejectedValueOnce(new ReauthenticationRequiredError())
      .mockResolvedValueOnce(ownerAuditExportFixture());
    vi.mocked(reauthenticateWithPassword).mockResolvedValue({
      authenticated: true,
    });
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "features", "relay");
    await user.click(
      await screen.findByRole("checkbox", {
        name: "translated:relay.durable_audit.confirm",
      }),
    );
    await user.click(screen.getByTestId("relay-durable-audit-export"));

    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByRole("heading", {
        name: "translated:owner_auth.reauth.title",
      }),
    ).toBeInTheDocument();
    await user.click(
      within(dialog).getByRole("button", {
        name: "translated:owner_auth.password.confirm",
      }),
    );

    await waitFor(() =>
      expect(requestOwnerAuditExport).toHaveBeenCalledTimes(2),
    );
    expect(reauthenticateWithPassword).toHaveBeenCalledTimes(1);
    const first = vi.mocked(requestOwnerAuditExport).mock.calls[0][0];
    const second = vi.mocked(requestOwnerAuditExport).mock.calls[1][0];
    expect(first).toEqual({
      network_id: "net_home_relay",
      resource_prefix: "node_command:",
    });
    expect(second).toEqual(first);
    expect(downloadOwnerAuditExport).toHaveBeenCalledOnce();
    expect(downloadOwnerAuditExport).toHaveBeenCalledWith(
      ownerAuditExportFixture(),
    );
    const success = await screen.findByTestId("relay-durable-audit-success");
    expect(success).toHaveTextContent("translated:relay.durable_audit.success");
    expect(
      screen.getByTestId("relay-durable-audit-filename"),
    ).toHaveTextContent("owner-security-audit-export.json");
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
  });

  it("does not retry or download Relay audit export when reauthentication is cancelled", async () => {
    authenticate(relayExportSnapshot());
    vi.mocked(requestOwnerAuditExport).mockRejectedValueOnce(
      new ReauthenticationRequiredError(),
    );
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "features", "relay");
    await user.click(
      await screen.findByRole("checkbox", {
        name: "translated:relay.durable_audit.confirm",
      }),
    );
    await user.click(screen.getByTestId("relay-durable-audit-export"));

    const dialog = await screen.findByRole("dialog");
    await user.click(
      within(dialog).getByRole("button", {
        name: "translated:common.cancel",
      }),
    );

    expect(
      await screen.findByTestId("relay-durable-audit-error"),
    ).toHaveTextContent("translated:relay.durable_audit.failed");
    expect(requestOwnerAuditExport).toHaveBeenCalledOnce();
    expect(reauthenticateWithPassword).not.toHaveBeenCalled();
    expect(downloadOwnerAuditExport).not.toHaveBeenCalled();
  });

  it("cancels reauthentication without retrying or creating an operation", async () => {
    authenticate({
      ...snapshot,
      lifecycle: { ...snapshot.lifecycle, phase: "running" },
      permissions: {
        access_model: "trusted_control_plane",
        permissions: ["view_state", "manage_networks", "stop_node"],
      },
    });
    vi.mocked(sendCommand).mockRejectedValueOnce(
      new ReauthenticationRequiredError(),
    );
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");
    const primaryAction = await waitFor(() => {
      const button = document.querySelector<HTMLButtonElement>(
        ".page-command-primary",
      );
      if (!button) throw new Error("runtime restart action is missing");
      return button;
    });
    await user.click(primaryAction);

    expect(screen.queryByTestId("action-card-restart_node")).not.toBeInTheDocument();
    const confirmation = await screen.findByTestId("action-confirmation");
    await user.click(
      within(confirmation).getByRole("button", {
        name: "translated:common.confirm_action",
      }),
    );

    const reauthHeading = await screen.findByRole("heading", {
      name: "translated:owner_auth.reauth.title",
    });
    const reauthDialog = reauthHeading.closest<HTMLElement>('[role="dialog"]');
    expect(reauthDialog).not.toBeNull();
    await user.click(
      within(reauthDialog!).getByRole("button", {
        name: "translated:common.cancel",
      }),
    );

    await waitFor(() =>
      expect(within(screen.getByTestId("page-command-surface")).getByRole("alert")).toHaveTextContent(
        "translated:owner_auth.reauth.cancelled",
      ),
    );
    expect(sendCommand).toHaveBeenCalledTimes(1);
    expect(reauthenticateWithPassword).not.toHaveBeenCalled();
    expect(screen.queryByTestId("operation-status")).not.toBeInTheDocument();
  });

  it("keeps runtime navigation visible but hides an unauthorized primary action", async () => {
    authenticate({
      ...snapshot,
      permissions: {
        access_model: "trusted_control_plane",
        permissions: ["view_state"],
      },
    });
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");

    await screen.findByRole("heading", {
      name: "translated:page.node_runtime",
    });
    expect(
      document.querySelector(".page-command-primary"),
    ).not.toBeInTheDocument();
  });

  it("does not offer a lifecycle action while the node is transitioning", async () => {
    authenticate({
      ...snapshot,
      lifecycle: { ...snapshot.lifecycle, phase: "starting" },
    });
    const user = userEvent.setup();
    renderApp();

    await screen.findByRole("heading", { name: "translated:page.overview" });
    await selectModulePage(user, "nodes", "node_runtime");

    await screen.findByRole("heading", {
      name: "translated:page.node_runtime",
    });
    expect(
      document.querySelector(".page-command-primary"),
    ).not.toBeInTheDocument();
  });

  it("shows compact network summaries without low-level routing configuration", async () => {
    if (!window.FuckIPV6I18n) throw new Error("i18n runtime is missing");
    window.FuckIPV6I18n.tr = (_locale, key, params) =>
      `translated:${key}:${JSON.stringify(params ?? {})}`;
    authenticate(populatedSnapshot);
    const { container } = renderApp();

    const networks = await screen.findByTestId("overview-networks");
    const home = within(networks)
      .getByText("home")
      .closest(".overview-network-row");
    expect(home).toHaveTextContent("translated:overview.columns.devices");
    expect(home?.querySelector(".overview-network-devices")).toHaveTextContent("— / —");
    expect(home).not.toHaveTextContent("translated:choice.routing.bypass_mainland");
    expect(home).not.toHaveTextContent("translated:overview.exit.selected");
    expect(
      container.querySelector(".overview-stack .metric-card"),
    ).not.toBeInTheDocument();
    expect(
      container.querySelector(".overview-stack [data-chart]"),
    ).not.toBeInTheDocument();
    expect(
      container.querySelector(".overview-stack canvas"),
    ).not.toBeInTheDocument();
  });

  it("opens the network selected on the overview rather than returning to the discovery list", async () => {
    authenticate({ ...populatedSnapshot, topology: null });
    renderApp();
    const networks = await screen.findByTestId("overview-networks");
    const network = populatedSnapshot.networks[1].name;
    await userEvent.click(within(networks).getByRole("button", { name: new RegExp(network) }));
    await screen.findByRole("heading", { name: network, level: 1 });
    expect(screen.getByRole("button", { name: "translated:nav.networks" })).toHaveAttribute("aria-current", "page");
  });

  it("keeps diagnostic facts in management and daily metrics on overview", async () => {
    authenticate(populatedSnapshot);
    renderApp();

    const metrics = await screen.findByTestId("overview-metrics");
    expect(metrics).not.toHaveTextContent("v4242");
    expect(metrics.querySelectorAll(".overview-series-legend dd")).toHaveLength(2);
    expect(metrics.querySelectorAll(".overview-quality-readings dd")).toHaveLength(2);
    for (const metric of ["download", "upload", "latency"]) {
      expect(metrics).toHaveTextContent(`translated:overview.metric.${metric}`);
    }
    expect(screen.queryByTestId("overview-environment")).not.toBeInTheDocument();
    expect(screen.queryByTitle("node-visual-01")).not.toBeInTheDocument();
    expect(screen.getByTestId("overview-networks")).toContainElement(screen.getByTestId("overview-shortcuts"));
    expect(screen.queryByTestId("overview-onboarding")).not.toBeInTheDocument();
  });

  it("keeps one set of real network shortcuts on a fresh, empty overview", async () => {
    authenticate();
    renderApp();

    const onboarding = await screen.findByTestId("overview-onboarding");
    const networks = screen.getByTestId("overview-networks");
    const shortcuts = within(networks).getByTestId("overview-shortcuts");
    expect(shortcuts.parentElement).toBe(networks.querySelector(".overview-section-heading"));
    expect(within(networks).getAllByRole("button")).toHaveLength(3);
    expect(within(onboarding).queryByRole("button")).not.toBeInTheDocument();
    expect(screen.queryByTestId("overview-environment")).not.toBeInTheDocument();
    expect(screen.getByTestId("overview-networks")).toHaveTextContent(
      "translated:overview.onboarding.title",
    );
  });

  it("shows lifecycle and fail-closed traffic protection independently", async () => {
    if (!window.FuckIPV6I18n) throw new Error("i18n runtime is missing");
    window.FuckIPV6I18n.tr = (_locale, key, params) =>
      `translated:${key}:${JSON.stringify(params ?? {})}`;
    const changedAt = 1_700_000_100_000;
    authenticate({
      ...snapshot,
      lifecycle: { ...snapshot.lifecycle, phase: "running" },
      traffic_session: {
        state: "fail_closed",
        changed_at_unix_ms: changedAt,
        reason_code: "exit.recovery.handshake_interrupted",
        failure: "handshake_interrupted",
        validation: null,
        events: [
          {
            kind: "failure_detected",
            state: "fail_closed",
            occurred_at_unix_ms: changedAt,
            failure: "handshake_interrupted",
            reason_code: "exit.recovery.handshake_interrupted",
          },
          {
            kind: "fail_closed",
            state: "fail_closed",
            occurred_at_unix_ms: changedAt + 1,
            failure: "handshake_interrupted",
            reason_code: "exit.recovery.handshake_interrupted",
          },
        ],
      },
    });
    renderApp();

    const lifecycle = await screen.findByTestId("top-lifecycle-status");
    const traffic = await screen.findByTestId("top-traffic-status");
    expect(lifecycle).toHaveTextContent("translated:status.primary.running");
    expect(lifecycle).not.toHaveTextContent(
      "translated:traffic.session.state.fail_closed",
    );
    expect(traffic).toHaveClass("top-status", "traffic", "bad");
    expect(traffic).toHaveTextContent(
      "translated:traffic.session.state.fail_closed",
    );
    expect(traffic).toHaveTextContent("translated:traffic.session.failure.handshake_interrupted");
    expect(traffic).not.toHaveTextContent("exit.recovery.handshake_interrupted");

    const session = await screen.findByTestId("overview-traffic-session");
    expect(session).toHaveTextContent("translated:overview.exit.current");
    expect(session).toHaveTextContent("translated:overview.exit.blocked");
    expect(session).toHaveTextContent("translated:traffic.session.failure.handshake_interrupted");
    expect(session).not.toHaveTextContent("exit.recovery.handshake_interrupted");
    const user = userEvent.setup();
    await user.click(within(session).getByRole("button", { name: /translated:overview.exit.current/ }));
    await screen.findByRole("heading", { name: "translated:page.routing", level: 1 });
    await user.click(screen.getByRole("button", { name: "translated:nav.overview" }));
    await selectModulePage(user, "nodes", "node_runtime");
    const details = await screen.findByTestId("runtime-traffic-session");
    expect(details).toHaveTextContent("translated:traffic.session.validation.none");
    expect(details).toHaveTextContent("translated:traffic.session.event.failure_detected");
    expect(details).toHaveTextContent("translated:traffic.session.event.fail_closed");
    expect(session).not.toHaveTextContent(
      "translated:traffic.session.state.protected",
    );
  });

  it("shows at most three deduplicated operational issues", async () => {
    if (!window.FuckIPV6I18n) throw new Error("i18n runtime is missing");
    window.FuckIPV6I18n.tr = (_locale, key, params) =>
      `translated:${key}:${JSON.stringify(params ?? {})}`;
    authenticate({
      ...snapshot,
      lifecycle: {
        ...snapshot.lifecycle,
        failed_networks: ["home", "home", "office", "lab"],
      },
    });
    renderApp();

    const issues = await screen.findByTestId("overview-issues");
    expect(within(issues).getAllByRole("paragraph")).toHaveLength(3);
    expect(issues).toHaveTextContent('"network":"home"');
    expect(issues).toHaveTextContent('"network":"office"');
    expect(issues).toHaveTextContent('"network":"lab"');
  });

  it("shows observed virtual interface and relay traffic", async () => {
    authenticate({
      ...populatedSnapshot,
      interfaces: [{
        index: 1, name: "eth0", kind: "physical", ownership: "system", status: "up", mtu: 1500,
        addresses: [{ address: "10.0.0.243", prefix_len: 24 }, { address: "fd11::2", prefix_len: 64 }],
        default_ipv4: true, default_ipv6: true,
      }],
      connections: [{ network_name: "home", source_ip: "10.66.0.2", destination_ip: "10.66.0.3", protocol: 6, bytes: 1500, last_seen_unix_ms: 1000 }],
      relay_connections: [{ network_name: "home", source_ip: "fd00::3", destination_ip: "fd00::4", bytes: 2000, last_seen_unix_ms: 1000 }],
    });
    renderApp();
    const connections = await screen.findByTestId("overview-connections");
    const header = screen.getByRole("heading", { name: "translated:page.overview" }).closest("header")!;
    expect(header).toHaveTextContent("translated:overview.local_ips · 10.0.0.243, fd11::2");
    expect(within(header).queryByRole("button")).not.toBeInTheDocument();
    expect(connections).not.toHaveTextContent("translated:overview.connections.scope");
    expect(connections).not.toHaveTextContent("10.0.0.243");
    const [, direct, relay] = within(connections).getAllByRole("row");
    const [source, destination] = within(direct).getAllByRole("cell");
    expect(source).toHaveTextContent("10.66.0.2");
    expect(source).toHaveTextContent("IPv6 · fd00::2");
    expect(destination).toHaveTextContent("10.66.0.3");
    expect(destination).toHaveTextContent("IPv6 · fd00::3");
    expect(relay).toHaveTextContent("IPv4 · 10.66.0.4");
    expect(connections).toHaveTextContent("TCP");
    expect(connections).toHaveTextContent("1.5 KB");
    expect(connections).toHaveTextContent("fd00::3");
    expect(connections).toHaveTextContent("fd00::4");
    expect(connections).toHaveTextContent("translated:overview.connections.relay");
    expect(connections.querySelectorAll(".connection-bar")).toHaveLength(2);
  });

  it("shows an empty connection state", async () => {
    authenticate({ ...snapshot, connections: [], relay_connections: [] });
    renderApp();
    expect(await screen.findByTestId("overview-connections")).toHaveTextContent("translated:overview.connections.empty");
  });

  it.each(["create_network", "join_network"])(
    "navigates from the %s shortcut to its real network action",
    async (action) => {
      authenticate();
      const user = userEvent.setup();
      renderApp();

      await user.click(
        await screen.findByRole("button", {
          name: `translated:action.${action}`,
        }),
      );

      const actionCard = await screen.findByTestId(`action-card-${action}`);
      if (action === "create_network") {
        const advanced = actionCard.querySelector("details");
        expect(advanced).not.toHaveAttribute("open");
        expect(within(actionCard).getByRole("textbox", { name: "translated:field.network_name" })).toBeInTheDocument();
        expect(advanced).toContainElement(within(actionCard).getByRole("combobox", { name: "translated:field.signaling_port" }));
        await user.click(within(actionCard).getByText("translated:common.advanced_options"));
        expect(within(actionCard).getByRole("combobox", { name: "translated:field.signaling_port" })).toHaveValue("6666");
        expect(within(actionCard).getByRole("group", { name: "translated:field.capability_declarations" })).toBeInTheDocument();
        expect(within(actionCard).queryByRole("textbox", { name: "translated:field.exit_contribution" })).toBeNull();
        expect(within(actionCard).getByRole("combobox", { name: "translated:field.exit_contribution_scope" })).toBeInTheDocument();
      }
      const actionDialog = actionCard.closest<HTMLElement>('[role="dialog"]');
      expect(actionDialog).not.toBeNull();
      expect(
        within(actionDialog!).getByRole("heading", {
          name: `translated:action.${action}`,
        }),
      ).toBeInTheDocument();

      await user.keyboard("{Escape}");
      expect(
        await screen.findByRole("heading", {
          name: action === "create_network" ? "translated:network.tab.mine" : /translated:.*(?:network_discovery|tab\.discover)/,
        }),
      ).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "translated:nav.networks" })).toHaveAttribute("aria-current", "page");
    },
  );

  it.each([true, false])(
    "retries invitation preview after a stale session (passwordless: %s)",
    async (passwordless) => {
      authenticate({ ...snapshot, lifecycle: { ...snapshot.lifecycle, phase: "running" } });
      const session = {
        authenticated: true,
        password_configured: !passwordless,
        passwordless_login: passwordless,
      };
      vi.mocked(loadOwnerSession).mockResolvedValue(session);
      vi.mocked(reauthenticateWithPassword).mockResolvedValue(session);
      vi.mocked(sendCommand)
        .mockRejectedValueOnce(new ReauthenticationRequiredError())
        .mockRejectedValueOnce(new Error("coordinator unavailable"));

      const user = userEvent.setup();
      renderApp();
      await user.click(await screen.findByRole("button", { name: "translated:action.join_network" }));
      const card = await screen.findByTestId("action-card-join_network");
      const link = `fk://invite?network_id=net_stable_home&coordinator_url=wss%3A%2F%2Fcoordinator.example.test&code=fkinv_${"A".repeat(43)}`;
      await user.click(within(card).getByRole("textbox", { name: "translated:join.link" }));
      await user.paste(link);
      await user.click(actionSubmitButton(card, "preview_invitation"));

      if (!passwordless) {
        const dialog = await screen.findByRole("dialog", { name: "translated:owner_auth.reauth.title" });
        expect(sendCommand).toHaveBeenCalledTimes(1);
        await user.type(within(dialog).getByLabelText("translated:owner_auth.password.label"), "owner password");
        await user.click(within(dialog).getByRole("button", { name: "translated:owner_auth.password.confirm" }));
      }

      expect(await within(card).findByRole("alert")).toHaveTextContent("translated:common.operation_failed_generic");
      expect(reauthenticateWithPassword).toHaveBeenCalledExactlyOnceWith(...(passwordless ? [] : ["owner password"]));
      expect(sendCommand).toHaveBeenCalledTimes(2);
      expect(vi.mocked(sendCommand).mock.calls[1]).toEqual(vi.mocked(sendCommand).mock.calls[0]);
      expect(actionSubmitButton(card, "preview_invitation")).toBeEnabled();
    },
  );

  it("searches discovery locally and separates joined networks from results", async () => {
    authenticate(
      discoverySnapshot([
        discoveryRecord("family", {
          tags: ["smart-home"],
          joinMode: "approval_required",
        }),
        discoveryRecord("studio", {
          language: "zh-CN",
          region: "CN",
          joinMode: "invite_only",
        }),
      ]),
    );
    const user = userEvent.setup();
    renderApp();

    await user.click(
      await screen.findByRole("button", {
        name: /translated:shortcut\.discover_networks/,
      }),
    );

    const results = screen.getByTestId("discovery-results-section");
    expect(screen.queryByTestId("joined-networks-section")).not.toBeInTheDocument();
    expect(
      within(results).getByText("translated:discovery.search.private_note"),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "translated:action.refresh_discovery_index" })).toBeEnabled();
    expect(screen.queryByTestId("action-card-refresh_discovery_index")).not.toBeInTheDocument();
    expect(within(results).getByText("family")).toBeInTheDocument();
    expect(within(results).getByText("studio")).toBeInTheDocument();

    const search = within(results).getByRole("searchbox", {
      name: "translated:discovery.search.label",
    });
    await user.type(search, "studio");
    await waitFor(() =>
      expect(within(results).queryByText("family")).not.toBeInTheDocument(),
    );
    expect(within(results).getByText("studio")).toBeInTheDocument();

    await user.clear(search);
    await waitFor(() =>
      expect(within(results).getByText("family")).toBeInTheDocument(),
    );
    await user.selectOptions(
      within(results).getByLabelText("translated:discovery.filter.language"),
      "zh-CN",
    );
    expect(within(results).queryByText("family")).not.toBeInTheDocument();
    expect(within(results).getByText("studio")).toBeInTheDocument();

    await user.clear(search);
    await user.type(search, "does-not-exist");
    await waitFor(() =>
      expect(screen.getByTestId("discovery-state")).toHaveTextContent(
        "translated:discovery.state.no_matches",
      ),
    );
    expect(sendCommand).not.toHaveBeenCalled();
  });

  it("opens the signed join preview with the stable discovery network id", async () => {
    authenticate(discoverySnapshot([discoveryRecord("family")]));
    const user = userEvent.setup();
    renderApp();

    await user.click(
      await screen.findByRole("button", {
        name: /translated:shortcut\.discover_networks/,
      }),
    );
    const result = await screen.findByTestId("discovery-result");
    await user.click(
      within(result).getByText("translated:discovery.result.details"),
    );
    expect(result).toHaveTextContent("network-family");
    expect(result).toHaveTextContent(
      "translated:discovery.result.privacy_summary",
    );

    await user.click(
      within(result).getByRole("button", {
        name: "translated:discovery.result.open_join",
      }),
    );
    const actionCard = await screen.findByTestId(
      "action-card-preview_join_network",
    );
    expect(
      within(actionCard).getByLabelText("translated:field.network_id"),
    ).toHaveValue("network-family");
    expect(
      within(actionCard).queryByLabelText("translated:field.ticket_or_url"),
    ).not.toBeInTheDocument();
    expect(sendCommand).not.toHaveBeenCalled();
  });

  it("leaves the selected network without touching other memberships", async () => {
    const governanceSnapshot: NodeSnapshot = {
      ...populatedSnapshot,
      embedded_services: (populatedSnapshot.embedded_services ?? []).map(
        (service) =>
          service.network_name === "home"
            ? {
                ...service,
                coordinator_candidates: {
                  network_id: "net_home",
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
              }
            : service,
      ),
    };
    authenticate(governanceSnapshot);
    const remainingNetwork = governanceSnapshot.networks.find(
      (network) => network.name === "studio",
    )!;
    const leftSnapshot: NodeSnapshot = {
      ...governanceSnapshot,
      revision: governanceSnapshot.revision + 1,
      networks: [remainingNetwork],
      configuration: governanceSnapshot.configuration && {
        ...governanceSnapshot.configuration,
        networks: governanceSnapshot.configuration.networks.filter(({ network_name }) => network_name !== "home"),
      },
      lifecycle: {
        ...governanceSnapshot.lifecycle,
        active_networks: 1,
        configured_networks: 1,
      },
    };
    vi.mocked(sendCommand).mockImplementation(
      async (request): Promise<NodeApiCommandResponse> => ({
        schema_version: 1,
        request_id: request.request.request_id,
        server_time: "2026-11-04T00:00:00Z",
        result: {
          request_id: request.request.request_id,
          outcome: {
            status: "network_left",
            data: {
              left: true,
              network_name: "home",
              snapshot: leftSnapshot,
            },
          } as unknown as ProjectedNodeCommandOutcome,
        },
      }),
    );
    const user = userEvent.setup();
    renderApp();

    const joined = await showJoinedNetworks();
    const homeCard = within(joined).getByText("home").closest("article");
    expect(homeCard).not.toBeNull();
    fireEvent.contextMenu(homeCard!);
    await user.click(
      await screen.findByRole("menuitem", {
        name: "translated:action.leave_network",
      }),
    );

    const dialog = await screen.findByTestId("action-confirmation");
    expect(screen.getByRole("heading", { name: "home", level: 1, hidden: true })).toBeInTheDocument();
    expect(screen.queryByTestId("action-card-leave_network")).not.toBeInTheDocument();
    expect(sendCommand).not.toHaveBeenCalled();
    expect(dialog).toHaveTextContent("translated:network.action_target");
    await user.click(
      within(dialog).getByRole("button", {
        name: "translated:common.confirm_action",
      }),
    );

    expect(sendCommand).toHaveBeenCalledTimes(1);
    expect(vi.mocked(sendCommand).mock.calls[0][0].request.command).toEqual({
      command: "leave_network",
      payload: { network_name: "home" },
    });
    await showJoinedNetworks();
    await waitFor(() =>
      expect(
        within(screen.getByTestId("joined-networks-section")).queryByText(
          "home",
        ),
      ).not.toBeInTheDocument(),
    );
    expect(
      within(screen.getByTestId("joined-networks-section")).getByText("studio"),
    ).toBeInTheDocument();
  });

  it("opens the joined-network menu from its visible keyboard trigger and restores focus", async () => {
    authenticate(populatedSnapshot);
    const user = userEvent.setup();
    renderApp();

    const joined = await showJoinedNetworks();
    const trigger = within(joined).getByRole("button", {
      name: "translated:common.actions · home",
    });

    trigger.focus();
    await user.keyboard("{Enter}");
    expect(
      await screen.findByRole("menuitem", {
        name: "translated:action.leave_network",
      }),
    ).toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(trigger).toHaveFocus());
    expect(
      screen.queryByRole("menuitem", {
        name: "translated:action.leave_network",
      }),
    ).not.toBeInTheDocument();

    await user.keyboard(" ");
    expect(
      await screen.findByRole("menuitem", {
        name: "translated:action.leave_network",
      }),
    ).toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(trigger).toHaveFocus());
  });

  it("opens the joined-network action sheet after a touch long press", async () => {
    authenticate(populatedSnapshot);
    renderApp();

    const joined = await showJoinedNetworks();
    const homeCard = within(joined).getByText("home").closest("article");
    expect(homeCard).not.toBeNull();

    vi.useFakeTimers();
    try {
      fireEvent.pointerDown(homeCard!, {
        pointerType: "touch",
        clientX: 12,
        clientY: 18,
      });
      act(() => vi.advanceTimersByTime(449));
      expect(
        screen.queryByRole("menuitem", {
          name: "translated:action.leave_network",
        }),
      ).not.toBeInTheDocument();
      act(() => vi.advanceTimersByTime(1));
      expect(
        screen.getByRole("menuitem", {
          name: "translated:action.leave_network",
        }),
      ).toBeInTheDocument();
      expect(window.history.state.networkActionSheet).toBe("home");
    } finally {
      window.history.replaceState(null, "");
      vi.useRealTimers();
    }
  });

  it("cancels a touch long press on scroll or pointer movement", async () => {
    authenticate(populatedSnapshot);
    renderApp();

    const joined = await showJoinedNetworks();
    const homeCard = within(joined).getByText("home").closest("article");
    expect(homeCard).not.toBeNull();

    vi.useFakeTimers();
    try {
      fireEvent.pointerDown(homeCard!, {
        pointerType: "touch",
        clientX: 12,
        clientY: 18,
      });
      fireEvent.scroll(window);
      act(() => vi.advanceTimersByTime(450));

      fireEvent.pointerDown(homeCard!, {
        pointerType: "touch",
        clientX: 12,
        clientY: 18,
      });
      fireEvent.pointerMove(homeCard!, {
        pointerType: "touch",
        clientX: 24,
        clientY: 18,
      });
      act(() => vi.advanceTimersByTime(450));

      expect(
        screen.queryByRole("menuitem", {
          name: "translated:action.leave_network",
        }),
      ).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("closes a long-press action sheet on browser back and restores focus", async () => {
    authenticate(populatedSnapshot);
    renderApp();

    const joined = await showJoinedNetworks();
    const homeCard = within(joined).getByText("home").closest("article");
    const trigger = within(joined).getByRole("button", {
      name: "translated:common.actions · home",
    });
    expect(homeCard).not.toBeNull();

    fireEvent.pointerDown(homeCard!, {
      pointerType: "touch",
      clientX: 12,
      clientY: 18,
    });
    expect(
      await screen.findByRole("menuitem", {
        name: "translated:action.leave_network",
      }),
    ).toBeInTheDocument();
    expect(window.history.state.networkActionSheet).toBe("home");

    act(() => window.history.back());
    await waitFor(() =>
      expect(
        screen.queryByRole("menuitem", {
          name: "translated:action.leave_network",
        }),
      ).not.toBeInTheDocument(),
    );
    await waitFor(() => expect(trigger).toHaveFocus());
  });

  it("shows degraded partial and stale discovery without calling it empty", async () => {
    authenticate(
      discoverySnapshot(
        [
          discoveryRecord("cached", {
            acceptedAtUnixMs: Date.now() - 11 * 60 * 1000,
          }),
        ],
        { rejected_record_count: 2 },
      ),
    );
    renderApp();

    await screen
      .findByRole("button", {
        name: /translated:shortcut\.discover_networks/,
      })
      .then((button) => button.click());

    expect(await screen.findByTestId("discovery-state")).toHaveTextContent(
      "translated:discovery.state.degraded",
    );
    expect(screen.getByTestId("discovery-partial")).toHaveTextContent(
      "translated:discovery.state.rejected",
    );
    expect(screen.getByTestId("discovery-stale")).toHaveTextContent(
      "translated:discovery.state.stale",
    );
    expect(screen.getByTestId("discovery-result")).toHaveTextContent("cached");
    expect(
      screen.getByTestId("discovery-results-section"),
    ).not.toHaveTextContent("translated:discovery.state.empty");
  });

  it("distinguishes discovery failure from an empty result and exposes retry", async () => {
    authenticate(
      discoverySnapshot([], {
        state: "failed",
        last_success_unix_ms: null,
        last_error: { category: "timeout", retryable: true },
      }),
    );
    const user = userEvent.setup();
    renderApp();

    await user.click(
      await screen.findByRole("button", {
        name: /translated:shortcut\.discover_networks/,
      }),
    );
    const state = await screen.findByTestId("discovery-state");
    expect(state).toHaveTextContent("translated:discovery.state.failed");
    expect(state).toHaveTextContent("translated:discovery.error.detail");
    expect(state).toHaveAttribute("role", "alert");

    await user.click(
      screen.getByRole("button", {
        name: "translated:discovery.action.retry",
      }),
    );
    await waitFor(() => expect(sendCommand).toHaveBeenCalled());
    expect(
      vi.mocked(sendCommand).mock.calls.at(-1)![0].request.command,
    ).toEqual({ command: "retry_discovery_index" });
  });
});
