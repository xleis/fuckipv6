import { describe, expect, it } from "vitest";
import type { NetworkAcl, NodeLocalAccessPolicy, NodeSnapshot, NodeUiManifest, PolicyPreview } from "../../contracts/typescript/node-contract-v1";
import manifestFixture from "../../contracts/typescript/fixtures/node-manifest.json";
import visualFixture from "../../contracts/typescript/fixtures/product-visual-snapshot.json";
import { networkActionTarget, networkActionVisible, networkContext, networkDetailPages, pinNetworkLifecycleCommand, scopedNetworkSnapshot } from "./network-workspace";
import { policyPreviewStaysInNetwork, scopedPolicyCandidate } from "./components/policy-workflow";
import { desktopPages } from "./navigation";

const pages = desktopPages(manifestFixture as NodeUiManifest);
const base = visualFixture.snapshot as NodeSnapshot;
const HOME = "net_home_for_test";
const STUDIO = "net_studio_for_test";

function membership(network_name: string, network_id: string, role: "owner" | "member") {
  return { network_name, network_id, role, node_id: "self", created_at_unix_ms: 1, updated_at_unix_ms: 1,
    state: "active" as const, local_policy_revision: 1 };
}

function fixture(): NodeSnapshot {
  const home = { network_id: HOME, name: "home", member_count: 2, visible_member_count: 2, capabilities: ["file" as const] };
  const studio = { network_id: STUDIO, name: "studio", member_count: 2, visible_member_count: 2, capabilities: ["relay" as const] };
  const shared = (node_id: string) => ({ node_id, health: "healthy" as const, capabilities: ["file" as const, "relay" as const], is_self: node_id === "self",
    networks: [HOME, STUDIO].map((network_id) => ({ network_id, role: "member" as const, status: "active" as const,
      health: network_id === HOME ? "degraded" as const : "healthy" as const,
      capabilities: [network_id === HOME ? "file" as const : "relay" as const],
      presence: { state: "online" as const, source: "live_session" as const } })),
  });
  const event = (audit_id: string, network_id?: string) => ({ audit_id, network_id, resource: "test", actor: "self", action: "network.join", summary: "test", details: {}, occurred_at_unix_ms: 1, outcome: "succeeded" as const });
  return {
    ...base, memberships: [membership("home", HOME, "owner"), membership("studio", STUDIO, "member")],
    recent_activity: [event("home-activity", HOME), event("studio-activity", STUDIO), event("node-activity")],
    file_capability: { network_id: HOME, state: "enabled" },
    topology: { viewer: "self", revision: 1, generated_at_unix_ms: 1, truncated: false, boundaries: [home, studio],
      nodes: [shared("self"), shared("both")], connections: [
        {connection_id: "home-only", from: "self", to: "both", networks: [HOME], state: "active"},
        {connection_id: "studio-only", from: "self", to: "both", networks: [STUDIO], state: "active"},
      ], clusters: [{network_id: STUDIO, expandable: false, hidden_member_count: 1}] },
  };
}

describe("network detail boundaries", () => {
  it("excludes another network’s shared-node relationship, connection, cluster, activity and File state", () => {
    const snapshot = fixture();
    const home = scopedNetworkSnapshot(snapshot, networkContext(snapshot, "home"));
    expect(home.topology?.boundaries.map(({ name }) => name)).toEqual(["home"]);
    expect(home.topology?.nodes.find(({ node_id }) => node_id === "both")?.networks.map(({network_id}) => network_id)).toEqual([HOME]);
    expect(home.topology?.nodes.find(({ node_id }) => node_id === "both")).toMatchObject({ health: "degraded", capabilities: ["file"] });
    expect(home.topology?.connections.map(({connection_id}) => connection_id)).toEqual(["home-only"]);
    expect(home.topology?.clusters).toEqual([]);
    expect(home.recent_activity?.map(({ audit_id }) => audit_id)).toEqual(["home-activity"]);
    expect(home.peers.every(({ network_name }) => network_name === "home")).toBe(true);
    const studio = scopedNetworkSnapshot(snapshot, networkContext(snapshot, "studio"));
    expect(studio.file_capability).toBeUndefined();
    expect(studio.recent_activity?.map(({ audit_id }) => audit_id)).toEqual(["studio-activity"]);
  });

  it("never substitutes an existing network when a pinned target disappears", () => {
    const snapshot = fixture();
    const context = networkContext(snapshot, "removed");
    expect(context.exists).toBe(false);
    expect(scopedNetworkSnapshot(snapshot, context)).toMatchObject({ topology: null, configuration: { networks: [] }, peers: [], networks: [], recent_activity: [] });
  });

  it("adds capabilities per network and keeps administrative actions tied to its viewer role", () => {
    const snapshot = fixture();
    const home = networkContext(snapshot, "home");
    const studio = networkContext(snapshot, "studio");
    expect(networkDetailPages(pages, home).map(({ id }) => id)).toContain("network_files");
    expect(networkDetailPages(pages, studio).map(({ id }) => id)).not.toContain("network_files");
    const invite = pages.find(({ id }) => id === "network_details")!.actions.find(({ id }) => id === "create_invitation")!;
    expect(networkActionVisible(invite, home)).toBe(true);
    expect(networkActionVisible(invite, studio)).toBe(false);
    expect(networkActionTarget(invite, home)).toEqual({ network_id: HOME });
  });

  it("treats a network actually named 'all' as one network, not the entire node", () => {
    expect(pinNetworkLifecycleCommand({ command: "start_networks", payload: { selection: "all" } }, "all"))
      .toEqual({ command: "start_networks", payload: { selection: { named: ["all"] } } });
    expect(pinNetworkLifecycleCommand({ command: "stop_networks", payload: { all: true, networks: [] } }, "all"))
      .toEqual({ command: "stop_networks", payload: { all: false, networks: ["all"] } });
  });

  it("preserves the local policy and foreign ACLs and rejects a preview with any foreign effects", () => {
    const home = { network_id: HOME, revision: 1 } as NetworkAcl;
    const studio = { network_id: STUDIO, revision: 3 } as NetworkAcl;
    const local = { revision: 1 } as NodeLocalAccessPolicy;
    const updatedHome = { ...home, revision: 2 };
    expect(scopedPolicyCandidate({ local_policy: local, network_acls: [home, studio] }, { network_acls: [updatedHome] }, HOME))
      .toEqual({ local_policy: local, network_acls: [studio, updatedHome] });
    const preview = { network_ids: [HOME], affected_objects: [{ kind: "network_acl", network_id: HOME }], includes_local_policy: false } as PolicyPreview;
    expect(policyPreviewStaysInNetwork(preview, HOME)).toBe(true);
    expect(policyPreviewStaysInNetwork({ ...preview, network_ids: [HOME, STUDIO] }, HOME)).toBe(false);
    expect(policyPreviewStaysInNetwork({ ...preview, includes_local_policy: true }, HOME)).toBe(false);
  });
});
