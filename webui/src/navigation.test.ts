import { describe, expect, it } from "vitest";
import manifestFixture from "../../contracts/typescript/fixtures/node-manifest.json";
import type { NodeUiManifest } from "../../contracts/typescript/node-contract-v1";
import { NAVIGATION_MODULES, availableNavigationModules, navigationModuleForPage, desktopPages } from "./navigation";

const manifest = manifestFixture as NodeUiManifest;
const pages = desktopPages(manifest, true);
const actions = (id: string) => pages.find((page) => page.id === id)!.actions.map((action) => action.id);

describe("desktop navigation", () => {
  it("keeps discovery at its icon entry point, with details nested under Networks", () => {
    expect(NAVIGATION_MODULES.map((module) => module.id)).toEqual([
      "overview", "networks", "nodes", "features", "routing", "settings",
    ]);
    expect(navigationModuleForPage("identity").id).toBe("nodes");
    expect(navigationModuleForPage("routing").id).toBe("routing");
    expect(navigationModuleForPage("mesh_network").id).toBe("features");
    expect(navigationModuleForPage("identity").pageIds).toContain("identity");
    expect(navigationModuleForPage("activity").id).toBe("overview");
    const networks = navigationModuleForPage("network_discovery");
    expect(networks.id).toBe("networks");
    expect(networks.pageIds).toEqual(["networks"]);
    expect(networks.secondaryPageIds).toContain("network_details");
    expect(networks.secondaryPageIds).toContain("topology");
    expect(navigationModuleForPage("missing").id).toBe("overview");
  });

  it("uses the navigation configuration order when the server reorders pages", () => {
    const reordered = structuredClone(manifest);
    reordered.pages.reverse();
    expect(desktopPages(reordered).map((page) => page.id)).toEqual(
      desktopPages(manifest).map((page) => page.id),
    );
  });


  it("hides modules and destinations whose pages are unavailable", () => {
    const partial = desktopPages({
      ...manifest,
      pages: manifest.pages.filter((page) => !["routing", "traffic", "relay", "exit_node"].includes(page.id)),
    });
    const modules = availableNavigationModules(partial);
    expect(modules.map((module) => module.id)).not.toContain("routing");
    expect(modules.find((module) => module.id === "nodes")?.pageIds).not.toContain("relay");
    expect(modules.find((module) => module.id === "nodes")?.pageIds).not.toContain("exit_node");
  });

  it("keeps generic manifest commands reachable through real UI pages", () => {
    const navigationIds = NAVIGATION_MODULES.flatMap((module) => [...module.pageIds, ...module.secondaryPageIds]);
    expect([...navigationIds].sort()).toEqual(pages.map((page) => page.id).sort());
    const projectedActions = pages.flatMap((page) => page.actions.map((action) => action.id));
    // The Exit consent card has its own submission test in page-content.test.tsx.
    const genericActions = manifest.pages.flatMap((page) => page.actions.map((action) => action.id))
      .filter((id) => id !== "acknowledge_membership_policy");
    expect([...new Set(projectedActions)].sort()).toEqual(genericActions.sort());
  });

  it("separates discovery, authenticated network governance, and node controls", () => {
    expect(actions("networks")).toEqual(["create_network"]);
    expect(actions("network_discovery")).toContain("join_network");
    expect(actions("network_discovery")).not.toContain("create_invitation");
    expect(actions("network_details")).toEqual(expect.arrayContaining([
      "create_invitation", "list_invitations", "list_join_requests", "update_network_allocation", "leave_network",
    ]));
    expect(actions("topology")).toEqual(expect.arrayContaining(["list_network_members", "probe_peer", "ban_client"]));
    expect(actions("network_security")).toContain("apply_policy");
    expect(actions("identity")).toContain("set_node_display_name");
    expect(actions("settings")).toContain("apply_policy");
    expect(actions("settings")).not.toContain("set_node_display_name");
    expect(actions("configuration")).toContain("apply_configuration");
    expect(actions("node_runtime")).toContain("shutdown_node");
  });
});
