import { describe, expect, it } from "vitest";
import manifestFixture from "../../contracts/typescript/fixtures/node-manifest.json";
import type { NodeUiManifest } from "../../contracts/typescript/node-contract-v1";
import { NAVIGATION_MODULES, navigationModuleForPage, desktopPages } from "./navigation";

const manifest = manifestFixture as NodeUiManifest;

describe("desktop navigation", () => {
  it("groups daily use, management, and preferences", () => {
    expect(NAVIGATION_MODULES.map((module) => module.id)).toEqual([
      "overview", "networks", "activity", "management", "settings",
    ]);
    expect(navigationModuleForPage("identity").id).toBe("settings");
    expect(navigationModuleForPage("routing").id).toBe("management");
    expect(navigationModuleForPage("network_management").id).toBe("management");
    expect(navigationModuleForPage("activity").id).toBe("overview");
    expect(NAVIGATION_MODULES.find((module) => module.id === "activity")?.defaultPageId).toBe("traffic");
    expect(NAVIGATION_MODULES.flatMap((module) => module.pageIds)).not.toContain("activity");
    expect(navigationModuleForPage("missing").id).toBe("overview");
  });

  it("keeps every backend action in one reachable view", () => {
    const pages = desktopPages(manifest);
    const navigationIds = NAVIGATION_MODULES.flatMap((module) => [...module.pageIds, ...module.secondaryPageIds]);
    expect(new Set(navigationIds).size).toBe(pages.length);
    expect([...navigationIds].sort()).toEqual(pages.map((page) => page.id).sort());
    const actions = pages.flatMap((page) => page.actions.map((action) => action.id));
    expect(new Set(actions).size).toBe(actions.length);
    expect([...actions].sort()).toEqual(manifest.pages.flatMap((page) => page.actions.map((action) => action.id)).sort());
  });

  it("moves administration out of network browsing and local settings", () => {
    const pages = desktopPages(manifest);
    const ids = (id: string) => pages.find((page) => page.id === id)!.actions.map((action) => action.id);
    expect(ids("networks")).toContain("join_network");
    expect(ids("networks")).not.toContain("create_invitation");
    expect(ids("network_management")).toEqual(expect.arrayContaining([
      "create_network", "list_network_members", "list_invitations", "list_join_requests", "update_network_allocation", "ban_client", "apply_policy",
    ]));
    expect(ids("settings")).toEqual(["set_node_display_name"]);
    expect(ids("configuration")).toContain("apply_configuration");
    expect(ids("node_runtime")).toContain("shutdown_node");
  });
});
