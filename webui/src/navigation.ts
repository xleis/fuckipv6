import type { NodeUiManifest, NodeUiPage } from "../../contracts/typescript/node-contract-v1";
import { CONFIGURATION_ACTION_IDS } from "./settings";
import navigation from "./navigation.json";

export const NAVIGATION_MODULES = navigation.map((module) => ({
  id: module.id,
  labelKey: module.label_key,
  defaultPageId: module.default_page_id,
  pageIds: module.page_ids,
  secondaryPageIds: module.secondary_page_ids ?? [],
}));

const NETWORK_USE_ACTIONS = new Set([
  "refresh_discovery_index",
  "retry_discovery_index",
  "preview_join_network",
  "join_network",
  "preview_invitation",
  "redeem_invitation",
  "submit_join_request",
  "withdraw_join_request",
  "resubmit_join_request",
  "acknowledge_membership_policy",
]);

/** Arrange the desktop views without changing the node's command contract. */
export function desktopPages(manifest: NodeUiManifest): NodeUiPage[] {
  const actions = (id: string) => manifest.pages.find((page) => page.id === id)?.actions ?? [];
  const networks = actions("networks");
  const settings = actions("settings");
  const page = (id: string, pageActions: NodeUiPage["actions"]): NodeUiPage => ({
    id, title_key: `page.${id}`, nav_label_key: `nav.${id}`, actions: pageActions,
  });
  return [
    ...manifest.pages.map((original) => {
      switch (original.id) {
        case "networks":
          return { ...original, title_key: "desktop.page.networks", actions: networks.filter((action) => NETWORK_USE_ACTIONS.has(action.id)) };
        case "peers":
          return { ...original, actions: original.actions.filter((action) => action.id === "probe_peer") };
        case "node_runtime":
          return { ...original, actions: [...original.actions, ...settings.filter((action) => action.id === "shutdown_node")] };
        case "identity":
          return { ...original, actions: original.actions.filter((action) => action.id !== "set_node_display_name") };
        case "settings":
          return { ...original, title_key: "nav.settings", actions: actions("identity").filter((action) => action.id === "set_node_display_name") };
        default:
          return original;
      }
    }),
    page("network_management", [
      ...networks.filter((action) => !NETWORK_USE_ACTIONS.has(action.id)),
      ...actions("peers").filter((action) => action.id !== "probe_peer"),
      ...settings.filter((action) => !CONFIGURATION_ACTION_IDS.has(action.id) && action.id !== "shutdown_node"),
    ]),
    page("configuration", settings.filter((action) => CONFIGURATION_ACTION_IDS.has(action.id))),
  ];
}

export function navigationModuleForPage(pageId: string) {
  return NAVIGATION_MODULES.find((module) =>
    module.pageIds.includes(pageId) || module.secondaryPageIds.includes(pageId),
  ) ?? NAVIGATION_MODULES[0];
}
