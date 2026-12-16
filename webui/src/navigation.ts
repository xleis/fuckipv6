import type {
  NodeUiManifest,
  NodeUiPage,
} from "../../contracts/typescript/node-contract-v1";
import { CONFIGURATION_ACTION_IDS } from "./settings";
import navigation from "./navigation.json";

export const NAVIGATION_MODULES = navigation.map((module) => ({
  id: module.id,
  labelKey: module.label_key,
  pageIds: module.page_ids,
  secondaryPageIds: module.secondary_page_ids ?? [],
}));

export function availableNavigationModules(pages: readonly NodeUiPage[]) {
  const availablePageIds = new Set(pages.map((page) => page.id));
  return NAVIGATION_MODULES.map((module) => ({
    ...module,
    pageIds: module.pageIds.filter((id) => availablePageIds.has(id)),
    secondaryPageIds: module.secondaryPageIds.filter((id) =>
      availablePageIds.has(id),
    ),
  })).filter((module) => module.pageIds.length > 0);
}

const NETWORK_DISCOVERY_ACTIONS = new Set([
  "refresh_discovery_index",
  "retry_discovery_index",
  "preview_join_network",
  "join_network",
  "preview_invitation",
  "redeem_invitation",
  "submit_join_request",
  "withdraw_join_request",
  "resubmit_join_request",
]);

export const GROUP_ACTION_IDS = new Set([
  "list_network_groups",
  "preview_network_groups",
  "apply_network_groups",
]);

/** Arrange the desktop views without changing the node's command contract. */
export function desktopPages(
  manifest: NodeUiManifest,
  message = false,
): NodeUiPage[] {
  const actions = (id: string) =>
    manifest.pages.find((page) => page.id === id)?.actions ?? [];
  // The Exit consent card submits this command with metadata from the snapshot.
  const networks = actions("networks").filter(
    ({ id }) => id !== "acknowledge_membership_policy",
  );
  const settings = actions("settings");
  const page = (
    id: string,
    pageActions: NodeUiPage["actions"],
  ): NodeUiPage => ({
    id,
    title_key: `page.${id}`,
    nav_label_key: `nav.${id}`,
    actions: pageActions,
  });
  const available = (id: string) =>
    manifest.pages.some((entry) => entry.id === id);
  const adjust = (
    original: NodeUiPage,
    keys: string,
    pageActions = original.actions,
  ): NodeUiPage => ({
    ...original,
    title_key: keys,
    nav_label_key: keys,
    actions: pageActions,
  });
  const scoped = (
    id: string,
    key: string,
    pageActions: NodeUiPage["actions"] = [],
  ): NodeUiPage => adjust(page(id, pageActions), key);
  const rendered = [
    ...manifest.pages
      .filter(
        (original) =>
          original.id !== "peers" &&
          original.id !== "routing" &&
          original.id !== "identity" &&
          original.id !== "topology",
      )
      .map((original) => {
        switch (original.id) {
          case "networks":
            return adjust(original, "network.tab.networks", [
              ...networks,
              ...actions("peers"),
              ...settings.filter(
                ({ id }) =>
                  id === "get_network_allocation" ||
                  id === "update_network_allocation",
              ),
            ]);
          case "node_runtime":
            return {
              ...adjust(original, "nav.nodes"),
              actions: [
                ...original.actions,
                ...actions("identity"),
                ...actions("routing").filter(
                  (action) => action.id === "update_routing",
                ),
                ...settings.filter((action) => action.id === "shutdown_node"),
              ],
            };
          case "exit_node":
            return {
              ...original,
              actions: [
                ...original.actions,
                ...actions("routing").filter(
                  (action) => action.id === "update_routing",
                ),
              ],
            };
          case "settings":
            return adjust(original, "nav.general", []);
          default:
            return original;
        }
      }),
    ...(message ? [page("message", [])] : []),
    ...(available("networks")
      ? [
          scoped("mesh_network", "nav.connectivity"),
          scoped(
            "network_discovery",
            "network.tab.discover",
            networks.filter((action) =>
              NETWORK_DISCOVERY_ACTIONS.has(action.id),
            ),
          ),
        ]
      : []),
    ...(available("settings")
      ? [
          ...(available("routing")
            ? [
                page("mesh_dns", [
                  ...settings.filter(
                    (action) =>
                      CONFIGURATION_ACTION_IDS.has(action.id) ||
                      [
                        "get_network_allocation",
                        "update_network_allocation",
                      ].includes(action.id),
                  ),
                  ...networks.filter(
                    (action) => action.id === "restart_networks",
                  ),
                ]),
              ]
            : []),
          page(
            "configuration",
            settings.filter((action) =>
              CONFIGURATION_ACTION_IDS.has(action.id),
            ),
          ),
        ]
      : []),
  ];
  const navigationOrder = NAVIGATION_MODULES.flatMap((module) => [
    ...module.pageIds,
    ...module.secondaryPageIds,
  ]);
  const order = new Map(
    navigationOrder.map((id, index) => [id, index] as const),
  );
  return rendered
    .map((entry, index) => ({ entry, index }))
    .sort(
      (left, right) =>
        (order.get(left.entry.id) ?? Number.MAX_SAFE_INTEGER) -
          (order.get(right.entry.id) ?? Number.MAX_SAFE_INTEGER) ||
        left.index - right.index,
    )
    .map(({ entry }) => entry);
}

export function navigationModuleForPage(pageId: string) {
  return (
    NAVIGATION_MODULES.find(
      (module) =>
        module.pageIds.includes(pageId) ||
        module.secondaryPageIds.includes(pageId),
    ) ?? NAVIGATION_MODULES[0]
  );
}
