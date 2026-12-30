import type { CapabilityKind, NodeCommand, NodeSnapshot, NodeUiAction } from "../../contracts/typescript/node-contract-v1";
import type { ActionValues } from "./contract/invariants";

const NETWORK_GLOBAL_ACTIONS = new Set([
  "create_network",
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

export function knownNetworkNames(snapshot: NodeSnapshot): string[] {
  return [...new Set([
    ...snapshot.networks.map(({ name }) => name),
    ...(snapshot.configuration?.networks ?? []).map(({ network_name }) => network_name),
    ...snapshot.lifecycle.failed_networks,
    ...(snapshot.memberships ?? []).filter(({ state }) => ["accepted", "key_ready", "connecting", "active", "degraded", "suspended"].includes(state)).map(({ network_name }) => network_name),
    ...(snapshot.topology?.boundaries ?? []).map(({ name }) => name),
  ])];
}

// The runtime omits stopped networks. Keep them reachable without inventing
// measurements for networks only known from configuration or membership.
export function networkInventory(snapshot: NodeSnapshot) {
  const runtime = new Map(snapshot.networks.map((network) => [network.name, network]));
  const configured = new Set(snapshot.configuration?.networks.map(({ network_name }) => network_name));
  const failed = new Set(snapshot.lifecycle.failed_networks);
  return knownNetworkNames(snapshot).map((name) => {
    const network = runtime.get(name);
    const status = network?.status ?? (failed.has(name) ? "failed" : configured.has(name) ? "offline" : null);
    return { name, network, status };
  });
}

export function networkContext(snapshot: NodeSnapshot, name: string) {
  const membership = snapshot.memberships?.find((entry) => entry.network_name === name);
  const boundary = snapshot.topology?.boundaries.find((entry) => entry.name === name || entry.network_id === membership?.network_id);
  const profile = snapshot.network_profiles?.find((entry) => (membership?.network_id || boundary?.network_id)
    ? entry.network_id === (membership?.network_id ?? boundary?.network_id)
    : entry.name === name);
  const network = snapshot.networks.find((entry) => entry.name === name);
  const config = snapshot.configuration?.networks.find((entry) => entry.network_name === name);
  const service = snapshot.embedded_services?.find((entry) => entry.network_name === name);
  const id = membership?.network_id ?? boundary?.network_id ?? profile?.network_id;
  const selfTopoRole = id
    ? snapshot.topology?.nodes
        .find((node) => node.is_self)
        ?.networks?.find((net) => net.network_id === id)?.role
    : undefined;
  const role = boundary?.viewer_role ?? selfTopoRole ?? membership?.role;
  const capabilities = new Set<CapabilityKind>([...(profile?.capability_declarations ?? []), ...(boundary?.capabilities ?? [])]);
  if (network?.roles.includes("exit_node") || config?.exit_node_enabled || config?.exit_node ||
      (id && snapshot.exit_selections?.some((entry) => entry.network_id === id && Boolean(entry.policy || entry.resolution?.candidates.length)))) capabilities.add("exit");
  if (network?.roles.includes("relay") || service?.relay_status === "running") capabilities.add("relay");
  if (service?.coordinator_candidates || service?.status === "running") capabilities.add("coordinator");
  if (id && snapshot.file_capability?.network_id === id && ["enabled", "degraded", "starting"].includes(snapshot.file_capability.state)) capabilities.add("file");
  return { name, id, role, membership, network, profile, config, service, capabilities, exists: knownNetworkNames(snapshot).includes(name) };
}

export type NetworkContext = ReturnType<typeof networkContext>;

const MANAGER_ACTIONS = new Set([
  "list_network_groups", "preview_network_groups", "apply_network_groups",
  "preview_network_profile", "update_network_profile", "publish_network_discovery", "update_network_discovery", "unpublish_network_discovery",
  "list_join_requests", "review_join_request", "batch_review_join_requests", "create_invitation", "list_invitations", "get_invitation_status", "revoke_invitation",
  "preview_member_removal", "change_member_lifecycle", "get_blacklist", "ban_client", "unban_client", "update_network_allocation", "get_network_allocation",
  "update_coordinator_candidates", "revoke_admin_recovery", "execute_admin_recovery",
  "get_policy", "test_policy", "preview_policy", "preview_policy_rollback", "apply_policy", "rollback_policy", "get_policy_history",
]);

const HOST_ONLY_ACTIONS = new Set([
  "preview_network_profile",
  "update_network_profile",
  "publish_network_discovery",
  "update_network_discovery",
  "unpublish_network_discovery",
]);

export function networkActionVisible(action: NodeUiAction, context: NetworkContext): boolean {
  if (NETWORK_GLOBAL_ACTIONS.has(action.id)) return true;
  if (!context.exists || (action.fields.some(({ id }) => id === "network_id") && !context.id)) return false;
  if (HOST_ONLY_ACTIONS.has(action.id) && !context.service) return false;
  const manager = context.role === "owner" || context.role === "administrator";
  return manager || !MANAGER_ACTIONS.has(action.id);
}

// A detail form must not silently act on the next default network, or offer an
// editable ID/all-networks selector. The backend still authorizes every write.
export function networkActionTarget(action: NodeUiAction, context: NetworkContext): ActionValues {
  const values: ActionValues = {};
  if (NETWORK_GLOBAL_ACTIONS.has(action.id)) return values;
  for (const field of action.fields) {
    if (field.id === "network_name") values.network_name = context.name;
    if (field.id === "network_id" && context.id) values.network_id = context.id;
  }
  if (action.id === "stop_networks" || action.id === "restart_networks") {
    values.networks = context.name;
    values.all = false;
  }
  if (action.id === "start_networks") values.selection = context.name;
  return values;
}

export function pinNetworkLifecycleCommand(command: NodeCommand, name: string): NodeCommand {
  switch (command.command) {
    case "start_networks":
      return { ...command, payload: { selection: { named: [name] } } };
    case "stop_networks":
    case "restart_networks":
      return { ...command, payload: { networks: [name], all: false } };
    default:
      return command;
  }
}
