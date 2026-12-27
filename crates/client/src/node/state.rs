use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{watch, RwLock};

use fuckipv6_common::domain::{
    ActivityEntry, CapabilityKind, CapabilityState, CoordinatorCandidateStatus,
    ExitContributionMode, ExitContributionObligation, ExitContributionScope, ExitSelectionPolicy,
    ExitSelectionResolution, FieldPrivacyPolicy, MembershipRole, MembershipState, MembershipTerms,
    NetworkAcl, NetworkId, NetworkJoinMode, NetworkMemberDirectory, NetworkMemberPresence,
    NetworkMemberStatus, NetworkVisibility, NodeId, NodeLocalAccessPolicy, OperationRecovery,
    RelayAuthorizationAuditSnapshot, RelayGovernanceAuditSnapshot, RelayHealthSnapshot,
    RelayHealthStatus, RelayLifecycleState, TopologyBuilder, TopologyLinkObservation,
    TopologyMemberInput, TopologyNetworkInput, TopologyPath, TopologySnapshot, TopologyViewer,
    TrafficRoutingPageModel, TrafficSessionSnapshot,
};
use fuckipv6_common::ExitNodeCapabilities;

use super::{NodeEventBus, NodeEventKind, NodeLifecycleSnapshot, NodePhase};
use crate::discovery_index::NodeDiscoveryIndexSnapshot;
use crate::policy_transaction::{PolicyCurrent, PolicySnapshot};
use crate::tun::TunCapabilities;
use crate::ui::UiModeResolution;

pub(crate) const RECENT_ACTIVITY_RETENTION_LIMIT: usize = 256;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NodeReadSource {
    Profiles,
    Memberships,
    Services,
    Runtime,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeSourceReadFailure {
    pub source: NodeReadSource,
    pub last_success_at_unix_ms: Option<u64>,
}

/// One member's self-reported Exit node region, projected for display.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeExitRegionSnapshot {
    pub network_id: NetworkId,
    pub node_id: NodeId,
    pub region: String,
    pub observed_at_unix_ms: u64,
}

/// Stable, transport-neutral state rendered by every node UI adapter.
#[derive(Debug, Clone, Default, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct NodeSnapshot {
    pub revision: u64,
    pub lifecycle: NodeLifecycleSnapshot,
    /// Health of the UI adapter's control connection. This is local transport
    /// observation, not authoritative node state, so changing it must not
    /// manufacture a new node revision.
    #[serde(default)]
    pub control_health: NodeControlHealth,
    pub identity: Option<NodeIdentitySnapshot>,
    #[serde(default)]
    pub configuration: NodeConfigurationSnapshot,
    /// Runtime capability truth for this host. Adapters must disable Exit Node
    /// actions when `supported` is false and render the typed reasons instead
    /// of inferring success from configuration alone.
    #[serde(default)]
    // Host-dependent runtime defaults must not be frozen into the wire schema.
    #[schemars(transform = |schema: &mut schemars::Schema| { schema.remove("default"); })]
    pub exit_node_capabilities: ExitNodeCapabilities,
    /// Authoritative local Exit lifecycle. `owner_exit_enabled` is the durable
    /// local veto; network Exit roles only decide whether the data plane may
    /// serve after this intent is true.
    #[serde(default)]
    pub local_exit: LocalExitCapabilitySnapshot,
    /// Local File-share health. This DTO deliberately contains no root path or
    /// raw filesystem message; owner-only local IPC provides the selected path.
    #[serde(default)]
    pub file_capability: NodeFileCapabilitySnapshot,
    /// Unified four-capability projection shared by every UI adapter. Missing
    /// entries deserialize as `Unknown`; they are never inferred as enabled.
    #[serde(default)]
    pub capabilities: NodeCapabilityRegistrySnapshot,
    #[serde(default)]
    pub permissions: NodePermissionSnapshot,
    /// Trusted node-owner restrictions and versioned network governance ACLs.
    /// Authorization consumes these documents directly; UI capability hints
    /// are never used as policy input.
    #[serde(default, skip_serializing_if = "NodeAccessControlSnapshot::is_empty")]
    pub access_control: NodeAccessControlSnapshot,
    #[serde(default)]
    pub embedded_services: Vec<NodeEmbeddedServiceSnapshot>,
    #[serde(default)]
    pub ui_mode: Option<UiModeResolution>,
    /// Redacted TUN readiness for this node process. Missing or malformed
    /// capability data must disable host-network mutations in every adapter.
    #[serde(default)]
    #[schemars(transform = |schema: &mut schemars::Schema| { schema.remove("default"); })]
    pub tun_capabilities: TunCapabilities,
    /// Authoritative host interface capture for the node page. This is filled
    /// by the node process from OS network state; UI adapters never probe the
    /// host themselves. Missing data deserializes as an empty capture.
    #[serde(default)]
    pub interfaces: Vec<NodeInterfaceSnapshot>,
    /// Redacted problems encountered while collecting or reconciling host
    /// interfaces. Command and runtime failures remain in `last_error` when
    /// they are tied to a network lifecycle transition.
    #[serde(default)]
    pub interface_problems: Vec<NodeProblem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_read_failures: Vec<NodeSourceReadFailure>,
    /// Authoritative per-network traffic-policy summaries. The node runtime is
    /// the only writer; UI adapters never derive "applied" state from editable
    /// configuration. Missing data from older peers deserializes as empty.
    #[serde(default)]
    pub routing_summaries: Vec<NodeRoutingSummarySnapshot>,
    /// The single authoritative traffic-routing editor projection. The node
    /// runtime builds this from the applied policy, hard constraints and
    /// current caller permissions; adapters never reconstruct it from legacy
    /// network configuration. Missing data means the production policy/TUN
    /// adapter is unavailable, not that an empty policy was applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_routing_page: Option<TrafficRoutingPageModel>,
    /// Runtime-authoritative local traffic-protection session. `Protected` is
    /// emitted only after fresh TUN, route, DNS and reachability validation;
    /// migration and failure states are never inferred by UI adapters.
    #[serde(default)]
    pub traffic_session: TrafficSessionSnapshot,
    /// Friendly name of the runtime-confirmed Exit, if the roster supplies one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_exit_name: Option<String>,
    /// Owner-authored public network-profile projections. This field is an
    /// allowlisted public snapshot: it never contains member identities,
    /// addresses, topology, activity, invitation tickets or secret material.
    #[serde(default)]
    pub network_profiles: Vec<NodeNetworkProfileSnapshot>,
    /// Authoritative administrator Exit-selection evidence for each cached
    /// roster. The resolution is computed by the same deny-first engine used by
    /// runtime admission; adapters must render it rather than re-resolving the
    /// policy locally. Missing entries from older nodes deserialize as empty.
    #[serde(default)]
    pub exit_selections: Vec<NodeExitSelectionSnapshot>,
    /// Self-reported Exit node regions keyed by network and member. Display
    /// metadata only; missing entries stay absent instead of being inferred.
    #[serde(default)]
    pub exit_node_regions: Vec<NodeExitRegionSnapshot>,
    /// Durable local membership acknowledgements, one per stable network ID.
    /// This projection contains no private keys, peer addresses or topology.
    #[serde(default)]
    pub memberships: Vec<NodeNetworkMembershipSnapshot>,
    /// Signed public discovery-index projection. This control-plane state is
    /// isolated from joined network lifecycle and forwarding data planes.
    #[serde(default)]
    pub discovery_index: NodeDiscoveryIndexSnapshot,
    pub networks: Vec<NodeNetworkSnapshot>,
    pub peers: Vec<NodePeerSnapshot>,
    #[serde(default)]
    pub connections: Vec<NodeTrafficConnection>,
    #[serde(default)]
    pub relay_connections: Vec<NodeRelayTrafficConnection>,
    /// Up to 256 recent user-meaningful command outcomes. Entries are already
    /// redacted by the domain audit projection and ordered newest first, so
    /// every UI adapter consumes the same short-term activity feed.
    #[serde(default)]
    pub recent_activity: Vec<ActivityEntry>,
    pub logs: Vec<NodeLogEntry>,
    pub last_error: Option<NodeProblem>,
    /// Privacy-filtered topology derived from the cached roster plus live peer
    /// sessions. `None` means the node has no identity yet, so no graph can be
    /// drawn at all; a present but empty snapshot means nothing is joined.
    /// Adapters never project membership themselves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<TopologySnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeTrafficConnection {
    pub network_name: String,
    #[serde(flatten)]
    pub traffic: crate::stats::TrafficConnection,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeRelayTrafficConnection {
    pub network_name: String,
    pub source_ip: std::net::IpAddr,
    pub destination_ip: std::net::IpAddr,
    pub bytes: u64,
    pub last_seen_unix_ms: u64,
}

impl NodeSnapshot {
    /// Recompute the capability registry from authoritative snapshot fields.
    /// Derived state is never stored independently by adapters.
    pub fn refresh_capability_states(&mut self) {
        self.capabilities = NodeCapabilityRegistrySnapshot::from_snapshot(self);
    }

    /// Recompute the derived topology from roster data already present in the
    /// snapshot. The projection is never authored by an adapter: an unavailable
    /// roster simply yields a boundary without members instead of invented
    /// peers, and live links come only from observed peer sessions.
    pub fn refresh_topology(
        &mut self,
        directories: &BTreeMap<NetworkId, NetworkMemberDirectory>,
        now_ms: u64,
    ) {
        self.topology = project_topology(self, directories, now_ms);
    }

    /// Fill member-readable names into peers, memberships and activity from the
    /// cached authoritative rosters so every adapter can show a name instead of
    /// a bare node id. Additive only: an existing name is never rewritten, and
    /// missing roster evidence leaves the field `None` (consumers fall back to
    /// the id).
    pub fn annotate_member_names(
        &mut self,
        directories: &BTreeMap<NetworkId, NetworkMemberDirectory>,
    ) {
        let mut names: HashMap<String, String> = HashMap::new();
        for directory in directories.values() {
            for member in &directory.members {
                if let Some(name) = member.display_name.clone() {
                    names.entry(member.node_id.to_string()).or_insert(name);
                }
            }
        }
        if let Some(identity) = self.identity.as_ref() {
            if let Some(name) = identity.display_name.clone() {
                names.entry(identity.node_id.clone()).or_insert(name);
            }
        }
        if names.is_empty() {
            return;
        }
        for peer in &mut self.peers {
            if peer.display_name.is_some() {
                continue;
            }
            // Peer ids are the key-derived node id without its `node_` prefix.
            let node_id = format!("node_{}", peer.peer_id);
            if let Some(name) = names.get(&node_id) {
                peer.display_name = Some(name.clone());
            }
        }
        for membership in &mut self.memberships {
            if membership.display_name.is_none() {
                if let Some(name) = names.get(&membership.node_id) {
                    membership.display_name = Some(name.clone());
                }
            }
        }
        for entry in &mut self.recent_activity {
            if entry.actor_display_name.is_none() {
                if let Some(name) = names.get(entry.actor.as_str()) {
                    entry.actor_display_name = Some(name.clone());
                }
            }
        }
    }

    fn refresh_device_counts(&mut self, evidence: &DirectoryEvidence, now_ms: u64) {
        for network in &mut self.networks {
            network.devices = self
                .memberships
                .iter()
                .find(|membership| membership.network_name == network.name)
                .and_then(|membership| NetworkId::parse(&membership.network_id).ok())
                .and_then(|network_id| {
                    let directory = evidence.directories.get(&network_id)?;
                    let received = evidence.received_at.get(&network_id).copied()?;
                    // Use the same freshness interval as other live roster consumers.
                    let freshness = crate::routing::EXIT_SELECTION_DIRECTORY_MAX_AGE_MS;
                    if now_ms.saturating_sub(received) > freshness
                        || now_ms.saturating_sub(directory.generated_at_unix_ms) > freshness
                    {
                        return None;
                    }
                    Some(directory)
                })
                .map(NodeNetworkDeviceCounts::from_directory);
        }
    }

    fn record_disconnects(&mut self, previous: &[NodeNetworkSnapshot], now_ms: u64) {
        let was_connected = |status| {
            matches!(
                status,
                NodeNetworkStatus::Online | NodeNetworkStatus::Degraded
            )
        };
        for network in &mut self.networks {
            if let Some(old) = previous.iter().find(|old| old.name == network.name) {
                network.last_disconnected_at_unix_ms =
                    if was_connected(old.status) && !was_connected(network.status) {
                        Some(now_ms)
                    } else {
                        old.last_disconnected_at_unix_ms
                    };
            }
        }
    }

    /// Recompute the administrator Exit-selection explanation for every cached
    /// roster. A cleared or expired directory keeps its last policy revision for
    /// auditability but loses its resolution, so the UI cannot keep presenting a
    /// stale Exit as selectable.
    pub fn refresh_exit_selections(
        &mut self,
        directories: &BTreeMap<NetworkId, NetworkMemberDirectory>,
        directory_received_at: &BTreeMap<NetworkId, u64>,
        now_ms: u64,
    ) {
        let previous = std::mem::take(&mut self.exit_selections);
        let local_node_id = self
            .identity
            .as_ref()
            .and_then(|identity| NodeId::parse(identity.node_id.as_str()).ok());
        let mut projected = Vec::with_capacity(directories.len().max(previous.len()));

        for (network_id, directory) in directories {
            let prior = previous
                .iter()
                .find(|entry| &entry.network_id == network_id);
            let policy_revision = prior
                .map(|entry| entry.policy_revision)
                .unwrap_or_default()
                .max(directory.exit_selection_policy_revision);
            let stale_evidence = prior.is_some_and(|entry| {
                directory.exit_selection_policy_revision < entry.policy_revision
                    || (directory.exit_selection_policy_revision == entry.policy_revision
                        && directory.generated_at_unix_ms
                            < entry.directory_generated_at_unix_ms.unwrap_or_default())
            });
            let policy = if stale_evidence {
                prior.and_then(|entry| entry.policy.clone())
            } else {
                Some(directory.exit_selection_policy.clone())
            };
            let received_at = directory_received_at.get(network_id).copied();
            let (resolution, reason_code) = if stale_evidence {
                (None, Some("exit.selection.stale_directory".into()))
            } else if let Some(local_node_id) = local_node_id.as_ref() {
                match crate::routing::trusted_directory(
                    Some(network_id),
                    Some(directory),
                    received_at,
                    now_ms,
                )
                .and_then(|trusted| {
                    crate::routing::resolve_directory_exit_selection(local_node_id, trusted, now_ms)
                }) {
                    Ok(resolution) => (Some(resolution), None),
                    Err(denial) => (None, Some(denial.reason_code().to_owned())),
                }
            } else {
                (None, Some("exit.selection.missing_network_context".into()))
            };

            projected.push(NodeExitSelectionSnapshot {
                network_id: network_id.clone(),
                policy_revision,
                policy,
                resolution,
                directory_generated_at_unix_ms: Some(directory.generated_at_unix_ms),
                directory_received_at_unix_ms: received_at,
                evaluated_at_unix_ms: now_ms,
                reason_code,
            });
        }

        for prior in &previous {
            if directories.contains_key(&prior.network_id) {
                continue;
            }
            projected.push(NodeExitSelectionSnapshot {
                resolution: None,
                directory_received_at_unix_ms: prior.directory_received_at_unix_ms,
                evaluated_at_unix_ms: now_ms,
                reason_code: Some("exit.selection.directory_unavailable".into()),
                ..prior.clone()
            });
        }

        for entry in &mut projected {
            if let Some(prior) = previous
                .iter()
                .find(|prior| prior.network_id == entry.network_id)
            {
                if same_exit_evaluation(entry, prior) {
                    entry.evaluated_at_unix_ms = prior.evaluated_at_unix_ms;
                }
            }
        }

        projected.sort_by(|left, right| {
            left.network_id
                .to_string()
                .cmp(&right.network_id.to_string())
        });
        self.exit_selections = projected;
    }

    /// Return the single user-facing status for this snapshot. Transitions win
    /// over failures, failures over degradation, and unavailable control is
    /// shown only after node-local problems have been ruled out.
    pub fn primary_status(&self) -> NodePrimaryStatus {
        match self.lifecycle.phase {
            NodePhase::Starting => NodePrimaryStatus::Starting,
            NodePhase::Stopping => NodePrimaryStatus::Stopping,
            NodePhase::Failed => NodePrimaryStatus::Failed,
            NodePhase::Running if self.is_degraded() => NodePrimaryStatus::Degraded,
            NodePhase::Running if self.control_health == NodeControlHealth::Unavailable => {
                NodePrimaryStatus::ControlUnavailable
            }
            NodePhase::Running => NodePrimaryStatus::Running,
            NodePhase::Stopped => {
                if self.identity.is_none()
                    && self.configuration.networks.is_empty()
                    && self.networks.is_empty()
                    && self.lifecycle.configured_networks == 0
                {
                    NodePrimaryStatus::Uninitialized
                } else {
                    NodePrimaryStatus::Stopped
                }
            }
        }
    }

    fn is_degraded(&self) -> bool {
        self.last_error.is_some()
            || !self.lifecycle.failed_networks.is_empty()
            || self.networks.iter().any(|network| {
                matches!(
                    network.status,
                    NodeNetworkStatus::Connecting
                        | NodeNetworkStatus::Degraded
                        | NodeNetworkStatus::Stopping
                        | NodeNetworkStatus::Failed
                )
            })
            || self.embedded_services.iter().any(|service| {
                matches!(
                    service.status,
                    NodeEmbeddedServiceStatus::Starting
                        | NodeEmbeddedServiceStatus::Stopping
                        | NodeEmbeddedServiceStatus::Failed
                )
            })
    }

    /// Returns machine-readable consistency violations for diagnostics and
    /// tests. UI adapters may surface these values, but must never repair state
    /// locally or derive a parallel state machine from them.
    pub fn invariant_violations(&self) -> Vec<String> {
        let mut violations = Vec::new();

        collect_duplicate_names(
            self.networks.iter().map(|network| network.name.as_str()),
            "duplicate_network",
            &mut violations,
        );
        collect_duplicate_names(
            self.configuration
                .networks
                .iter()
                .map(|network| network.network_name.as_str()),
            "duplicate_configuration",
            &mut violations,
        );
        collect_duplicate_names(
            self.embedded_services
                .iter()
                .map(|service| service.network_name.as_str()),
            "duplicate_embedded_service",
            &mut violations,
        );
        collect_duplicate_values(
            self.memberships
                .iter()
                .map(|membership| membership.network_id.as_str()),
            "duplicate_membership",
            &mut violations,
        );
        collect_duplicate_values(
            self.interfaces.iter().map(|interface| interface.index),
            "duplicate_interface_index",
            &mut violations,
        );
        collect_duplicate_names(
            self.interfaces
                .iter()
                .map(|interface| interface.name.as_str()),
            "duplicate_interface_name",
            &mut violations,
        );
        collect_duplicate_names(
            self.routing_summaries
                .iter()
                .map(|summary| summary.network_name.as_str()),
            "duplicate_routing_summary",
            &mut violations,
        );

        let configured = self
            .configuration
            .networks
            .iter()
            .map(|network| network.network_name.as_str())
            .collect::<HashSet<_>>();
        let networks = self
            .networks
            .iter()
            .map(|network| (network.name.as_str(), network))
            .collect::<HashMap<_, _>>();

        for summary in &self.routing_summaries {
            if !configured.contains(summary.network_name.as_str()) {
                violations.push(format!(
                    "routing_summary_for_unconfigured_network:{}",
                    summary.network_name
                ));
            }
            match summary.status {
                NodeRoutingSummaryStatus::Current | NodeRoutingSummaryStatus::Stale
                    if summary.last_applied_revision.is_none()
                        || summary.last_applied_at_unix_ms.is_none() =>
                {
                    violations.push(format!(
                        "applied_routing_summary_missing_history:{}",
                        summary.network_name
                    ));
                }
                NodeRoutingSummaryStatus::Current
                | NodeRoutingSummaryStatus::Stale
                | NodeRoutingSummaryStatus::Invalid
                | NodeRoutingSummaryStatus::ApplyFailed => {}
            }
            if summary.last_applied_revision.is_some() != summary.last_applied_at_unix_ms.is_some()
            {
                violations.push(format!(
                    "incomplete_routing_summary_history:{}",
                    summary.network_name
                ));
            }
            if summary.status == NodeRoutingSummaryStatus::Current && summary.problem.is_some() {
                violations.push(format!(
                    "current_routing_summary_has_problem:{}",
                    summary.network_name
                ));
            }
            if summary.status != NodeRoutingSummaryStatus::Current && summary.problem.is_none() {
                violations.push(format!(
                    "blocked_routing_summary_missing_reason:{}",
                    summary.network_name
                ));
            }
            match (&summary.default_action, &summary.effective_target) {
                (NodeRoutingDefaultAction::Direct | NodeRoutingDefaultAction::Reject, None) => {}
                (NodeRoutingDefaultAction::Direct | NodeRoutingDefaultAction::Reject, Some(_)) => {
                    violations.push(format!(
                        "routing_summary_unexpected_target:{}",
                        summary.network_name
                    ))
                }
                (
                    NodeRoutingDefaultAction::Network,
                    Some(NodeRoutingTargetSnapshot::Network { network_name }),
                ) if network_name == &summary.network_name => {}
                (
                    NodeRoutingDefaultAction::Network,
                    Some(NodeRoutingTargetSnapshot::Network { .. }),
                ) => violations.push(format!(
                    "routing_summary_network_target_mismatch:{}",
                    summary.network_name
                )),
                (
                    NodeRoutingDefaultAction::Network,
                    Some(NodeRoutingTargetSnapshot::Exit { .. }) | None,
                ) => violations.push(format!(
                    "routing_summary_network_target_invalid:{}",
                    summary.network_name
                )),
                (
                    NodeRoutingDefaultAction::Exit(exit_node),
                    Some(NodeRoutingTargetSnapshot::Exit { node_id }),
                ) if exit_node == node_id => {}
                (
                    NodeRoutingDefaultAction::Exit(_),
                    Some(NodeRoutingTargetSnapshot::Exit { .. }),
                ) => violations.push(format!(
                    "routing_summary_exit_target_mismatch:{}",
                    summary.network_name
                )),
                (
                    NodeRoutingDefaultAction::Exit(_),
                    Some(NodeRoutingTargetSnapshot::Network { .. }) | None,
                ) => violations.push(format!(
                    "routing_summary_exit_target_invalid:{}",
                    summary.network_name
                )),
            }
        }

        for network in &self.networks {
            if !configured.contains(network.name.as_str()) {
                violations.push(format!("missing_network_configuration:{}", network.name));
            }

            let expected_peers = self
                .peers
                .iter()
                .filter(|peer| peer.network_name == network.name)
                .count();
            if network.peer_count != expected_peers {
                violations.push(format!(
                    "peer_count_mismatch:{}:expected={expected_peers}:actual={}",
                    network.name, network.peer_count
                ));
            }
            if network.status == NodeNetworkStatus::Offline && expected_peers > 0 {
                violations.push(format!("offline_network_has_peers:{}", network.name));
            }
        }

        for peer in &self.peers {
            match networks.get(peer.network_name.as_str()) {
                None => violations.push(format!("peer_for_unknown_network:{}", peer.network_name)),
                Some(network) if network.status == NodeNetworkStatus::Offline => {
                    violations.push(format!("peer_for_offline_network:{}", peer.network_name));
                }
                Some(_) => {}
            }
        }

        let product_interfaces = self
            .interfaces
            .iter()
            .filter(|interface| interface.ownership == NodeInterfaceOwnership::Product)
            .map(|interface| interface.name.as_str())
            .collect::<HashSet<_>>();
        for interface in self
            .interfaces
            .iter()
            .filter(|interface| interface.ownership == NodeInterfaceOwnership::Product)
        {
            if interface.kind != NodeInterfaceKind::Tun {
                violations.push(format!("product_interface_not_tun:{}", interface.name));
            }
            let has_live_network = self.networks.iter().any(|network| {
                network.status == NodeNetworkStatus::Online && network.tun_name == interface.name
            });
            if !has_live_network {
                violations.push(format!(
                    "product_interface_without_live_network:{}",
                    interface.name
                ));
            }
        }
        for network in self
            .networks
            .iter()
            .filter(|network| network.status == NodeNetworkStatus::Online)
        {
            if !product_interfaces.contains(network.tun_name.as_str()) {
                violations.push(format!(
                    "online_network_without_product_interface:{}",
                    network.name
                ));
            }
        }

        violations
    }
}

/// Project the single topology model from authoritative roster data.
///
/// Inputs are already redacted projections: membership records (which networks
/// this node joined, with its role), cached member directories (the roster the
/// Coordinator returned last time) and live peer sessions (the only source of
/// link state). Nothing here invents a member or a connection: a missing roster
/// yields a boundary with just this node, and a link is emitted only where a
/// peer session actually exists.
fn project_topology(
    snapshot: &NodeSnapshot,
    directories: &BTreeMap<NetworkId, NetworkMemberDirectory>,
    now_ms: u64,
) -> Option<TopologySnapshot> {
    let viewer = NodeId::parse(snapshot.identity.as_ref()?.node_id.clone()).ok()?;
    let mut networks: Vec<TopologyNetworkInput> = Vec::new();
    let mut network_ids_by_name: BTreeMap<String, NetworkId> = BTreeMap::new();
    let relay_providers_by_name: BTreeMap<&str, &NodeId> = snapshot
        .networks
        .iter()
        .filter_map(|network| {
            network
                .relay_provider_node_id
                .as_ref()
                .map(|provider| (network.name.as_str(), provider))
        })
        .collect();
    let local_exit_enabled = snapshot.local_exit.owner_exit_enabled;
    let active_capabilities_for_member = |network_name: &str,
                                          network_id: &NetworkId,
                                          node_id: &NodeId,
                                          reported_capabilities: Option<&[CapabilityKind]>,
                                          exit_available: bool|
     -> Vec<CapabilityKind> {
        let mut caps = std::collections::BTreeSet::new();
        if let Some(reported) = reported_capabilities {
            caps.extend(reported.iter().copied());
        }
        let is_self = node_id == &viewer;
        let network = snapshot
            .networks
            .iter()
            .find(|entry| entry.name == network_name);
        let embedded = snapshot
            .embedded_services
            .iter()
            .find(|service| service.network_name == network_name);

        if (is_self
            && embedded.is_some_and(|service| service.status == NodeEmbeddedServiceStatus::Running))
            || embedded
                .and_then(|service| service.coordinator_candidates.as_ref())
                .is_some_and(|status| status.current_leader.as_ref() == Some(node_id))
        {
            caps.insert(CapabilityKind::Coordinator);
        }

        if (is_self
            && (embedded
                .is_some_and(|service| service.relay_status == NodeEmbeddedServiceStatus::Running)
                || network.is_some_and(|entry| entry.roles.contains(&NodeNetworkRole::Relay))))
            || relay_providers_by_name.get(network_name) == Some(&node_id)
        {
            caps.insert(CapabilityKind::Relay);
        }

        if exit_available
            || (is_self
                && (local_exit_enabled
                    || network
                        .is_some_and(|entry| entry.roles.contains(&NodeNetworkRole::ExitNode))))
        {
            caps.insert(CapabilityKind::Exit);
        }

        if is_self
            && snapshot.file_capability.network_id.as_ref() == Some(network_id)
            && snapshot.file_capability.state == CapabilityState::Enabled
        {
            caps.insert(CapabilityKind::File);
        }

        caps.into_iter().collect()
    };

    for membership in &snapshot.memberships {
        if !membership.state.can_access_network_resources() {
            continue;
        }
        let Ok(network_id) = NetworkId::parse(membership.network_id.clone()) else {
            continue;
        };
        network_ids_by_name.insert(membership.network_name.clone(), network_id.clone());
        let mut input =
            TopologyNetworkInput::new(network_id.clone(), membership.network_name.clone());
        match directories.get(&network_id) {
            Some(directory) => {
                for member in &directory.members {
                    let exit_available = member.exit_availability.state
                        == fuckipv6_common::domain::ExitAvailabilityState::Available;
                    let provided = active_capabilities_for_member(
                        &membership.network_name,
                        &network_id,
                        &member.node_id,
                        member.capabilities.as_deref(),
                        exit_available,
                    );
                    let mut entry = TopologyMemberInput::new(member.node_id.clone(), member.role)
                        .with_status(member.status)
                        .with_presence(member.presence.clone())
                        .with_capabilities(provided);
                    if let Some(display_name) = &member.display_name {
                        entry = entry.with_display_name(display_name.clone());
                    }
                    let member_avatar = member.avatar.as_ref().or_else(|| {
                        (member.node_id == viewer)
                            .then(|| snapshot.identity.as_ref().and_then(|id| id.avatar.as_ref()))
                            .flatten()
                    });
                    if let Some(avatar) = member_avatar {
                        entry = entry.with_avatar(avatar.clone());
                    }
                    input = input.with_member(entry);
                }
            }
            None => {
                // The roster is not cached yet. Only this node's own membership
                // is projected so the boundary stays explainable while the UI
                // shows the roster as unavailable.
                let network = snapshot
                    .networks
                    .iter()
                    .find(|network| network.name == membership.network_name);
                let (status, presence) =
                    local_membership_projection(network.map(|n| n.status), now_ms);
                let member =
                    NodeId::parse(membership.node_id.clone()).unwrap_or_else(|_| viewer.clone());
                let provided = active_capabilities_for_member(
                    &membership.network_name,
                    &network_id,
                    &member,
                    None,
                    false,
                );
                let mut entry = TopologyMemberInput::new(member.clone(), membership.role)
                    .with_status(status)
                    .with_presence(presence)
                    .with_capabilities(provided);
                if member == viewer {
                    if let Some(avatar) = snapshot.identity.as_ref().and_then(|id| id.avatar.as_ref())
                    {
                        entry = entry.with_avatar(avatar.clone());
                    }
                }
                input = input.with_member(entry);
            }
        }
        networks.push(input);
    }

    let mut links = Vec::new();
    for peer in &snapshot.peers {
        let Some(network_id) = network_ids_by_name.get(peer.network_name.as_str()) else {
            continue;
        };
        // Peer ids are the key-derived node id without its `node_` prefix.
        let Ok(peer_id) = NodeId::parse(format!("node_{}", peer.peer_id)) else {
            continue;
        };
        if peer_id == viewer {
            continue;
        }
        let path = match peer.last_tx_path {
            Some(crate::stats::PeerTrafficPath::Relay) => Some(TopologyPath::Relay),
            Some(crate::stats::PeerTrafficPath::Direct) => Some(TopologyPath::Direct),
            None => peer.p2p_active.then_some(TopologyPath::Direct),
        };
        let mut observation = TopologyLinkObservation::new(
            viewer.clone(),
            peer_id,
            network_id.clone(),
            now_ms,
            peer.online && (peer.p2p_active || path == Some(TopologyPath::Relay)),
        );
        match path {
            Some(TopologyPath::Relay) => {
                observation = observation.with_path(TopologyPath::Relay);
                if let Some(provider) = relay_providers_by_name
                    .get(peer.network_name.as_str())
                    .copied()
                    .filter(|provider| *provider != &viewer)
                {
                    observation = observation.with_relay(provider.clone());
                }
            }
            Some(TopologyPath::Direct) => {
                observation = observation.with_path(TopologyPath::Direct);
            }
            None => {}
        }
        links.push(observation);
    }

    let visible = networks
        .iter()
        .map(|network| network.network_id.clone())
        .collect::<Vec<_>>();
    let mut builder = TopologyBuilder::new(
        TopologyViewer::new(viewer, visible),
        snapshot.revision,
        now_ms,
    );
    for network in networks {
        builder = builder.add_network(network);
    }
    for link in links {
        builder = builder.observe_link(link);
    }
    builder.build().ok()
}

fn same_exit_evaluation(
    left: &NodeExitSelectionSnapshot,
    right: &NodeExitSelectionSnapshot,
) -> bool {
    left.network_id == right.network_id
        && left.policy_revision == right.policy_revision
        && left.policy == right.policy
        && left.resolution == right.resolution
        && left.directory_generated_at_unix_ms == right.directory_generated_at_unix_ms
        && left.directory_received_at_unix_ms == right.directory_received_at_unix_ms
        && left.reason_code == right.reason_code
}

/// Local fallback when no roster is cached: translate this node's own data-plane
/// status into the shared member vocabulary instead of guessing about peers.
fn local_membership_projection(
    status: Option<NodeNetworkStatus>,
    now_ms: u64,
) -> (NetworkMemberStatus, NetworkMemberPresence) {
    match status {
        Some(NodeNetworkStatus::Online) => (
            NetworkMemberStatus::Active,
            NetworkMemberPresence::live(now_ms),
        ),
        Some(NodeNetworkStatus::Degraded) => (
            NetworkMemberStatus::Degraded,
            NetworkMemberPresence::live(now_ms),
        ),
        Some(NodeNetworkStatus::Offline) => (
            NetworkMemberStatus::Approved,
            NetworkMemberPresence::disconnected(now_ms),
        ),
        Some(NodeNetworkStatus::Failed) => (
            NetworkMemberStatus::Degraded,
            NetworkMemberPresence::disconnected(now_ms),
        ),
        Some(NodeNetworkStatus::Connecting) | Some(NodeNetworkStatus::Stopping) | None => (
            NetworkMemberStatus::Approved,
            NetworkMemberPresence::unknown(),
        ),
    }
}

fn collect_duplicate_values<T>(
    values: impl IntoIterator<Item = T>,
    prefix: &str,
    violations: &mut Vec<String>,
) where
    T: Copy + std::hash::Hash + Eq + std::fmt::Display,
{
    let mut seen = HashSet::new();
    for value in values {
        if !seen.insert(value) {
            violations.push(format!("{prefix}:{value}"));
        }
    }
}

/// Whether the adapter can currently reach the node control plane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeControlHealth {
    #[default]
    Unknown,
    Available,
    Unavailable,
}

/// The one status a user should see, independent of how many subsystem states
/// contribute to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodePrimaryStatus {
    Uninitialized,
    Stopped,
    Starting,
    Stopping,
    Running,
    Degraded,
    Failed,
    ControlUnavailable,
}

impl NodePrimaryStatus {
    pub const ALL: [Self; 8] = [
        Self::Uninitialized,
        Self::Stopped,
        Self::Starting,
        Self::Stopping,
        Self::Running,
        Self::Degraded,
        Self::Failed,
        Self::ControlUnavailable,
    ];

    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Uninitialized => "status.primary.uninitialized",
            Self::Stopped => "status.primary.stopped",
            Self::Starting => "status.primary.starting",
            Self::Stopping => "status.primary.stopping",
            Self::Running => "status.primary.running",
            Self::Degraded => "status.primary.degraded",
            Self::Failed => "status.primary.failed",
            Self::ControlUnavailable => "status.primary.control_unavailable",
        }
    }

    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Uninitialized => "未初始化",
            Self::Stopped => "已停止",
            Self::Starting => "正在启动",
            Self::Stopping => "正在停止",
            Self::Running => "运行正常",
            Self::Degraded => "运行降级",
            Self::Failed => "节点故障",
            Self::ControlUnavailable => "控制服务异常",
        }
    }

    pub const fn detail_key(self) -> &'static str {
        match self {
            Self::Uninitialized => "status.primary.uninitialized.detail",
            Self::Stopped => "status.primary.stopped.detail",
            Self::Starting => "status.primary.starting.detail",
            Self::Stopping => "status.primary.stopping.detail",
            Self::Running => "status.primary.running.detail",
            Self::Degraded => "status.primary.degraded.detail",
            Self::Failed => "status.primary.failed.detail",
            Self::ControlUnavailable => "status.primary.control_unavailable.detail",
        }
    }

    pub const fn detail_zh(self) -> &'static str {
        match self {
            Self::Uninitialized => "完成节点初始化后创建或加入网络。",
            Self::Stopped => "启动节点以恢复网络连接。",
            Self::Starting => "正在启动节点，请稍候。",
            Self::Stopping => "正在停止节点，请稍候。",
            Self::Running => "节点和已配置网络运行正常。",
            Self::Degraded => "检查最近问题并重试受影响网络。",
            Self::Failed => "打开诊断并重启节点。",
            Self::ControlUnavailable => "节点控制服务暂时不可达；数据面不会被自动停止，正在重连。",
        }
    }
}

/// Owner intent and observed lifecycle of the local Exit data plane.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct LocalExitCapabilitySnapshot {
    #[serde(default)]
    pub owner_exit_enabled: bool,
    #[serde(default)]
    pub stage: LocalExitCapabilityStage,
    #[serde(default)]
    pub healthy: bool,
    #[serde(default)]
    pub network_allowed: bool,
    #[serde(default)]
    pub active_clients: u32,
    #[serde(default)]
    pub total_clients: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<NodeProblem>,
    #[serde(default)]
    pub last_transition_at_unix_ms: u64,
}

impl Default for LocalExitCapabilitySnapshot {
    fn default() -> Self {
        Self {
            owner_exit_enabled: false,
            stage: LocalExitCapabilityStage::Disabled,
            healthy: false,
            network_allowed: false,
            active_clients: 0,
            total_clients: 0,
            problem: None,
            last_transition_at_unix_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalExitCapabilityStage {
    #[default]
    Disabled,
    WaitingForNetworkAuthorization,
    Listening,
    HealthChecking,
    Enabled,
    Draining,
    Cleaning,
    Failed,
}

/// Stable projection of the fixed first-version capability set. Unknown
/// entries fail closed and unsupported capabilities remain visible so the UI
/// can explain why an action is unavailable.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeCapabilityRegistrySnapshot {
    pub capabilities: Vec<NodeCapabilitySnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeCapabilitySnapshot {
    pub kind: CapabilityKind,
    pub state: CapabilityState,
}

/// Path-free File capability state safe for snapshots, events and UI manifests.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeFileCapabilitySnapshot {
    pub state: CapabilityState,
    /// The network this owner-local share is bound to. This is safe to expose
    /// to authorized snapshot viewers and lets the UI place File state on the
    /// matching network instead of inventing a global File page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<NetworkId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_error: Option<String>,
    #[serde(default)]
    pub active_transfers: u32,
}

impl Default for NodeFileCapabilitySnapshot {
    fn default() -> Self {
        Self {
            state: CapabilityState::Disabled,
            network_id: None,
            access_epoch: None,
            share_revision: None,
            available_bytes: None,
            root_error: None,
            active_transfers: 0,
        }
    }
}

impl NodeCapabilityRegistrySnapshot {
    pub fn state(&self, kind: CapabilityKind) -> CapabilityState {
        self.capabilities
            .iter()
            .find(|capability| capability.kind == kind)
            .map_or(CapabilityState::Unknown, |capability| capability.state)
    }

    fn from_snapshot(snapshot: &NodeSnapshot) -> Self {
        let coordinator_state = embedded_coordinator_capability_state(&snapshot.embedded_services);
        let relay_state = embedded_relay_capability_state(&snapshot.embedded_services);
        let exit_state = exit_node_capability_state(snapshot);
        Self {
            capabilities: vec![
                NodeCapabilitySnapshot {
                    kind: CapabilityKind::Coordinator,
                    state: coordinator_state,
                },
                NodeCapabilitySnapshot {
                    kind: CapabilityKind::Relay,
                    state: relay_state,
                },
                NodeCapabilitySnapshot {
                    kind: CapabilityKind::Exit,
                    state: exit_state,
                },
                NodeCapabilitySnapshot {
                    kind: CapabilityKind::File,
                    state: snapshot.file_capability.state,
                },
            ],
        }
    }
}

impl Default for NodeCapabilityRegistrySnapshot {
    fn default() -> Self {
        Self {
            capabilities: CapabilityKind::ALL
                .into_iter()
                .map(|kind| NodeCapabilitySnapshot {
                    kind,
                    state: CapabilityState::Unknown,
                })
                .collect(),
        }
    }
}

fn embedded_coordinator_capability_state(
    services: &[NodeEmbeddedServiceSnapshot],
) -> CapabilityState {
    if services
        .iter()
        .any(|service| service.status == NodeEmbeddedServiceStatus::Running)
    {
        CapabilityState::Enabled
    } else if services.iter().any(|service| {
        matches!(
            service.status,
            NodeEmbeddedServiceStatus::Starting | NodeEmbeddedServiceStatus::Stopping
        )
    }) {
        CapabilityState::Starting
    } else if services
        .iter()
        .any(|service| service.status == NodeEmbeddedServiceStatus::Failed)
    {
        CapabilityState::Degraded
    } else {
        CapabilityState::Disabled
    }
}

fn embedded_relay_capability_state(services: &[NodeEmbeddedServiceSnapshot]) -> CapabilityState {
    if services.iter().any(|service| {
        matches!(
            service.relay_status,
            NodeEmbeddedServiceStatus::Starting | NodeEmbeddedServiceStatus::Stopping
        )
    }) {
        return CapabilityState::Starting;
    }
    if services
        .iter()
        .any(|service| service.relay_status == NodeEmbeddedServiceStatus::Failed)
    {
        return CapabilityState::Unavailable;
    }
    let relay_services = services
        .iter()
        .filter(|service| {
            service.relay_status != NodeEmbeddedServiceStatus::Stopped
                || service.relay_health.is_some()
        })
        .collect::<Vec<_>>();
    if relay_services.is_empty() {
        return CapabilityState::Disabled;
    }
    let available = relay_services.iter().any(|service| {
        !service
            .relay_health
            .as_ref()
            .is_some_and(|health| health.status == RelayHealthStatus::Unavailable)
    });
    let unavailable = relay_services.iter().any(|service| {
        service
            .relay_health
            .as_ref()
            .is_some_and(|health| health.status == RelayHealthStatus::Unavailable)
    });
    if unavailable && !available {
        return CapabilityState::Unavailable;
    }
    if unavailable {
        return CapabilityState::Degraded;
    }
    if relay_services.iter().any(|service| {
        service.relay_health.as_ref().is_some_and(|health| {
            matches!(
                health.status,
                RelayHealthStatus::Degraded | RelayHealthStatus::QuotaExhausted
            )
        })
    }) {
        return CapabilityState::Degraded;
    }
    if relay_services.iter().any(|service| {
        service.relay_health.is_none()
            || service
                .relay_health
                .as_ref()
                .is_some_and(|health| health.status == RelayHealthStatus::Unknown)
    }) {
        return CapabilityState::Unknown;
    }
    CapabilityState::Enabled
}

fn exit_node_capability_state(snapshot: &NodeSnapshot) -> CapabilityState {
    if !snapshot.exit_node_capabilities.supported {
        return CapabilityState::Unsupported;
    }
    let local_exit = &snapshot.local_exit;
    if local_exit.problem.is_some() || matches!(local_exit.stage, LocalExitCapabilityStage::Failed)
    {
        return CapabilityState::Degraded;
    }
    // Disabling the owner intent is immediate, but the data plane may still be
    // draining established flows. Keep that transitional state observable as
    // Starting until the runtime confirms that cleanup has completed.
    if matches!(
        local_exit.stage,
        LocalExitCapabilityStage::Draining | LocalExitCapabilityStage::Cleaning
    ) {
        return CapabilityState::Starting;
    }
    if !local_exit.owner_exit_enabled {
        return CapabilityState::Disabled;
    }
    match local_exit.stage {
        LocalExitCapabilityStage::Enabled if local_exit.healthy => CapabilityState::Enabled,
        LocalExitCapabilityStage::Listening
        | LocalExitCapabilityStage::HealthChecking
        | LocalExitCapabilityStage::Draining
        | LocalExitCapabilityStage::Cleaning => CapabilityState::Starting,
        LocalExitCapabilityStage::Disabled
        | LocalExitCapabilityStage::WaitingForNetworkAuthorization
        | LocalExitCapabilityStage::Failed => CapabilityState::Disabled,
        LocalExitCapabilityStage::Enabled => CapabilityState::Degraded,
    }
}

fn unix_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

fn collect_duplicate_names<'a>(
    names: impl Iterator<Item = &'a str>,
    code: &str,
    violations: &mut Vec<String>,
) {
    let mut seen = HashSet::new();
    for name in names {
        if !seen.insert(name) {
            violations.push(format!("{code}:{name}"));
        }
    }
}

/// Effective, non-secret network configuration exposed to every UI adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeConfigurationSnapshot {
    pub networks: Vec<NodeNetworkConfigSnapshot>,
}

/// One network's authoritative traffic-policy state as last applied by the
/// node runtime. Editable configuration remains in `NodeConfigurationSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeRoutingSummarySnapshot {
    pub network_name: String,
    pub default_action: NodeRoutingDefaultAction,
    pub effective_target: Option<NodeRoutingTargetSnapshot>,
    pub enabled_rule_count: usize,
    pub last_applied_revision: Option<u64>,
    pub last_applied_at_unix_ms: Option<u64>,
    pub status: NodeRoutingSummaryStatus,
    pub problem: Option<NodeProblem>,
}

/// The default action currently applied to traffic that does not match a
/// network-specific rule.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum NodeRoutingDefaultAction {
    Direct,
    Network,
    Exit(String),
    Reject,
}

/// Concrete traffic path behind a network or Exit default action.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum NodeRoutingTargetSnapshot {
    Network { network_name: String },
    Exit { node_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRoutingSummaryStatus {
    /// Runtime accepted the policy and the matching snapshot was published.
    Current,
    /// The last successful application predates the current stopped/runtime
    /// state and must not be treated as active.
    Stale,
    /// Policy validation rejected the configuration before mutation.
    Invalid,
    /// The runtime or snapshot publication failed after an application attempt.
    ApplyFailed,
}

/// One network's effective configuration after loading startup overrides.
///
/// Filesystem paths and other host-local details are deliberately omitted. The
/// boolean fields only state whether optional host-local settings are present.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeNetworkConfigSnapshot {
    pub network_name: String,
    pub coordinator_url: String,
    pub virtual_mode: Option<fuckipv6_common::NetworkMode>,
    pub preferred_ipv4: Option<Ipv4Addr>,
    pub preferred_ipv6: Option<Ipv6Addr>,
    pub virtual_network: Option<String>,
    pub tun_name: String,
    pub mtu: u16,
    pub p2p_listen_port: u16,
    pub p2p_connect_timeout_secs: u64,
    pub p2p_heartbeat_interval_secs: u64,
    pub routing_mode: NodeRoutingMode,
    pub exit_node: Option<String>,
    pub direct_cidrs: Vec<String>,
    pub proxy_cidrs: Vec<String>,
    pub exit_node_enabled: bool,
    pub exit_node_allowed_clients: Vec<String>,
    pub exit_node_allow_lan_access: bool,
    pub exit_node_region: Option<String>,
    pub acl_enabled: bool,
    pub acl_default_action: fuckipv6_common::AclAction,
    pub acl_rule_count: usize,
    pub log_level: String,
    pub log_file_configured: bool,
    pub identity_configured: bool,
}

/// Non-secret runtime state for one network's embedded signaling and relay
/// services. Invitation tickets, identity material, and host-local paths are
/// deliberately excluded from this shared UI contract.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeEmbeddedServiceSnapshot {
    pub network_name: String,
    /// Coordinator/signaling runtime status.
    pub status: NodeEmbeddedServiceStatus,
    pub signaling_addr: Option<SocketAddr>,
    /// Public endpoint used to construct invitations. The privacy projection
    /// exposes it only to the local owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_coordinator_url: Option<String>,
    /// Relay is an independently owned capability; it can be stopped while the
    /// embedded Coordinator keeps running.
    #[serde(default)]
    pub relay_status: NodeEmbeddedServiceStatus,
    pub relay_addr: Option<SocketAddr>,
    /// Authoritative Relay health from the node runtime. Missing means no
    /// health evidence is available; adapters must not infer health from the
    /// listener address or lifecycle status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_health: Option<RelayHealthSnapshot>,
    /// Owner-visible, bounded explanation of the current Relay authorization
    /// decision. It excludes matching rules, grants and transport metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_authorization: Option<RelayAuthorizationAuditSnapshot>,
    /// Owner-visible, bounded Relay governance observations. This remains
    /// absent for older snapshots, disabled Relays and non-owner projections;
    /// adapters must not infer an empty ledger from a missing field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_governance: Option<RelayGovernanceAuditSnapshot>,
    /// Administrator-signed candidate group, verified declarations and the
    /// currently authoritative leader/term projection. Missing means the
    /// runtime has not supplied candidate status yet; it is never inferred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_candidates: Option<CoordinatorCandidateStatus>,
}

impl NodeEmbeddedServiceSnapshot {
    pub(crate) fn running_from_embedded(
        service: &crate::symmetric::EmbeddedServiceSnapshot,
    ) -> Self {
        let relay_status = match service.relay_health.as_ref().map(|health| health.lifecycle) {
            Some(RelayLifecycleState::Running) => NodeEmbeddedServiceStatus::Running,
            Some(RelayLifecycleState::Starting) => NodeEmbeddedServiceStatus::Starting,
            Some(RelayLifecycleState::Stopping) => NodeEmbeddedServiceStatus::Stopping,
            Some(RelayLifecycleState::Failed | RelayLifecycleState::Unsupported) => {
                NodeEmbeddedServiceStatus::Failed
            }
            Some(RelayLifecycleState::Stopped) => {
                if service.relay_addr.is_some() {
                    NodeEmbeddedServiceStatus::Failed
                } else {
                    NodeEmbeddedServiceStatus::Stopped
                }
            }
            None => {
                if service.relay_addr.is_some() {
                    NodeEmbeddedServiceStatus::Running
                } else {
                    NodeEmbeddedServiceStatus::Stopped
                }
            }
        };
        Self {
            network_name: service.network_name.clone(),
            status: NodeEmbeddedServiceStatus::Running,
            signaling_addr: Some(service.signaling_addr),
            public_coordinator_url: service.public_coordinator_url.clone(),
            relay_status,
            relay_addr: service.relay_addr,
            relay_health: service.relay_health.clone(),
            relay_authorization: service.relay_authorization.clone(),
            relay_governance: service.relay_governance.clone(),
            coordinator_candidates: service.coordinator_candidates.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeEmbeddedServiceStatus {
    Starting,
    Running,
    Stopping,
    #[default]
    Stopped,
    Failed,
}

/// Control-plane authorization posture shared with UI adapters.
///
/// `TrustedControlPlane` means the runtime accepts every connected adapter as
/// fully privileged. It does not mean per-user or remote authentication exists.
#[derive(Debug, Clone, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodePermissionSnapshot {
    pub access_model: NodeAccessModel,
    pub permissions: Vec<NodePermission>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeAccessModel {
    #[default]
    TrustedControlPlane,
}

/// Stable capability classes used by both the permission snapshot and UI actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodePermission {
    ViewState,
    ManageNetworks,
    ChangeRouting,
    ManageRoles,
    ProbePeers,
    StopNode,
    ViewLogs,
}

impl NodePermission {
    pub const ALL: [Self; 7] = [
        Self::ViewState,
        Self::ManageNetworks,
        Self::ChangeRouting,
        Self::ManageRoles,
        Self::ProbePeers,
        Self::StopNode,
        Self::ViewLogs,
    ];
}

/// Trusted authorization documents carried with the authoritative node state.
/// `local_policy` is authored by the node owner; each network ACL is authored by
/// that network's governance. Duplicate network ACLs are never resolved by
/// ordering and cause command authorization to fail closed.
#[derive(Debug, Clone, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeAccessControlSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_policy: Option<NodeLocalAccessPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_acls: Vec<NetworkAcl>,
    /// Versioned network-authored field disclosure documents. Like ACLs,
    /// these are trusted control-plane data and never come from command JSON.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_privacy_policies: Vec<FieldPrivacyPolicy>,
}

impl NodeAccessControlSnapshot {
    pub fn is_empty(&self) -> bool {
        self.local_policy.is_none()
            && self.network_acls.is_empty()
            && self.field_privacy_policies.is_empty()
    }

    /// Resolve exactly one ACL for a network. Ambiguous duplicates and
    /// cross-network documents return an error so callers deny rather than
    /// choosing a potentially stale or unrelated policy.
    pub fn network_acl_for(&self, network_id: &NetworkId) -> Result<Option<&NetworkAcl>, ()> {
        let mut matching = self
            .network_acls
            .iter()
            .filter(|acl| &acl.network_id == network_id);
        let first = matching.next();
        if matching.next().is_some() {
            return Err(());
        }
        if let Some(acl) = first {
            if acl.network_id != *network_id {
                return Err(());
            }
        }
        Ok(first)
    }
}

/// Public node identity metadata. Secret key material must never enter this DTO.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeIdentitySnapshot {
    pub node_id: String,
    pub display_name: Option<String>,
    /// Preset avatar token chosen by the node owner. Optional so snapshots
    /// from older nodes decode unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    pub public_key_fingerprint: String,
    /// Unix timestamp when the current identity key was created. This remains
    /// optional so snapshots produced by older nodes can still be decoded.
    pub created_at_unix_ms: Option<u64>,
}

/// Public, owner-editable network metadata rendered by every UI adapter.
///
/// This is deliberately a separate projection from `NetworkRecord`: secrets,
/// members, addresses, topology, activity and invitations are not fields and
/// therefore cannot be serialized by accident.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeNetworkMembershipSnapshot {
    pub network_name: String,
    pub network_id: String,
    pub node_id: String,
    /// Readable name of this membership's node, resolved from the cached member
    /// roster. Optional so snapshots from older nodes still decode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub state: MembershipState,
    pub role: MembershipRole,
    pub local_policy_revision: u64,
    pub network_policy_revision: Option<u64>,
    pub privacy_policy_revision: Option<u64>,
    pub member_limit: Option<u32>,
    pub exit_contribution: Option<ExitContributionObligation>,
    pub exit_contribution_scope: Option<ExitContributionScope>,
    pub exit_contribution_mode: Option<ExitContributionMode>,
    pub terms_hash: Option<String>,
    /// Signed terms most recently observed from discovery. When these differ
    /// from `terms_hash`, members see a policy-change notice; the separate
    /// boolean distinguishes notice-only metadata changes from Exit disclosure
    /// or privacy changes that require explicit acknowledgement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_terms: Option<MembershipTerms>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_terms_hash: Option<String>,
    #[serde(default)]
    pub policy_confirmation_required: bool,
    pub acknowledged_at_unix_ms: Option<u64>,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub suspension_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeNetworkProfileSnapshot {
    pub network_id: String,
    pub name: String,
    pub purpose: String,
    pub icon: String,
    pub language: String,
    pub region: String,
    pub tags: Vec<String>,
    pub capability_declarations: Vec<CapabilityKind>,
    pub visibility: NetworkVisibility,
    pub join_mode: NetworkJoinMode,
    pub exit_contribution: ExitContributionObligation,
    pub exit_contribution_scope: ExitContributionScope,
    pub exit_contribution_mode: ExitContributionMode,
    pub revision: u64,
    pub policy_revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_profile: Option<NodeSignedNetworkProfileSnapshot>,
}

/// One network's administrator-owned Exit selection policy plus the exact
/// deny-first resolution produced by the trusted runtime. Older snapshots omit
/// this field and therefore must not infer an authorized Exit.
#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct NodeExitSelectionSnapshot {
    pub network_id: NetworkId,
    pub policy_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<ExitSelectionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<ExitSelectionResolution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_generated_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_received_at_unix_ms: Option<u64>,
    pub evaluated_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeSignedNetworkProfileSnapshot {
    pub schema_version: u16,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

/// One local network and the roles this node currently performs in it.
#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct NodeNetworkSnapshot {
    pub name: String,
    pub tun_name: String,
    pub status: NodeNetworkStatus,
    pub assigned_ipv6: Option<Ipv6Addr>,
    pub assigned_ipv4: Option<Ipv4Addr>,
    pub p2p_listen_addr: Option<SocketAddr>,
    pub uptime_secs: u64,
    pub roles: Vec<NodeNetworkRole>,
    pub peer_count: usize,
    pub traffic: NodeTrafficSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<NodeNetworkDeviceCounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_disconnected_at_unix_ms: Option<u64>,
    /// NAT behaviour observed for this network's P2P transport at startup.
    /// This is how the node reaches the public internet, not a peer property.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<NodeNatSnapshot>,
    /// Local transport endpoints advertised to the coordinator for P2P
    /// connections: LAN/global source addresses plus STUN-mapped addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub p2p_endpoints: Vec<SocketAddr>,
    /// Node currently relaying this network's traffic, when relay is in use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_provider_node_id: Option<NodeId>,
}

/// NAT behaviour of the local P2P transport, in stable wire form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeNatType {
    /// No NAT or firewall in front of the transport.
    Open,
    /// Full cone NAT: any external host can reach the mapped endpoint.
    FullCone,
    /// Restricted cone NAT: only hosts already contacted may send inbound.
    Restricted,
    /// Port restricted cone NAT: host and port must both have been contacted.
    PortRestricted,
    /// Symmetric NAT: the mapping changes per destination.
    Symmetric,
    /// Detection disabled, failed, or inconclusive.
    Unknown,
}

impl NodeNatType {
    pub fn from_nat_type(nat_type: fuckipv6_common::NatType) -> Self {
        match nat_type {
            fuckipv6_common::NatType::Open => Self::Open,
            fuckipv6_common::NatType::FullCone => Self::FullCone,
            fuckipv6_common::NatType::Restricted => Self::Restricted,
            fuckipv6_common::NatType::PortRestricted => Self::PortRestricted,
            fuckipv6_common::NatType::Symmetric => Self::Symmetric,
            fuckipv6_common::NatType::Unknown => Self::Unknown,
        }
    }
}

/// NAT detection result captured when the network transport was established.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeNatSnapshot {
    pub nat_type: NodeNatType,
    /// Public endpoints a STUN server observed for the transport socket.
    pub mapped_addresses: Vec<SocketAddr>,
    /// Whether inbound packets from a different address still pass (cone vs symmetric filtering).
    pub filtering_allows_changed_addr: bool,
    pub detected_at_unix_ms: u64,
    /// NAT behaviour of the IPv4 path, when the transport uses IPv4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<NodeNatFamilySnapshot>,
    /// NAT behaviour of the IPv6 path, when the transport uses IPv6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<NodeNatFamilySnapshot>,
}

/// NAT behaviour of one address family.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeNatFamilySnapshot {
    pub nat_type: NodeNatType,
    /// Public endpoints observed on this family's path.
    pub mapped_addresses: Vec<SocketAddr>,
}

impl NodeNatSnapshot {
    pub fn from_report(report: &crate::p2p::punching::NatDetectionReport) -> Self {
        Self {
            nat_type: NodeNatType::from_nat_type(report.nat_type),
            mapped_addresses: report.mapped_addresses.clone(),
            filtering_allows_changed_addr: report.filtering_allows_changed_addr,
            detected_at_unix_ms: unix_time_ms(),
            ipv4: report.ipv4.as_ref().map(NodeNatFamilySnapshot::from_report),
            ipv6: report.ipv6.as_ref().map(NodeNatFamilySnapshot::from_report),
        }
    }
}

impl NodeNatFamilySnapshot {
    pub fn from_report(report: &crate::p2p::punching::NatFamilyReport) -> Self {
        Self {
            nat_type: NodeNatType::from_nat_type(report.nat_type),
            mapped_addresses: report.mapped_addresses.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeNetworkDeviceCounts {
    pub online: usize,
    pub unknown: usize,
    pub total: usize,
}

impl NodeNetworkDeviceCounts {
    fn from_directory(directory: &NetworkMemberDirectory) -> Self {
        use fuckipv6_common::domain::NetworkMemberOnlineState;
        let mut counts = Self {
            online: 0,
            unknown: 0,
            total: 0,
        };
        for member in directory
            .members
            .iter()
            .filter(|member| member.lifecycle_state.grants_network_access())
        {
            counts.total += 1;
            match member.presence.state {
                NetworkMemberOnlineState::Online => counts.online += 1,
                NetworkMemberOnlineState::Unknown => counts.unknown += 1,
                NetworkMemberOnlineState::Offline => {}
            }
        }
        counts
    }
}

/// Network roles are capabilities within a network, never product identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeNetworkRole {
    Member,
    Discovery,
    Relay,
    ExitNode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRoutingMode {
    MeshOnly,
    BypassMainland,
    GlobalProxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeNetworkStatus {
    Offline,
    Connecting,
    Online,
    Degraded,
    Stopping,
    Failed,
}

/// Project durable membership admission and live network state into the one
/// effective membership state consumed by authorization and UI adapters.
///
/// Persisted membership records intentionally remain admission records
/// (`Accepted`). A runtime that is actually online proves key readiness and
/// connectivity, while stopping or losing the runtime must immediately remove
/// resource access without rewriting the durable relationship.
pub(crate) fn effective_membership_state(
    durable: MembershipState,
    runtime: Option<NodeNetworkStatus>,
) -> MembershipState {
    match runtime {
        Some(NodeNetworkStatus::Online)
            if matches!(
                durable,
                MembershipState::Accepted
                    | MembershipState::KeyReady
                    | MembershipState::Connecting
                    | MembershipState::Active
            ) =>
        {
            MembershipState::Active
        }
        Some(NodeNetworkStatus::Degraded)
            if matches!(
                durable,
                MembershipState::Accepted
                    | MembershipState::KeyReady
                    | MembershipState::Connecting
                    | MembershipState::Active
                    | MembershipState::Degraded
            ) =>
        {
            MembershipState::Degraded
        }
        Some(NodeNetworkStatus::Connecting)
            if matches!(
                durable,
                MembershipState::Accepted | MembershipState::KeyReady | MembershipState::Connecting
            ) =>
        {
            MembershipState::Connecting
        }
        Some(NodeNetworkStatus::Stopping)
            if matches!(
                durable,
                MembershipState::Accepted
                    | MembershipState::KeyReady
                    | MembershipState::Connecting
                    | MembershipState::Active
                    | MembershipState::Degraded
            ) =>
        {
            MembershipState::Leaving
        }
        Some(NodeNetworkStatus::Offline | NodeNetworkStatus::Failed)
            if matches!(durable, MembershipState::Active | MembershipState::Degraded) =>
        {
            MembershipState::KeyReady
        }
        _ => durable,
    }
}

/// One redacted host network interface captured by the node process.
///
/// The snapshot intentionally omits hardware addresses, routes, policy rules
/// and operating-system diagnostics. UI adapters render this projection and
/// never query or mutate host networking themselves.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeInterfaceSnapshot {
    pub index: u32,
    pub name: String,
    pub kind: NodeInterfaceKind,
    pub ownership: NodeInterfaceOwnership,
    pub status: NodeInterfaceStatus,
    pub mtu: u32,
    pub addresses: Vec<NodeInterfaceAddress>,
    pub default_ipv4: bool,
    pub default_ipv6: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeInterfaceAddress {
    pub address: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeInterfaceKind {
    Loopback,
    Physical,
    Virtual,
    Tun,
    Unknown,
}

/// Product ownership is established by an exact match against the live
/// runtime's TUN name. Interface naming conventions never establish ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeInterfaceOwnership {
    System,
    Product,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeInterfaceStatus {
    Up,
    Down,
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeTrafficSnapshot {
    pub tun_rx_packets: u64,
    pub tun_rx_bytes: u64,
    pub tun_tx_packets: u64,
    pub tun_tx_bytes: u64,
    pub p2p_rx_packets: u64,
    pub p2p_rx_bytes: u64,
    pub p2p_tx_packets: u64,
    pub p2p_tx_bytes: u64,
    pub error_count: u64,
}

/// Peer state scoped to a network. The same node may appear in multiple networks.
#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct NodePeerSnapshot {
    pub peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub network_name: String,
    pub virtual_ipv6: Ipv6Addr,
    pub virtual_ipv4: Option<Ipv4Addr>,
    pub endpoints: Vec<SocketAddr>,
    pub online: bool,
    pub p2p_active: bool,
    pub p2p_healthy: bool,
    pub rtt_us: Option<u64>,
    pub loss_rate: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_probe_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_variation_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tx_path: Option<crate::stats::PeerTrafficPath>,
    pub traffic: NodeTrafficSnapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeLogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeLogEntry {
    pub unix_ms: u64,
    pub level: NodeLogLevel,
    pub target: String,
    pub message: String,
}

/// Structured field-level validation issue carried by a command error.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeValidationIssue {
    pub path: String,
    pub code: String,
    pub message: String,
}

/// Stable machine-readable error details. Human-readable messages remain in
/// `NodeProblem::message`, while these fields are safe for adapters to use for
/// field highlighting and revision conflict recovery.
#[derive(Debug, Clone, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeProblemDetails {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub validation_issues: Vec<NodeValidationIssue>,
}

/// UI- and transport-neutral error returned by every node command adapter.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NodeProblem {
    pub code: NodeProblemCode,
    pub category: NodeErrorCategory,
    pub message: String,
    pub message_key: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: Box<BTreeMap<String, String>>,
    pub network_name: Option<String>,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<Box<OperationRecovery>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Box<NodeProblemDetails>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeProblemCode {
    AuthenticationRequired,
    InvalidRequest,
    NotFound,
    Conflict,
    Unavailable,
    /// A finite host resource (memory, file descriptors, storage or firewall
    /// capacity) prevented the requested operation.
    ResourceExhausted,
    PermissionDenied,
    Cancelled,
    TimedOut,
    /// The operation is valid but unavailable on this platform or host.
    Unsupported,
    Internal,
}

/// Stable error domains shared by command results, HTTP responses and
/// WebSocket failures. UI code must branch on this category rather than parse
/// human-readable messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeErrorCategory {
    Authentication,
    Authorization,
    Validation,
    State,
    Capability,
    Dependency,
    Internal,
}

impl NodeProblemCode {
    pub const fn category(self) -> NodeErrorCategory {
        match self {
            Self::AuthenticationRequired => NodeErrorCategory::Authentication,
            Self::InvalidRequest => NodeErrorCategory::Validation,
            Self::NotFound | Self::Conflict | Self::Cancelled => NodeErrorCategory::State,
            Self::PermissionDenied => NodeErrorCategory::Authorization,
            Self::Unavailable | Self::ResourceExhausted | Self::TimedOut => {
                NodeErrorCategory::Dependency
            }
            Self::Unsupported => NodeErrorCategory::Capability,
            Self::Internal => NodeErrorCategory::Internal,
        }
    }

    pub const fn message_key(self) -> &'static str {
        match self {
            Self::AuthenticationRequired => "error.authentication_required",
            Self::InvalidRequest => "error.operation_invalid_request",
            Self::NotFound => "error.operation_not_found",
            Self::Conflict => "error.operation_conflict",
            Self::Unavailable => "error.operation_unavailable",
            Self::ResourceExhausted => "error.operation_resource_exhausted",
            Self::PermissionDenied => "error.operation_permission_denied",
            Self::Cancelled => "error.operation_cancelled",
            Self::TimedOut => "error.operation_timed_out",
            Self::Unsupported => "error.operation_unsupported",
            Self::Internal => "error.operation_internal",
        }
    }

    pub const fn recovery(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::AuthenticationRequired => Some(("reauth", "recovery.reauthenticate")),
            Self::InvalidRequest => Some(("edit_request", "recovery.fix_request")),
            Self::NotFound | Self::Conflict => Some(("refresh", "recovery.refresh_state")),
            Self::Unavailable | Self::ResourceExhausted | Self::Cancelled | Self::TimedOut => {
                Some(("retry", "recovery.retry"))
            }
            Self::PermissionDenied => Some(("request_access", "recovery.request_access")),
            Self::Unsupported => Some(("change_request", "recovery.use_supported_capability")),
            Self::Internal => Some(("inspect_diagnostics", "recovery.inspect_diagnostics")),
        }
    }
}

impl NodeProblem {
    pub fn new(code: NodeProblemCode, message: impl Into<String>) -> Self {
        let recovery = code.recovery().map(|(kind, hint_key)| {
            Box::new(OperationRecovery {
                kind: kind.into(),
                hint_key: hint_key.into(),
            })
        });
        Self {
            code,
            category: code.category(),
            message: message.into(),
            message_key: code.message_key().into(),
            params: Box::default(),
            network_name: None,
            retryable: false,
            recovery,
            details: None,
        }
    }

    /// Override the stable catalog key while keeping the problem category and
    /// code unchanged. Human-readable `message` is never used as a key.
    pub fn with_message_key(mut self, key: impl Into<String>) -> Self {
        self.message_key = key.into();
        self
    }

    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.insert(key.into(), value.into());
        self
    }

    pub fn for_network(mut self, network_name: impl Into<String>) -> Self {
        self.network_name = Some(network_name.into());
        self
    }

    pub fn retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn with_revision_conflict(mut self, expected: u64, current: u64) -> Self {
        let mut details = self.details.take().unwrap_or_default();
        details.expected_revision = Some(expected);
        details.current_revision = Some(current);
        self.details = Some(details);
        self
    }

    pub fn with_validation_issues(
        mut self,
        issues: impl IntoIterator<Item = NodeValidationIssue>,
    ) -> Self {
        let mut details = self.details.take().unwrap_or_default();
        details.validation_issues.extend(issues);
        self.details = Some(details);
        self
    }
}

/// Single shared state store. Every UI adapter subscribes to this watch channel
/// instead of maintaining a private node/network state machine.
#[derive(Clone)]
pub struct NodeStateStore {
    snapshot: Arc<RwLock<NodeSnapshot>>,
    policy_current: Arc<RwLock<PolicyCurrent>>,
    source_read_times: Arc<tokio::sync::Mutex<BTreeMap<NodeReadSource, u64>>>,
    updates: watch::Sender<NodeSnapshot>,
    events: Option<NodeEventBus>,
    /// Authoritative member rosters, keyed by network. They are cached only so
    /// the derived topology can be rebuilt without a second Coordinator round
    /// trip; `list_network_members` remains the single writer.
    directories: Arc<RwLock<BTreeMap<NetworkId, NetworkMemberDirectory>>>,
    /// Local receipt time for each roster. Coordinator generation time is not a
    /// substitute: policy enforcement needs to know how long this process has
    /// trusted the cached evidence.
    directory_received_at: Arc<RwLock<BTreeMap<NetworkId, u64>>>,
    /// Remote adapters receive an authoritative snapshot but never populate the
    /// local roster caches. Once this store has owned local directory evidence,
    /// clearing or expiring those caches must clear Exit resolutions; before
    /// then, an empty cache must not overwrite the authoritative projection.
    local_directory_evidence_seen: Arc<AtomicBool>,
}

impl NodeStateStore {
    pub fn new() -> Self {
        let mut snapshot = NodeSnapshot::default();
        snapshot.refresh_capability_states();
        let (updates, _) = watch::channel(snapshot.clone());
        Self {
            snapshot: Arc::new(RwLock::new(snapshot)),
            source_read_times: Default::default(),
            policy_current: Arc::new(RwLock::new(PolicyCurrent {
                revision: 0,
                snapshot: PolicySnapshot::default(),
            })),
            updates,
            events: None,
            directories: Arc::new(RwLock::new(BTreeMap::new())),
            directory_received_at: Arc::new(RwLock::new(BTreeMap::new())),
            local_directory_evidence_seen: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Attach the shared event bus so every state revision is also emitted as a
    /// `StateChanged` event for streaming adapters.
    pub fn with_events(events: NodeEventBus) -> Self {
        Self::with_events_identity_and_ui(events, None, None)
    }

    /// Construct the canonical store with node identity and the resolved UI
    /// mode that is actually active for this process.
    pub(crate) fn with_events_identity_and_ui(
        events: NodeEventBus,
        identity: Option<NodeIdentitySnapshot>,
        ui_mode: Option<UiModeResolution>,
    ) -> Self {
        let mut snapshot = NodeSnapshot {
            identity,
            ui_mode,
            tun_capabilities: TunCapabilities::detect(),
            ..NodeSnapshot::default()
        };
        snapshot.refresh_capability_states();
        let (updates, _) = watch::channel(snapshot.clone());
        Self {
            snapshot: Arc::new(RwLock::new(snapshot)),
            source_read_times: Default::default(),
            policy_current: Arc::new(RwLock::new(PolicyCurrent {
                revision: 0,
                snapshot: PolicySnapshot::default(),
            })),
            updates,
            events: Some(events),
            directories: Arc::new(RwLock::new(BTreeMap::new())),
            directory_received_at: Arc::new(RwLock::new(BTreeMap::new())),
            local_directory_evidence_seen: Arc::new(AtomicBool::new(false)),
        }
    }

    pub async fn policy_current(&self) -> PolicyCurrent {
        self.policy_current.read().await.clone()
    }

    pub(crate) async fn publish_policy_current(&self, current: PolicyCurrent) -> bool {
        let changed = *self.policy_current.read().await != current;
        if !changed {
            return false;
        }
        let snapshot = current.snapshot.clone();
        *self.policy_current.write().await = current;
        self.update_if_changed(|state| {
            state.access_control.local_policy = snapshot.local_policy;
            state.access_control.network_acls = snapshot.network_acls;
        })
        .await;
        true
    }

    pub async fn snapshot(&self) -> NodeSnapshot {
        // Expiration is dynamic: every snapshot read must fail closed once the
        // trusted roster evidence ages out, even if no state mutation occurred.
        let evidence = self.directory_evidence().await;
        let mut snapshot = self.snapshot.read().await.clone();
        if self.local_directory_evidence_seen.load(Ordering::Acquire) {
            let now_ms = unix_time_ms();
            snapshot.refresh_device_counts(&evidence, now_ms);
            snapshot.refresh_exit_selections(&evidence.directories, &evidence.received_at, now_ms);
        }
        fill_geoip_exit_regions(&mut snapshot);
        snapshot
    }

    /// Cache one authoritative member directory and republish the derived
    /// topology. Cached rosters are never treated as live link state: presence
    /// and connections still come from the entries the Coordinator returned or
    /// from observed peer sessions.
    pub async fn set_member_directory(&self, directory: NetworkMemberDirectory) -> bool {
        let network_id = directory.network_id.clone();
        self.local_directory_evidence_seen
            .store(true, Ordering::Release);
        {
            let mut directories = self.directories.write().await;
            if let Some(current) = directories.get(&network_id) {
                let incoming_is_older = directory.network_revision < current.network_revision
                    || (directory.network_revision == current.network_revision
                        && (directory.exit_selection_policy_revision
                            < current.exit_selection_policy_revision
                            || (directory.exit_selection_policy_revision
                                == current.exit_selection_policy_revision
                                && directory.generated_at_unix_ms < current.generated_at_unix_ms)));
                if current == &directory || incoming_is_older {
                    return false;
                }
            }
            directories.insert(network_id.clone(), directory);
        }
        self.directory_received_at
            .write()
            .await
            .insert(network_id, unix_time_ms());
        self.update(|_| {}).await;
        true
    }

    pub async fn set_exit_node_regions(
        &self,
        network_id: NetworkId,
        entries: Vec<fuckipv6_common::protocol::ExitNodeRegionEntry>,
    ) {
        let next = entries
            .into_iter()
            .map(|entry| NodeExitRegionSnapshot {
                network_id: network_id.clone(),
                node_id: entry.node_id,
                region: entry.region,
                observed_at_unix_ms: entry.observed_at_unix_ms,
            })
            .collect::<Vec<_>>();
        self.update(|snapshot| {
            let mut merged = snapshot
                .exit_node_regions
                .iter()
                .filter(|entry| entry.network_id != network_id)
                .cloned()
                .collect::<Vec<_>>();
            merged.extend(next);
            snapshot.exit_node_regions = merged;
        })
        .await;
    }

    pub async fn member_directory(&self, network_id: &NetworkId) -> Option<NetworkMemberDirectory> {
        self.directories.read().await.get(network_id).cloned()
    }

    pub async fn member_directory_received_at(&self, network_id: &NetworkId) -> Option<u64> {
        self.directory_received_at
            .read()
            .await
            .get(network_id)
            .copied()
    }

    /// Remove a roster when the control channel or membership evidence is no
    /// longer authoritative. This republishes topology immediately so stale
    /// members never remain visible as live peers.
    pub async fn clear_member_directory(&self, network_id: &NetworkId) -> bool {
        self.local_directory_evidence_seen
            .store(true, Ordering::Release);
        self.directory_received_at.write().await.remove(network_id);
        let removed = self.directories.write().await.remove(network_id).is_some();
        if removed {
            self.update(|_| {}).await;
        }
        removed
    }

    pub fn subscribe(&self) -> watch::Receiver<NodeSnapshot> {
        self.updates.subscribe()
    }

    /// Apply one atomic state transition and publish the next revision.
    pub async fn update<F>(&self, update: F) -> NodeSnapshot
    where
        F: FnOnce(&mut NodeSnapshot),
    {
        let evidence = self.directory_evidence().await;
        let now_ms = unix_time_ms();
        let mut snapshot = self.snapshot.write().await;
        let previous_networks = snapshot.networks.clone();
        update(&mut snapshot);
        snapshot.record_disconnects(&previous_networks, now_ms);
        if self.local_directory_evidence_seen.load(Ordering::Acquire) {
            snapshot.refresh_device_counts(&evidence, now_ms);
        }
        snapshot.refresh_capability_states();
        snapshot.revision = snapshot.revision.saturating_add(1);
        snapshot.refresh_topology(&evidence.directories, now_ms);
        snapshot.annotate_member_names(&evidence.directories);
        if self.local_directory_evidence_seen.load(Ordering::Acquire) {
            snapshot.refresh_exit_selections(&evidence.directories, &evidence.received_at, now_ms);
        }
        fill_geoip_exit_regions(&mut snapshot);
        let published = snapshot.clone();
        self.updates.send_replace(published.clone());
        if let Some(events) = &self.events {
            // Make the new canonical revision visible to unrelated events that
            // are published between the state write and StateChanged fan-out.
            events.advance_snapshot_revision(published.revision);
            events.publish(NodeEventKind::StateChanged {
                revision: published.revision,
            });
        }
        published
    }

    /// Apply an update only when it changes authoritative state.
    ///
    /// Periodic telemetry refreshes use this path so an unchanged runtime
    /// projection neither increments the revision nor wakes every adapter.
    pub async fn update_if_changed<F>(&self, update: F) -> Option<NodeSnapshot>
    where
        F: FnOnce(&mut NodeSnapshot),
    {
        let evidence = self.directory_evidence().await;
        let now_ms = unix_time_ms();
        let mut snapshot = self.snapshot.write().await;
        let previous = snapshot.clone();
        update(&mut snapshot);
        snapshot.record_disconnects(&previous.networks, now_ms);
        if self.local_directory_evidence_seen.load(Ordering::Acquire) {
            snapshot.refresh_device_counts(&evidence, now_ms);
        }
        // Names must be resolved before the change check so a roster that
        // arrives without any other state change still republishes the view.
        snapshot.annotate_member_names(&evidence.directories);
        if *snapshot == previous {
            return None;
        }
        snapshot.refresh_capability_states();
        snapshot.revision = snapshot.revision.saturating_add(1);
        snapshot.refresh_topology(&evidence.directories, now_ms);
        snapshot.annotate_member_names(&evidence.directories);
        if self.local_directory_evidence_seen.load(Ordering::Acquire) {
            snapshot.refresh_exit_selections(&evidence.directories, &evidence.received_at, now_ms);
        }
        fill_geoip_exit_regions(&mut snapshot);
        let published = snapshot.clone();
        self.updates.send_replace(published.clone());
        if let Some(events) = &self.events {
            events.advance_snapshot_revision(published.revision);
            events.publish(NodeEventKind::StateChanged {
                revision: published.revision,
            });
        }
        Some(published)
    }

    pub(crate) async fn record_source_read(
        &self,
        source: NodeReadSource,
        result: Result<(), &str>,
    ) {
        let mut read_times = self.source_read_times.lock().await;
        match result {
            Ok(()) => {
                read_times.insert(source, unix_time_ms());
                if self
                    .snapshot
                    .read()
                    .await
                    .source_read_failures
                    .iter()
                    .any(|entry| entry.source == source)
                {
                    self.update_if_changed(|snapshot| {
                        snapshot
                            .source_read_failures
                            .retain(|entry| entry.source != source);
                    })
                    .await;
                }
            }
            Err(error) => {
                if self
                    .snapshot
                    .read()
                    .await
                    .source_read_failures
                    .iter()
                    .any(|entry| entry.source == source)
                {
                    return;
                }
                tracing::warn!(?source, %error, "无法读取节点状态");
                let failure = NodeSourceReadFailure {
                    source,
                    last_success_at_unix_ms: read_times.get(&source).copied(),
                };
                self.update_if_changed(|snapshot| {
                    snapshot.source_read_failures.push(failure);
                    snapshot
                        .source_read_failures
                        .sort_by_key(|entry| entry.source);
                })
                .await;
            }
        }
    }

    pub async fn set_lifecycle(&self, lifecycle: NodeLifecycleSnapshot) -> NodeSnapshot {
        self.update(|snapshot| snapshot.lifecycle = lifecycle).await
    }

    /// Replace the short activity feed after a command has been audited.
    /// Callers provide the domain projection, never raw command payloads.
    pub async fn set_recent_activity(&self, activity: Vec<ActivityEntry>) {
        self.update_if_changed(|snapshot| snapshot.recent_activity = activity)
            .await;
    }

    /// Merge audited activity from independent producers into the canonical
    /// bounded feed. Audit identity deduplicates retries, and the same ordering
    /// rule is used for command and data-plane lifecycle records.
    pub(crate) async fn merge_recent_activity(
        &self,
        entries: impl IntoIterator<Item = ActivityEntry>,
    ) {
        self.update_if_changed(|snapshot| {
            for entry in entries {
                if let Some(index) = snapshot
                    .recent_activity
                    .iter()
                    .position(|existing| existing.audit_id == entry.audit_id)
                {
                    snapshot.recent_activity[index] = entry;
                } else {
                    snapshot.recent_activity.push(entry);
                }
            }
            snapshot.recent_activity.sort_by(|left, right| {
                right
                    .occurred_at_unix_ms
                    .cmp(&left.occurred_at_unix_ms)
                    .then_with(|| right.audit_id.cmp(&left.audit_id))
            });
            snapshot
                .recent_activity
                .truncate(RECENT_ACTIVITY_RETENTION_LIMIT);
        })
        .await;
    }

    /// Publish the runtime-authoritative traffic-protection session. Adapters
    /// only render this value and must not derive protection from interfaces,
    /// route configuration or a successful CLI command.
    pub async fn set_traffic_session(&self, session: TrafficSessionSnapshot) -> NodeSnapshot {
        self.set_traffic_session_with_exit(session, None).await
    }

    pub(crate) async fn set_traffic_session_with_exit(
        &self,
        session: TrafficSessionSnapshot,
        exit_name: Option<String>,
    ) -> NodeSnapshot {
        match self
            .update_if_changed(|snapshot| {
                snapshot.traffic_session = session;
                snapshot.traffic_exit_name = exit_name;
            })
            .await
        {
            Some(snapshot) => snapshot,
            None => self.snapshot().await,
        }
    }

    /// Refresh the host-interface projection and reconcile live TUN names.
    ///
    /// Interface polling happens on every snapshot request, but an unchanged
    /// capture must not manufacture state revisions or wake every UI renderer.
    pub(crate) async fn refresh_interface_capture(
        &self,
        mut capture: super::network_interfaces::InterfaceCapture,
        live_tun_names: Option<&BTreeMap<String, String>>,
    ) -> NodeSnapshot {
        let evidence = self.directory_evidence().await;
        let now_ms = unix_time_ms();
        let mut snapshot = self.snapshot.write().await;
        if let Some(live_tun_names) = live_tun_names {
            for network in &mut snapshot.networks {
                if network.status != NodeNetworkStatus::Online {
                    continue;
                }
                match live_tun_names.get(&network.name) {
                    Some(tun_name) => network.tun_name = tun_name.clone(),
                    None => {
                        network.status = NodeNetworkStatus::Degraded;
                        if !capture.problems.iter().any(|problem| {
                            problem.network_name.as_deref() == Some(network.name.as_str())
                                && problem.message_key == "error.operation_unavailable"
                        }) {
                            capture.problems.push(
                                NodeProblem::new(
                                    NodeProblemCode::Unavailable,
                                    format!(
                                        "网络 [{}] 标记在线，但没有存活的运行时 TUN",
                                        network.name
                                    ),
                                )
                                .for_network(network.name.clone())
                                .retryable(true),
                            );
                        }
                    }
                }
            }
        }

        let previous_exit_selections = snapshot.exit_selections.clone();
        if self.local_directory_evidence_seen.load(Ordering::Acquire) {
            snapshot.refresh_device_counts(&evidence, now_ms);
            snapshot.refresh_exit_selections(&evidence.directories, &evidence.received_at, now_ms);
        }
        if snapshot.interfaces == capture.interfaces
            && snapshot.interface_problems == capture.problems
        {
            if snapshot.exit_selections != previous_exit_selections {
                self.updates.send_replace(snapshot.clone());
            }
            return snapshot.clone();
        }
        snapshot.interfaces = capture.interfaces;
        snapshot.interface_problems = capture.problems;
        snapshot.refresh_capability_states();
        snapshot.revision = snapshot.revision.saturating_add(1);
        snapshot.refresh_topology(&evidence.directories, now_ms);
        let published = snapshot.clone();
        self.updates.send_replace(published.clone());
        if let Some(events) = &self.events {
            events.advance_snapshot_revision(published.revision);
            events.publish(NodeEventKind::StateChanged {
                revision: published.revision,
            });
        }
        published
    }

    /// Replace the signed discovery-index projection. Discovery is a
    /// control-plane convenience and must never alter joined network state.
    pub(crate) async fn replace_discovery_index(
        &self,
        discovery: NodeDiscoveryIndexSnapshot,
    ) -> NodeSnapshot {
        let mut snapshot = self.snapshot.write().await;
        if snapshot.discovery_index == discovery {
            return snapshot.clone();
        }
        snapshot.discovery_index = discovery;
        snapshot.revision = snapshot.revision.saturating_add(1);
        let published = snapshot.clone();
        self.updates.send_replace(published.clone());
        if let Some(events) = &self.events {
            events.advance_snapshot_revision(published.revision);
            events.publish(NodeEventKind::StateChanged {
                revision: published.revision,
            });
        }
        published
    }

    /// Replace the public network-profile projection without manufacturing a
    /// new node revision when the persisted metadata is unchanged.
    pub(crate) async fn replace_network_profiles(
        &self,
        profiles: Vec<NodeNetworkProfileSnapshot>,
    ) -> NodeSnapshot {
        let evidence = self.directory_evidence().await;
        let now_ms = unix_time_ms();
        let mut snapshot = self.snapshot.write().await;
        if self.local_directory_evidence_seen.load(Ordering::Acquire) {
            snapshot.refresh_exit_selections(&evidence.directories, &evidence.received_at, now_ms);
        }
        if snapshot.network_profiles == profiles {
            return snapshot.clone();
        }
        snapshot.network_profiles = profiles;
        snapshot.refresh_capability_states();
        snapshot.revision = snapshot.revision.saturating_add(1);
        let published = snapshot.clone();
        self.updates.send_replace(published.clone());
        if let Some(events) = &self.events {
            events.advance_snapshot_revision(published.revision);
            events.publish(NodeEventKind::StateChanged {
                revision: published.revision,
            });
        }
        published
    }

    /// Replace durable local membership acknowledgements without assigning a
    /// data-plane state. Acceptance means the signed join terms were applied,
    /// not that keys are ready or the network is connected.
    pub(crate) async fn replace_memberships(
        &self,
        memberships: Vec<NodeNetworkMembershipSnapshot>,
    ) -> NodeSnapshot {
        let mut snapshot = self.snapshot.write().await;
        if snapshot.memberships == memberships {
            return snapshot.clone();
        }
        snapshot.memberships = memberships;
        snapshot.refresh_capability_states();
        snapshot.revision = snapshot.revision.saturating_add(1);
        let published = snapshot.clone();
        self.updates.send_replace(published.clone());
        if let Some(events) = &self.events {
            events.advance_snapshot_revision(published.revision);
            events.publish(NodeEventKind::StateChanged {
                revision: published.revision,
            });
        }
        published
    }

    /// Update local control-plane reachability without changing the
    /// authoritative node revision or emitting a node state-change event.
    pub async fn set_control_health(&self, health: NodeControlHealth) {
        let mut current = self.snapshot.write().await;
        if current.control_health == health {
            return;
        }
        current.control_health = health;
        self.updates.send_replace(current.clone());
    }

    /// Replace the local projection with a snapshot produced by the authoritative
    /// node process.
    ///
    /// Remote adapters must not manufacture a new revision: the node process's
    /// revision is the ordering source shared by every attached UI. The watch
    /// notification still wakes all local renderers.
    pub async fn replace_authoritative(&self, mut snapshot: NodeSnapshot) {
        snapshot.refresh_capability_states();
        // Control health belongs to this adapter. A successfully received
        // authoritative snapshot proves the control connection is available.
        snapshot.control_health = NodeControlHealth::Available;
        let mut current = self.snapshot.write().await;
        *current = snapshot.clone();
        self.updates.send_replace(snapshot);
    }

    /// Clone both roster documents before taking the snapshot lock. State
    /// mutators acquire the directory locks first and then `snapshot`; keeping
    /// the same order here prevents a derived-state refresh from deadlocking
    /// against `set_member_directory`.
    async fn directory_evidence(&self) -> DirectoryEvidence {
        let directories = self.directories.read().await.clone();
        let received_at = self.directory_received_at.read().await.clone();
        DirectoryEvidence {
            directories,
            received_at,
        }
    }
}

struct DirectoryEvidence {
    directories: BTreeMap<NetworkId, NetworkMemberDirectory>,
    received_at: BTreeMap<NetworkId, u64>,
}

impl Default for NodeStateStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Fill missing Exit Node region codes from the embedded RIR GeoIPv4 database
/// using each peer's observed public endpoints.
pub(crate) fn fill_geoip_exit_regions(snapshot: &mut NodeSnapshot) {
    let mut existing = std::collections::HashSet::<(String, String)>::new();
    for entry in &snapshot.exit_node_regions {
        if !entry.region.trim().is_empty() {
            let nid = entry.network_id.as_str().to_string();
            let node = entry.node_id.as_str().to_string();
            existing.insert((nid.clone(), node.clone()));
            if let Some(stripped) = node.strip_prefix("node_") {
                existing.insert((nid, stripped.to_string()));
            }
        }
    }

    let now_ms = unix_time_ms();
    let mut additions = Vec::new();
    for peer in &snapshot.peers {
        let Some(network_id) = snapshot
            .memberships
            .iter()
            .find(|m| m.network_name == peer.network_name)
            .and_then(|m| NetworkId::parse(&m.network_id).ok())
        else {
            continue;
        };
        if existing.contains(&(network_id.as_str().to_string(), peer.peer_id.clone())) {
            continue;
        }
        let country = peer.endpoints.iter().find_map(|addr| match addr.ip() {
            std::net::IpAddr::V4(v4) => fuckipv6_common::geoip::lookup_ipv4_country(v4),
            std::net::IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .and_then(fuckipv6_common::geoip::lookup_ipv4_country),
        });
        let Some(country) = country else {
            continue;
        };
        let node_id = NodeId::parse(&peer.peer_id)
            .or_else(|_| NodeId::parse(&format!("node_{}", peer.peer_id)))
            .ok();
        let Some(node_id) = node_id else {
            continue;
        };
        existing.insert((network_id.as_str().to_string(), peer.peer_id.clone()));
        additions.push(NodeExitRegionSnapshot {
            network_id,
            node_id,
            region: country.to_string(),
            observed_at_unix_ms: now_ms,
        });
    }
    snapshot.exit_node_regions.extend(additions);
}
