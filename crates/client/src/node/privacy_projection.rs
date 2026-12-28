//! Server-side field projection for node snapshots.
//!
//! The canonical [`NodeSnapshot`] remains the shared, authoritative state used
//! by authorization and local adapters. Every remote serialization boundary
//! must use [`ProjectedNodeSnapshot`] so hidden fields are removed before JSON
//! is produced, rather than masked by a client.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use fuckipv6_common::domain::{
    field_is_visible, project_activity_entry, project_member_directory, project_topology_snapshot,
    ActivityEntry, AdminRecoveryStatusView, CoordinatorCandidateStatus, FieldPrivacyPolicy,
    GroupDefinition, InvitationPreview, InvitationRedemption, InvitationStatusView,
    IssuedInvitation, JoinRequest, MemberLifecycleChange, MemberRemovalPreview, MembershipState,
    NetworkId, NetworkMemberDirectory, NetworkProfileApplyResult, NetworkProfilePreview, NodeId,
    PolicyTestResult, PrivacyField, PrivacyObjectState, PrivacyViewer, ProjectedActivityEntry,
    RelayAuthorizationAuditSnapshot, RelayGovernanceAuditSnapshot, RelayHealthSnapshot,
    TopologyConnection, TopologyNode, TopologySnapshot, TrafficPolicyTestComparison,
    TrafficRoutingPageModel, TrafficSessionSnapshot,
};
use fuckipv6_common::ExitNodeCapabilities;

use super::authorization::NodeCommandContext;
use super::command::{
    NodeBlacklistSnapshot, NodeCommandOutcome, NodeCommandResult, NodeCommandWarning,
    NodeCreatedNetwork, NodeDiagnosticsSnapshot, NodeIdentityRotationSnapshot,
    NodeJoinRequestListResult, NodeJoinRequestReviewAck, NodeMemberLifecycleBatchResult,
    NodeNetworkAllocationSnapshot, NodeNetworkJoinPreview, NodePeerProbeSnapshot,
    NodeResidualCleanupResult,
};
use super::event::{NodeEvent, NodeEventKind};
use super::state::{
    LocalExitCapabilitySnapshot, NodeAccessControlSnapshot, NodeCapabilityRegistrySnapshot,
    NodeConfigurationSnapshot, NodeControlHealth, NodeEmbeddedServiceSnapshot,
    NodeEmbeddedServiceStatus, NodeExitRegionSnapshot, NodeExitSelectionSnapshot,
    NodeFileCapabilitySnapshot, NodeInterfaceAddress, NodeInterfaceKind,
    NodeInterfaceOwnership, NodeInterfaceStatus, NodeLogEntry, NodeNetworkMembershipSnapshot,
    NodeNetworkRole, NodeNetworkSnapshot, NodeNetworkStatus, NodePeerSnapshot,
    NodePermissionSnapshot, NodeProblem, NodeRelayTrafficConnection, NodeRoutingSummarySnapshot,
    NodeSnapshot, NodeSourceReadFailure, NodeTrafficConnection, NodeTrafficSnapshot,
};
use super::{NodeLifecycleSnapshot, NodeLogLevel, NodeRoutingMode, NodeUiManifest};
use crate::config_transaction::{
    ConfigurationApplyResult, ConfigurationDocument, ConfigurationHistoryEntry,
    ConfigurationPreview,
};
use crate::discovery_index::NodeDiscoveryIndexSnapshot;
use crate::policy_transaction::{
    PolicyApplyResult, PolicyCurrent, PolicyHistorySnapshot, PolicyPreview, PolicyRollbackResult,
};
use crate::traffic_policy_transaction::{
    TrafficPolicyApplyResult, TrafficPolicyCurrent, TrafficPolicyHistorySnapshot,
    TrafficPolicyPreview, TrafficPolicyRollbackResult,
};
use crate::tun::TunCapabilities;
use crate::ui::UiModeResolution;

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum NodeSnapshotProjectionError {
    #[error("节点字段隐私策略无效")]
    InvalidFieldPolicy,
}

/// A node snapshot whose sensitive fields have already been removed. Optional
/// hidden values are serialized by omission; arrays that would only contain
/// hidden rows are omitted as well.
#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct ProjectedNodeSnapshot {
    pub revision: u64,
    pub lifecycle: NodeLifecycleSnapshot,
    pub control_health: NodeControlHealth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ProjectedNodeIdentitySnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<NodeConfigurationSnapshot>,
    #[serde(default)]
    #[schemars(transform = |schema: &mut schemars::Schema| { schema.remove("default"); })]
    pub exit_node_capabilities: ExitNodeCapabilities,
    #[serde(default)]
    pub local_exit: LocalExitCapabilitySnapshot,
    #[serde(default)]
    pub file_capability: NodeFileCapabilitySnapshot,
    #[serde(default)]
    pub capabilities: NodeCapabilityRegistrySnapshot,
    #[serde(default)]
    pub permissions: NodePermissionSnapshot,
    #[serde(default, skip_serializing_if = "NodeAccessControlSnapshot::is_empty")]
    pub access_control: NodeAccessControlSnapshot,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_services: Vec<ProjectedNodeEmbeddedServiceSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_mode: Option<UiModeResolution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_capabilities: Option<TunCapabilities>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<ProjectedNodeInterfaceSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interface_problems: Vec<NodeProblem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_read_failures: Vec<NodeSourceReadFailure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routing_summaries: Vec<NodeRoutingSummarySnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_routing_page: Option<TrafficRoutingPageModel>,
    /// Authoritative local protection state. It contains only stable state,
    /// timestamps, reason codes and validation booleans, so every authorized
    /// snapshot viewer can render it without receiving host details.
    #[serde(default)]
    pub traffic_session: TrafficSessionSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_exit_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_profiles: Vec<super::state::NodeNetworkProfileSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_selections: Vec<NodeExitSelectionSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_node_regions: Vec<NodeExitRegionSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memberships: Vec<NodeNetworkMembershipSnapshot>,
    #[serde(default)]
    pub discovery_index: NodeDiscoveryIndexSnapshot,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<ProjectedNodeNetworkSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<ProjectedNodePeerSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<NodeTrafficConnection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_connections: Vec<NodeRelayTrafficConnection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_activity: Vec<ProjectedActivityEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<NodeLogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<NodeProblem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<TopologySnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct ProjectedNodeIdentitySnapshot {
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct ProjectedNodeNetworkSnapshot {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<NodeNetworkStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_ipv6: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_ipv4: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p2p_listen_addr: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<NodeNetworkRole>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<super::state::NodeNetworkDeviceCounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_disconnected_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic: Option<NodeTrafficSnapshot>,
    /// Local NAT behaviour, hidden with the node's real network addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<super::state::NodeNatSnapshot>,
    /// Advertised P2P endpoints, hidden with the node's real network addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub p2p_endpoints: Vec<SocketAddr>,
    /// Node currently relaying this network's traffic, when relay is in use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_provider_node_id: Option<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct ProjectedNodeInterfaceSnapshot {
    pub index: u32,
    pub name: String,
    pub kind: NodeInterfaceKind,
    pub ownership: NodeInterfaceOwnership,
    pub status: NodeInterfaceStatus,
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addresses: Option<Vec<NodeInterfaceAddress>>,
    pub default_ipv4: bool,
    pub default_ipv6: bool,
}

#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct ProjectedNodePeerSnapshot {
    pub peer_id: String,
    /// Readable member name. Hidden together with the member display-name
    /// privacy field, falling back to the bare peer id for consumers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub network_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ipv6: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ipv4: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<Vec<SocketAddr>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p2p_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p2p_healthy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_rate: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_probe_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_variation_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tx_path: Option<crate::stats::PeerTrafficPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic: Option<NodeTrafficSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct ProjectedNodeEmbeddedServiceSnapshot {
    pub network_name: String,
    pub status: NodeEmbeddedServiceStatus,
    #[serde(default)]
    pub relay_status: NodeEmbeddedServiceStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signaling_addr: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_coordinator_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_addr: Option<SocketAddr>,
    /// Relay listener, limits, usage and failure details are owner-visible.
    /// Ordinary members receive only the non-sensitive lifecycle projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_health: Option<RelayHealthSnapshot>,
    /// Sanitized authorization layers are owner-only. They explain the final
    /// decision without exposing rules, grants or another member's traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_authorization: Option<RelayAuthorizationAuditSnapshot>,
    /// Payload-free governance events are owner-only. Ordinary members never
    /// receive the ledger, including rejection reason codes that could reveal
    /// another member's activity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_governance: Option<RelayGovernanceAuditSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_candidates: Option<CoordinatorCandidateStatus>,
}

/// A member directory that has already passed field projection. The inner
/// canonical value is intentionally private so adapters cannot accidentally
/// serialize an unprojected directory through this DTO.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProjectedNetworkMemberDirectory(NetworkMemberDirectory);

impl ProjectedNetworkMemberDirectory {
    pub fn as_directory(&self) -> &NetworkMemberDirectory {
        &self.0
    }
}

/// Wire-safe command result. Sensitive variants carry projected DTOs rather
/// than canonical snapshots or member directories.
#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct ProjectedNodeCommandResult {
    pub request_id: u64,
    pub outcome: ProjectedNodeCommandOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<NodeCommandWarning>,
}

#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum ProjectedNodeCommandOutcome {
    Snapshot(Box<ProjectedNodeSnapshot>),
    UiManifest(Box<NodeUiManifest>),
    Diagnostics(Box<NodeDiagnosticsSnapshot>),
    Cleanup(NodeResidualCleanupResult),
    Blacklist(NodeBlacklistSnapshot),
    NetworkAllocation(NodeNetworkAllocationSnapshot),
    Probe(NodePeerProbeSnapshot),
    NetworkCreated(NodeCreatedNetwork),
    NetworkProfilePreview(Box<NetworkProfilePreview>),
    NetworkProfileUpdated(Box<NetworkProfileApplyResult>),
    NetworkJoinPreview(Box<NodeNetworkJoinPreview>),
    NetworkJoined(Box<ProjectedNodeNetworkJoinResult>),
    JoinRequestSubmitted(Box<JoinRequest>),
    JoinRequests(Box<NodeJoinRequestListResult>),
    NetworkMembers(Box<ProjectedNetworkMemberDirectory>),
    NetworkGroups(Box<fuckipv6_common::domain::NetworkGroupState>),
    NetworkGroupPreview(Box<fuckipv6_common::domain::NetworkGroupPreview>),
    MemberRemovalPreview(Box<MemberRemovalPreview>),
    MemberLifecycleChanged(Box<MemberLifecycleChange>),
    MemberLifecycleBatch(Box<NodeMemberLifecycleBatchResult>),
    JoinRequestsReviewed(Box<NodeJoinRequestReviewAck>),
    JoinRequestUpdated(Box<JoinRequest>),
    InvitationCreated(Box<IssuedInvitation>),
    Invitations(Vec<InvitationStatusView>),
    InvitationStatus(Box<InvitationStatusView>),
    InvitationRevoked(Box<InvitationStatusView>),
    InvitationPreview(Box<InvitationPreview>),
    InvitationRedeemed(Box<InvitationRedemption>),
    NetworkLeft(Box<ProjectedNodeNetworkLeaveResult>),
    MembershipPolicyAcknowledged(Box<NodeNetworkMembershipSnapshot>),
    LocalExitCapability(Box<LocalExitCapabilitySnapshot>),
    IdentityRotated(NodeIdentityRotationSnapshot),
    Configuration(ConfigurationDocument),
    ConfigurationPreview(Box<ConfigurationPreview>),
    ConfigurationApplied(Box<ConfigurationApplyResult>),
    ConfigurationHistory(Vec<ConfigurationHistoryEntry>),
    Policy(PolicyCurrent),
    PolicyPreview(Box<PolicyPreview>),
    PolicyApplied(Box<PolicyApplyResult>),
    PolicyHistory(Box<PolicyHistorySnapshot>),
    PolicyRolledBack(Box<PolicyRollbackResult>),
    PolicyTest(Box<PolicyTestResult>),
    TrafficPolicy(TrafficPolicyCurrent),
    TrafficPolicyPreview(Box<TrafficPolicyPreview>),
    TrafficPolicyApplied(Box<TrafficPolicyApplyResult>),
    TrafficPolicyHistory(Box<TrafficPolicyHistorySnapshot>),
    TrafficPolicyRolledBack(Box<TrafficPolicyRollbackResult>),
    TrafficPolicyTest(Box<TrafficPolicyTestComparison>),
    CoordinatorCandidates(Box<CoordinatorCandidateStatus>),
    AdminRecoveryStatus(Box<AdminRecoveryStatusView>),
    AdminRecoveries(Vec<AdminRecoveryStatusView>),
    Accepted { operation_id: String },
    Completed { message: String },
    Rejected(NodeProblem),
}

#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct ProjectedNodeNetworkJoinResult {
    pub membership: NodeNetworkMembershipSnapshot,
    pub snapshot: ProjectedNodeSnapshot,
    pub idempotent: bool,
    pub config_saved: bool,
    pub started: bool,
}

#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct ProjectedNodeNetworkLeaveResult {
    pub network_name: String,
    pub left: bool,
    pub snapshot: ProjectedNodeSnapshot,
}

/// Event with field-level projection applied. Log contents are omitted for
/// non-owner viewers while the sequence and snapshot revision remain intact so
/// cursors still advance without silently skipping an event.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct ProjectedNodeEvent {
    pub sequence: u64,
    pub snapshot_revision: u64,
    pub kind: ProjectedNodeEventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ProjectedNodeEventKind {
    StateChanged {
        revision: u64,
    },
    NetworkChanged {
        network_name: String,
        status: NodeNetworkStatus,
    },
    EmbeddedServiceChanged {
        network_name: String,
        status: NodeEmbeddedServiceStatus,
    },
    RelayChanged {
        network_name: String,
        status: NodeEmbeddedServiceStatus,
    },
    LogAppended {
        level: NodeLogLevel,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    RoutingChanged {
        network_name: String,
        mode: NodeRoutingMode,
        exit_node: Option<String>,
        is_exit_node: bool,
    },
    RoleChanged {
        network_name: String,
        role: NodeNetworkRole,
        enabled: bool,
        roles: Vec<NodeNetworkRole>,
    },
    CommandCompleted {
        request_id: u64,
        success: bool,
    },
    OperationChanged {
        operation_id: String,
        state: fuckipv6_common::domain::OperationState,
        stage: String,
    },
}

fn group_member_visible(
    policy: Option<&FieldPrivacyPolicy>,
    viewer: &PrivacyViewer,
    state: PrivacyObjectState,
    node: &NodeId,
    now: u64,
) -> bool {
    [PrivacyField::MemberNodeId, PrivacyField::MemberGroups]
        .into_iter()
        .all(|field| field_is_visible(policy, field, viewer, state, Some(node), now))
}

fn hidden_group_result() -> ProjectedNodeCommandOutcome {
    ProjectedNodeCommandOutcome::Rejected(
        NodeProblem::new(
            super::state::NodeProblemCode::PermissionDenied,
            "Group definitions are restricted by member privacy policy",
        )
        .with_message_key("groups.error.private"),
    )
}

/// Project a command result immediately before it crosses a transport
/// boundary. The canonical result remains unchanged for local execution and
/// audit code.
pub fn project_node_command_result(
    result: &NodeCommandResult,
    context: &NodeCommandContext,
    now_unix_ms: u64,
) -> Result<ProjectedNodeCommandResult, NodeSnapshotProjectionError> {
    let outcome = match &result.outcome {
        NodeCommandOutcome::Snapshot(snapshot) => ProjectedNodeCommandOutcome::Snapshot(Box::new(
            project_node_snapshot(snapshot, context, now_unix_ms)?,
        )),
        NodeCommandOutcome::UiManifest(manifest) => {
            ProjectedNodeCommandOutcome::UiManifest(manifest.clone())
        }
        NodeCommandOutcome::Diagnostics(diagnostics) => {
            ProjectedNodeCommandOutcome::Diagnostics(diagnostics.clone())
        }
        NodeCommandOutcome::Cleanup(cleanup) => {
            ProjectedNodeCommandOutcome::Cleanup(cleanup.clone())
        }
        NodeCommandOutcome::Blacklist(blacklist) => {
            ProjectedNodeCommandOutcome::Blacklist(blacklist.clone())
        }
        NodeCommandOutcome::NetworkAllocation(allocation) => {
            ProjectedNodeCommandOutcome::NetworkAllocation(allocation.clone())
        }
        NodeCommandOutcome::Probe(probe) => ProjectedNodeCommandOutcome::Probe(probe.clone()),
        NodeCommandOutcome::NetworkCreated(created) => {
            ProjectedNodeCommandOutcome::NetworkCreated(created.clone())
        }
        NodeCommandOutcome::NetworkProfilePreview(preview) => {
            ProjectedNodeCommandOutcome::NetworkProfilePreview(preview.clone())
        }
        NodeCommandOutcome::NetworkProfileUpdated(updated) => {
            ProjectedNodeCommandOutcome::NetworkProfileUpdated(updated.clone())
        }
        NodeCommandOutcome::NetworkJoinPreview(preview) => {
            ProjectedNodeCommandOutcome::NetworkJoinPreview(preview.clone())
        }
        NodeCommandOutcome::NetworkJoined(joined) => {
            ProjectedNodeCommandOutcome::NetworkJoined(Box::new(ProjectedNodeNetworkJoinResult {
                membership: joined.membership.clone(),
                snapshot: project_node_snapshot(&joined.snapshot, context, now_unix_ms)?,
                idempotent: joined.idempotent,
                config_saved: joined.config_saved,
                started: joined.started,
            }))
        }
        NodeCommandOutcome::JoinRequestSubmitted(request) => {
            ProjectedNodeCommandOutcome::JoinRequestSubmitted(request.clone())
        }
        NodeCommandOutcome::JoinRequests(requests) => {
            ProjectedNodeCommandOutcome::JoinRequests(requests.clone())
        }
        NodeCommandOutcome::NetworkGroups(groups) if !context.is_local_owner() => {
            let network_id = &groups.catalog.network_id;
            let viewer = context.privacy_viewer_for(Some(network_id));
            let policy = context
                .field_privacy_policy_for(Some(network_id))
                .map_err(|_| NodeSnapshotProjectionError::InvalidFieldPolicy)?;
            let active: BTreeSet<_> = groups
                .available_members
                .iter()
                .map(|entry| &entry.node_id)
                .collect();
            let accessible = |id: &NodeId| {
                let state = if active.contains(id) {
                    PrivacyObjectState::Active
                } else {
                    PrivacyObjectState::Removed
                };
                group_member_visible(policy, &viewer, state, id, now_unix_ms)
            };
            let restricted_definition = groups.catalog.groups.iter().any(|group| {
                let nodes = match &group.definition {
                    GroupDefinition::Manual { members } => members,
                    GroupDefinition::Dynamic { selector } => &selector.nodes,
                    GroupDefinition::Nested { .. } => return false,
                };
                nodes.iter().any(|id| !accessible(id))
            });
            if !viewer.principal.is_network_manager() || restricted_definition {
                hidden_group_result()
            } else {
                let mut projected = groups.clone();
                projected
                    .available_members
                    .retain(|entry| accessible(&entry.node_id));
                for entry in &mut projected.available_members {
                    if !field_is_visible(
                        policy,
                        PrivacyField::MemberDisplayName,
                        &viewer,
                        PrivacyObjectState::Active,
                        Some(&entry.node_id),
                        now_unix_ms,
                    ) {
                        entry.display_name = None;
                    }
                }
                for evaluation in &mut projected.evaluations {
                    evaluation.direct_members.retain(|id| accessible(id));
                    evaluation.resolved_members.retain(|id| accessible(id));
                    evaluation.via.retain(|id, _| accessible(id));
                }
                ProjectedNodeCommandOutcome::NetworkGroups(projected)
            }
        }
        NodeCommandOutcome::NetworkGroups(groups) => {
            ProjectedNodeCommandOutcome::NetworkGroups(groups.clone())
        }
        NodeCommandOutcome::NetworkGroupPreview(preview) if !context.is_local_owner() => {
            let viewer = context.privacy_viewer_for(Some(&preview.network_id));
            let policy = context
                .field_privacy_policy_for(Some(&preview.network_id))
                .map_err(|_| NodeSnapshotProjectionError::InvalidFieldPolicy)?;
            if viewer.principal.is_network_manager() {
                let visible = |id: &NodeId| {
                    group_member_visible(
                        policy,
                        &viewer,
                        PrivacyObjectState::Active,
                        id,
                        now_unix_ms,
                    )
                };
                let mut projected = preview.clone();
                for change in &mut projected.changes.member_changes {
                    change.added_nodes.retain(&visible);
                    change.removed_nodes.retain(&visible);
                }
                projected
                    .changes
                    .permission_impact
                    .retain(|entry| visible(&entry.node_id));
                projected.acl_impact.retain(|entry| visible(&entry.node_id));
                ProjectedNodeCommandOutcome::NetworkGroupPreview(projected)
            } else {
                hidden_group_result()
            }
        }
        NodeCommandOutcome::NetworkGroupPreview(preview) => {
            ProjectedNodeCommandOutcome::NetworkGroupPreview(preview.clone())
        }
        NodeCommandOutcome::NetworkMembers(directory) => {
            if context.privacy_viewer_for(None).local_owner {
                return Ok(ProjectedNodeCommandResult {
                    request_id: result.request_id,
                    warning: result.warning,
                    outcome: ProjectedNodeCommandOutcome::NetworkMembers(Box::new(
                        ProjectedNetworkMemberDirectory(directory.as_ref().clone()),
                    )),
                });
            }
            let viewer = context.privacy_viewer_for(Some(&directory.network_id));
            let policy = context
                .field_privacy_policy_for(Some(&directory.network_id))
                .map_err(|_| NodeSnapshotProjectionError::InvalidFieldPolicy)?;
            ProjectedNodeCommandOutcome::NetworkMembers(Box::new(ProjectedNetworkMemberDirectory(
                project_member_directory(directory, &viewer, policy, now_unix_ms),
            )))
        }
        NodeCommandOutcome::MemberRemovalPreview(preview) => {
            ProjectedNodeCommandOutcome::MemberRemovalPreview(preview.clone())
        }
        NodeCommandOutcome::MemberLifecycleChanged(change) => {
            ProjectedNodeCommandOutcome::MemberLifecycleChanged(change.clone())
        }
        NodeCommandOutcome::MemberLifecycleBatch(batch) => {
            ProjectedNodeCommandOutcome::MemberLifecycleBatch(batch.clone())
        }
        NodeCommandOutcome::JoinRequestsReviewed(reviewed) => {
            ProjectedNodeCommandOutcome::JoinRequestsReviewed(reviewed.clone())
        }
        NodeCommandOutcome::JoinRequestUpdated(request) => {
            ProjectedNodeCommandOutcome::JoinRequestUpdated(request.clone())
        }
        NodeCommandOutcome::InvitationCreated(invitation) => {
            ProjectedNodeCommandOutcome::InvitationCreated(invitation.clone())
        }
        NodeCommandOutcome::Invitations(invitations) => {
            ProjectedNodeCommandOutcome::Invitations(invitations.clone())
        }
        NodeCommandOutcome::InvitationStatus(status) => {
            ProjectedNodeCommandOutcome::InvitationStatus(status.clone())
        }
        NodeCommandOutcome::InvitationRevoked(status) => {
            ProjectedNodeCommandOutcome::InvitationRevoked(status.clone())
        }
        NodeCommandOutcome::InvitationPreview(preview) => {
            ProjectedNodeCommandOutcome::InvitationPreview(preview.clone())
        }
        NodeCommandOutcome::InvitationRedeemed(redemption) => {
            ProjectedNodeCommandOutcome::InvitationRedeemed(redemption.clone())
        }
        NodeCommandOutcome::NetworkLeft(left) => {
            ProjectedNodeCommandOutcome::NetworkLeft(Box::new(ProjectedNodeNetworkLeaveResult {
                network_name: left.network_name.clone(),
                left: left.left,
                snapshot: project_node_snapshot(&left.snapshot, context, now_unix_ms)?,
            }))
        }
        NodeCommandOutcome::MembershipPolicyAcknowledged(membership) => {
            ProjectedNodeCommandOutcome::MembershipPolicyAcknowledged(membership.clone())
        }
        NodeCommandOutcome::LocalExitCapability(snapshot) => {
            ProjectedNodeCommandOutcome::LocalExitCapability(snapshot.clone())
        }
        NodeCommandOutcome::IdentityRotated(rotation) => {
            ProjectedNodeCommandOutcome::IdentityRotated(rotation.clone())
        }
        NodeCommandOutcome::Configuration(configuration) => {
            ProjectedNodeCommandOutcome::Configuration(configuration.clone())
        }
        NodeCommandOutcome::ConfigurationPreview(preview) => {
            ProjectedNodeCommandOutcome::ConfigurationPreview(preview.clone())
        }
        NodeCommandOutcome::ConfigurationApplied(applied) => {
            ProjectedNodeCommandOutcome::ConfigurationApplied(applied.clone())
        }
        NodeCommandOutcome::ConfigurationHistory(history) => {
            ProjectedNodeCommandOutcome::ConfigurationHistory(history.clone())
        }
        NodeCommandOutcome::Policy(current) => ProjectedNodeCommandOutcome::Policy(current.clone()),
        NodeCommandOutcome::PolicyPreview(preview) => {
            ProjectedNodeCommandOutcome::PolicyPreview(preview.clone())
        }
        NodeCommandOutcome::PolicyApplied(applied) => {
            ProjectedNodeCommandOutcome::PolicyApplied(applied.clone())
        }
        NodeCommandOutcome::PolicyHistory(history) => {
            ProjectedNodeCommandOutcome::PolicyHistory(history.clone())
        }
        NodeCommandOutcome::PolicyRolledBack(rolled_back) => {
            ProjectedNodeCommandOutcome::PolicyRolledBack(rolled_back.clone())
        }
        NodeCommandOutcome::PolicyTest(result) => {
            ProjectedNodeCommandOutcome::PolicyTest(result.clone())
        }
        NodeCommandOutcome::TrafficPolicy(current) => {
            ProjectedNodeCommandOutcome::TrafficPolicy(current.clone())
        }
        NodeCommandOutcome::TrafficPolicyPreview(preview) => {
            ProjectedNodeCommandOutcome::TrafficPolicyPreview(preview.clone())
        }
        NodeCommandOutcome::TrafficPolicyApplied(applied) => {
            ProjectedNodeCommandOutcome::TrafficPolicyApplied(applied.clone())
        }
        NodeCommandOutcome::TrafficPolicyHistory(history) => {
            ProjectedNodeCommandOutcome::TrafficPolicyHistory(history.clone())
        }
        NodeCommandOutcome::TrafficPolicyRolledBack(rolled_back) => {
            ProjectedNodeCommandOutcome::TrafficPolicyRolledBack(rolled_back.clone())
        }
        NodeCommandOutcome::TrafficPolicyTest(result) => {
            ProjectedNodeCommandOutcome::TrafficPolicyTest(result.clone())
        }
        NodeCommandOutcome::CoordinatorCandidates(status) => {
            ProjectedNodeCommandOutcome::CoordinatorCandidates(status.clone())
        }
        NodeCommandOutcome::AdminRecoveryStatus(status) => {
            ProjectedNodeCommandOutcome::AdminRecoveryStatus(status.clone())
        }
        NodeCommandOutcome::AdminRecoveries(statuses) => {
            ProjectedNodeCommandOutcome::AdminRecoveries(statuses.clone())
        }
        NodeCommandOutcome::Accepted { operation_id } => ProjectedNodeCommandOutcome::Accepted {
            operation_id: operation_id.clone(),
        },
        NodeCommandOutcome::Completed { message } => ProjectedNodeCommandOutcome::Completed {
            message: message.clone(),
        },
        NodeCommandOutcome::Rejected(problem) => {
            ProjectedNodeCommandOutcome::Rejected(problem.clone())
        }
    };
    Ok(ProjectedNodeCommandResult {
        request_id: result.request_id,
        outcome,
        warning: result.warning,
    })
}

/// Project an event before fan-out or transport serialization. The event keeps
/// its original cursor identity even when its content is redacted.
pub fn project_node_event(
    event: &NodeEvent,
    context: &NodeCommandContext,
    now_unix_ms: u64,
) -> Result<ProjectedNodeEvent, NodeSnapshotProjectionError> {
    let kind = match &event.kind {
        NodeEventKind::StateChanged { revision } => ProjectedNodeEventKind::StateChanged {
            revision: *revision,
        },
        NodeEventKind::NetworkChanged {
            network_name,
            status,
        } => ProjectedNodeEventKind::NetworkChanged {
            network_name: network_name.clone(),
            status: *status,
        },
        NodeEventKind::EmbeddedServiceChanged {
            network_name,
            status,
        } => ProjectedNodeEventKind::EmbeddedServiceChanged {
            network_name: network_name.clone(),
            status: *status,
        },
        NodeEventKind::RelayChanged {
            network_name,
            status,
        } => ProjectedNodeEventKind::RelayChanged {
            network_name: network_name.clone(),
            status: *status,
        },
        NodeEventKind::LogAppended { level, message } => {
            let viewer = context.privacy_viewer_for(None);
            let policy = context
                .field_privacy_policy_for(None)
                .map_err(|_| NodeSnapshotProjectionError::InvalidFieldPolicy)?;
            let message_visible = viewer.local_owner
                || field_is_visible(
                    policy,
                    PrivacyField::NodeDetailedLogs,
                    &viewer,
                    PrivacyObjectState::Active,
                    None,
                    now_unix_ms,
                );
            ProjectedNodeEventKind::LogAppended {
                level: *level,
                message: message_visible.then(|| message.clone()),
            }
        }
        NodeEventKind::RoutingChanged {
            network_name,
            mode,
            exit_node,
            is_exit_node,
        } => ProjectedNodeEventKind::RoutingChanged {
            network_name: network_name.clone(),
            mode: *mode,
            exit_node: exit_node.clone(),
            is_exit_node: *is_exit_node,
        },
        NodeEventKind::RoleChanged {
            network_name,
            role,
            enabled,
            roles,
        } => ProjectedNodeEventKind::RoleChanged {
            network_name: network_name.clone(),
            role: *role,
            enabled: *enabled,
            roles: roles.clone(),
        },
        NodeEventKind::CommandCompleted {
            request_id,
            success,
        } => ProjectedNodeEventKind::CommandCompleted {
            request_id: *request_id,
            success: *success,
        },
        NodeEventKind::OperationChanged {
            operation_id,
            state,
            stage,
        } => ProjectedNodeEventKind::OperationChanged {
            operation_id: operation_id.clone(),
            state: *state,
            stage: stage.clone(),
        },
    };
    Ok(ProjectedNodeEvent {
        sequence: event.sequence,
        snapshot_revision: event.snapshot_revision,
        kind,
    })
}

struct SnapshotProjector<'a> {
    snapshot: &'a NodeSnapshot,
    context: &'a NodeCommandContext,
    now_unix_ms: u64,
    object_node_id: Option<NodeId>,
}

impl<'a> SnapshotProjector<'a> {
    fn new(snapshot: &'a NodeSnapshot, context: &'a NodeCommandContext, now_unix_ms: u64) -> Self {
        let object_node_id = snapshot
            .identity
            .as_ref()
            .and_then(|identity| NodeId::parse(identity.node_id.clone()).ok());
        Self {
            snapshot,
            context,
            now_unix_ms,
            object_node_id,
        }
    }

    fn local_owner(&self) -> bool {
        self.context.privacy_viewer_for(None).local_owner
    }

    fn viewer(&self, network_id: Option<&NetworkId>) -> PrivacyViewer {
        self.context.privacy_viewer_for(network_id)
    }

    fn policy(
        &self,
        network_id: Option<&NetworkId>,
    ) -> Result<Option<&FieldPrivacyPolicy>, NodeSnapshotProjectionError> {
        self.context
            .field_privacy_policy_for(network_id)
            .map_err(|_| NodeSnapshotProjectionError::InvalidFieldPolicy)
    }

    fn field_visible(
        &self,
        policy: Option<&FieldPrivacyPolicy>,
        field: PrivacyField,
        viewer: &PrivacyViewer,
        state: PrivacyObjectState,
    ) -> bool {
        viewer.local_owner
            || field_is_visible(
                policy,
                field,
                viewer,
                state,
                self.object_node_id.as_ref(),
                self.now_unix_ms,
            )
    }

    fn membership_for_network(&self, network_name: &str) -> Option<&NodeNetworkMembershipSnapshot> {
        self.snapshot
            .memberships
            .iter()
            .find(|membership| membership.network_name == network_name)
    }

    fn network_id_for_name(&self, network_name: &str) -> Option<NetworkId> {
        self.membership_for_network(network_name)
            .and_then(|membership| NetworkId::parse(membership.network_id.clone()).ok())
    }

    fn network_state(state: MembershipState) -> PrivacyObjectState {
        match state {
            MembershipState::Discovered
            | MembershipState::Applying
            | MembershipState::Accepted
            | MembershipState::KeyReady
            | MembershipState::Connecting => PrivacyObjectState::Approved,
            MembershipState::PendingApproval => PrivacyObjectState::PendingApproval,
            MembershipState::Active => PrivacyObjectState::Active,
            MembershipState::Degraded => PrivacyObjectState::Degraded,
            MembershipState::Leaving | MembershipState::Left => PrivacyObjectState::Exited,
            MembershipState::Rejected | MembershipState::Cancelled => PrivacyObjectState::Rejected,
            MembershipState::Suspended => PrivacyObjectState::Suspended,
        }
    }

    /// Determine whether a node-global field is visible at least once. Global
    /// fields are not attributed to one network; when no network grants the
    /// field, the safe result is omission.
    fn node_field_visible_any(
        &self,
        field: PrivacyField,
    ) -> Result<bool, NodeSnapshotProjectionError> {
        if self.local_owner() {
            return Ok(true);
        }
        for membership in &self.snapshot.memberships {
            let Ok(network_id) = NetworkId::parse(membership.network_id.clone()) else {
                continue;
            };
            let viewer = self.viewer(Some(&network_id));
            if !viewer.can_view_network(&network_id) {
                continue;
            }
            let policy = self.policy(Some(&network_id))?;
            if self.field_visible(
                policy,
                field,
                &viewer,
                Self::network_state(membership.state),
            ) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn project_identity(
        &self,
    ) -> Result<Option<ProjectedNodeIdentitySnapshot>, NodeSnapshotProjectionError> {
        let Some(identity) = &self.snapshot.identity else {
            return Ok(None);
        };
        let display_visible = self.node_field_visible_any(PrivacyField::NodeDisplayName)?;
        let public_key_visible = self.node_field_visible_any(PrivacyField::NodePublicKey)?;
        if !display_visible && !public_key_visible {
            return Ok(None);
        }
        Ok(Some(ProjectedNodeIdentitySnapshot {
            node_id: identity.node_id.clone(),
            display_name: display_visible
                .then(|| identity.display_name.clone())
                .flatten(),
            avatar: display_visible
                .then(|| identity.avatar.clone())
                .flatten(),
            public_key_fingerprint: public_key_visible
                .then(|| identity.public_key_fingerprint.clone()),
            created_at_unix_ms: public_key_visible
                .then_some(identity.created_at_unix_ms)
                .flatten(),
        }))
    }

    fn project_network(
        &self,
        network: &NodeNetworkSnapshot,
    ) -> Result<Option<ProjectedNodeNetworkSnapshot>, NodeSnapshotProjectionError> {
        let membership = self.membership_for_network(&network.name);
        let network_id = self.network_id_for_name(&network.name);
        let viewer = self.viewer(network_id.as_ref());
        let policy = self.policy(network_id.as_ref())?;
        let state = membership
            .map(|membership| Self::network_state(membership.state))
            .unwrap_or(PrivacyObjectState::Active);
        if !viewer.local_owner
            && (network_id.is_none()
                || !viewer.can_view_network(network_id.as_ref().expect("checked above"))
                || !self.field_visible(
                    policy,
                    PrivacyField::TopologyNetworkMembership,
                    &viewer,
                    state,
                ))
        {
            return Ok(None);
        }

        let online = self.field_visible(policy, PrivacyField::NodeOnlineState, &viewer, state);
        let real_addresses = self.field_visible(
            policy,
            PrivacyField::NodeRealNetworkAddresses,
            &viewer,
            state,
        );
        let endpoints = self.field_visible(policy, PrivacyField::NodeEndpoints, &viewer, state);
        let traffic =
            self.field_visible(policy, PrivacyField::NodeTrafficStatistics, &viewer, state);
        let local_paths = self.field_visible(policy, PrivacyField::NodeLocalPaths, &viewer, state);
        let roles = self.field_visible(policy, PrivacyField::TopologyRole, &viewer, state);
        let connections_visible =
            self.field_visible(policy, PrivacyField::TopologyConnections, &viewer, state);

        Ok(Some(ProjectedNodeNetworkSnapshot {
            name: network.name.clone(),
            tun_name: local_paths.then(|| network.tun_name.clone()),
            status: online.then_some(network.status),
            assigned_ipv6: real_addresses.then_some(network.assigned_ipv6).flatten(),
            assigned_ipv4: real_addresses.then_some(network.assigned_ipv4).flatten(),
            p2p_listen_addr: endpoints.then_some(network.p2p_listen_addr).flatten(),
            uptime_secs: online.then_some(network.uptime_secs),
            roles: roles.then(|| network.roles.clone()),
            peer_count: online.then_some(network.peer_count),
            devices: viewer.local_owner.then_some(network.devices).flatten(),
            last_disconnected_at_unix_ms: online
                .then_some(network.last_disconnected_at_unix_ms)
                .flatten(),
            traffic: traffic.then(|| network.traffic.clone()),
            nat: real_addresses.then_some(network.nat.clone()).flatten(),
            p2p_endpoints: if real_addresses {
                network.p2p_endpoints.clone()
            } else {
                Vec::new()
            },
            relay_provider_node_id: connections_visible
                .then(|| network.relay_provider_node_id.clone())
                .flatten(),
        }))
    }

    fn project_interfaces(
        &self,
    ) -> Result<Vec<ProjectedNodeInterfaceSnapshot>, NodeSnapshotProjectionError> {
        let addresses_visible =
            self.node_field_visible_any(PrivacyField::NodeRealNetworkAddresses)?;
        if !addresses_visible {
            return Ok(Vec::new());
        }
        Ok(self
            .snapshot
            .interfaces
            .iter()
            .map(|interface| ProjectedNodeInterfaceSnapshot {
                index: interface.index,
                name: interface.name.clone(),
                kind: interface.kind,
                ownership: interface.ownership,
                status: interface.status,
                mtu: interface.mtu,
                addresses: Some(interface.addresses.clone()),
                default_ipv4: interface.default_ipv4,
                default_ipv6: interface.default_ipv6,
            })
            .collect())
    }

    fn project_peer(
        &self,
        peer: &NodePeerSnapshot,
    ) -> Result<Option<ProjectedNodePeerSnapshot>, NodeSnapshotProjectionError> {
        let membership = self.membership_for_network(&peer.network_name);
        let network_id = self.network_id_for_name(&peer.network_name);
        let viewer = self.viewer(network_id.as_ref());
        let policy = self.policy(network_id.as_ref())?;
        let state = membership
            .map(|membership| Self::network_state(membership.state))
            .unwrap_or(PrivacyObjectState::Active);
        if !viewer.local_owner
            && (network_id.is_none()
                || !viewer.can_view_network(network_id.as_ref().expect("checked above"))
                || !self.field_visible(policy, PrivacyField::MemberNodeId, &viewer, state))
        {
            return Ok(None);
        }

        let addresses = self.field_visible(
            policy,
            PrivacyField::NodeRealNetworkAddresses,
            &viewer,
            state,
        );
        let endpoints = self.field_visible(policy, PrivacyField::NodeEndpoints, &viewer, state);
        let online = self.field_visible(policy, PrivacyField::NodeOnlineState, &viewer, state);
        let traffic =
            self.field_visible(policy, PrivacyField::NodeTrafficStatistics, &viewer, state);
        let display_name = self
            .field_visible(policy, PrivacyField::MemberDisplayName, &viewer, state)
            .then(|| peer.display_name.clone())
            .flatten();
        Ok(Some(ProjectedNodePeerSnapshot {
            peer_id: peer.peer_id.clone(),
            display_name,
            network_name: peer.network_name.clone(),
            virtual_ipv6: addresses.then_some(peer.virtual_ipv6),
            virtual_ipv4: addresses.then_some(peer.virtual_ipv4).flatten(),
            endpoints: endpoints.then(|| peer.endpoints.clone()),
            online: online.then_some(peer.online),
            p2p_active: online.then_some(peer.p2p_active),
            p2p_healthy: online.then_some(peer.p2p_healthy),
            rtt_us: online.then_some(peer.rtt_us).flatten(),
            loss_rate: online.then_some(peer.loss_rate),
            loss_probe_count: online.then_some(peer.loss_probe_count).flatten(),
            rtt_variation_us: online.then_some(peer.rtt_variation_us).flatten(),
            last_tx_path: (traffic && online).then_some(peer.last_tx_path).flatten(),
            traffic: traffic.then(|| peer.traffic.clone()),
        }))
    }

    fn project_embedded_service(
        &self,
        service: &NodeEmbeddedServiceSnapshot,
    ) -> Result<Option<ProjectedNodeEmbeddedServiceSnapshot>, NodeSnapshotProjectionError> {
        let membership = self.membership_for_network(&service.network_name);
        let network_id = self.network_id_for_name(&service.network_name);
        let viewer = self.viewer(network_id.as_ref());
        let policy = self.policy(network_id.as_ref())?;
        let state = membership
            .map(|membership| Self::network_state(membership.state))
            .unwrap_or(PrivacyObjectState::Active);
        if !viewer.local_owner
            && (network_id.is_none()
                || !viewer.can_view_network(network_id.as_ref().expect("checked above"))
                || !self.field_visible(
                    policy,
                    PrivacyField::TopologyNetworkMembership,
                    &viewer,
                    state,
                ))
        {
            return Ok(None);
        }
        let endpoints = self.field_visible(policy, PrivacyField::NodeEndpoints, &viewer, state);
        Ok(Some(ProjectedNodeEmbeddedServiceSnapshot {
            network_name: service.network_name.clone(),
            status: service.status,
            relay_status: service.relay_status,
            signaling_addr: endpoints.then_some(service.signaling_addr).flatten(),
            relay_addr: endpoints.then_some(service.relay_addr).flatten(),
            public_coordinator_url: viewer
                .local_owner
                .then(|| service.public_coordinator_url.clone())
                .flatten(),
            relay_health: viewer
                .local_owner
                .then(|| service.relay_health.clone())
                .flatten(),
            relay_authorization: viewer
                .local_owner
                .then(|| service.relay_authorization.clone())
                .flatten(),
            relay_governance: viewer
                .local_owner
                .then(|| service.relay_governance.clone())
                .flatten(),
            coordinator_candidates: viewer
                .local_owner
                .then(|| service.coordinator_candidates.clone())
                .flatten(),
        }))
    }

    fn project_activity(
        &self,
        activity: &ActivityEntry,
    ) -> Result<Option<ProjectedActivityEntry>, NodeSnapshotProjectionError> {
        if self.local_owner() {
            return Ok(Some(ProjectedActivityEntry {
                audit_id: activity.audit_id.clone(),
                operation_id: activity.operation_id.clone(),
                network_id: activity.network_id.clone(),
                actor: Some(activity.actor.clone()),
                actor_display_name: activity.actor_display_name.clone(),
                category: activity.category,
                severity: activity.severity,
                actor_role: activity.actor_role.clone(),
                action: Some(activity.action.clone()),
                resource: Some(activity.resource.clone()),
                object_kind: Some(activity.object_kind.clone()),
                object_id: activity.object_id.clone(),
                outcome: Some(activity.outcome),
                occurred_at_unix_ms: Some(activity.occurred_at_unix_ms),
                summary: Some(activity.summary.clone()),
                reason: activity.reason.clone(),
                details: Some(activity.details.clone()),
            }));
        }
        let viewer = self.viewer(activity.network_id.as_ref());
        let policy = self.policy(activity.network_id.as_ref())?;
        Ok(project_activity_entry(
            activity,
            &viewer,
            policy,
            self.now_unix_ms,
        ))
    }

    fn project_topology(&self) -> Result<Option<TopologySnapshot>, NodeSnapshotProjectionError> {
        let Some(topology) = &self.snapshot.topology else {
            return Ok(None);
        };
        if self.local_owner() {
            return Ok(Some(topology.clone()));
        }

        let mut projected = TopologySnapshot {
            revision: topology.revision,
            generated_at_unix_ms: topology.generated_at_unix_ms,
            viewer: topology.viewer.clone(),
            truncated: false,
            boundaries: Vec::new(),
            nodes: Vec::new(),
            connections: Vec::new(),
            clusters: Vec::new(),
        };
        for boundary in &topology.boundaries {
            let viewer = self.viewer(Some(&boundary.network_id));
            let policy = self.policy(Some(&boundary.network_id))?;
            let mut scoped = topology.clone();
            scoped.boundaries = vec![boundary.clone()];
            scoped.nodes = topology
                .nodes
                .iter()
                .filter_map(|node| {
                    let networks = node
                        .networks
                        .iter()
                        .filter(|network| network.network_id == boundary.network_id)
                        .cloned()
                        .collect::<Vec<_>>();
                    (!networks.is_empty()).then(|| TopologyNode {
                        node_id: node.node_id.clone(),
                        display_name: node.display_name.clone(),
                        avatar: node.avatar.clone(),
                        is_self: node.is_self,
                        health: node.health,
                        capabilities: node.capabilities.clone(),
                        networks,
                    })
                })
                .collect();
            scoped.connections = topology
                .connections
                .iter()
                .filter_map(|connection| {
                    let networks = connection
                        .networks
                        .iter()
                        .filter(|network| **network == boundary.network_id)
                        .cloned()
                        .collect::<Vec<_>>();
                    (!networks.is_empty()).then(|| TopologyConnection {
                        connection_id: connection.connection_id.clone(),
                        from: connection.from.clone(),
                        to: connection.to.clone(),
                        networks,
                        state: connection.state,
                        observed_at_unix_ms: connection.observed_at_unix_ms,
                        path: connection.path,
                        relay_node_id: connection.relay_node_id.clone(),
                    })
                })
                .collect();
            scoped.clusters = topology
                .clusters
                .iter()
                .filter(|cluster| cluster.network_id == boundary.network_id)
                .cloned()
                .collect();
            let network_projection =
                project_topology_snapshot(&scoped, &viewer, policy, self.now_unix_ms);
            merge_topology(&mut projected, network_projection);
        }
        Ok(Some(projected))
    }

    fn project_exit_selection(
        &self,
        selection: &NodeExitSelectionSnapshot,
    ) -> Option<NodeExitSelectionSnapshot> {
        let viewer = self.viewer(Some(&selection.network_id));
        if viewer.local_owner
            || (viewer.principal.is_network_manager()
                && viewer.can_view_network(&selection.network_id))
        {
            return Some(selection.clone());
        }
        if !viewer.can_view_network(&selection.network_id) || !viewer.has_active_network_role() {
            return None;
        }

        // Ordinary members get only their own final decision. Group and member
        // policy rows remain hidden, and no member can inspect another node's
        // candidate explanation.
        if selection
            .resolution
            .as_ref()
            .is_some_and(|resolution| resolution.subject != viewer.node_id)
        {
            return None;
        }
        Some(NodeExitSelectionSnapshot {
            policy: None,
            ..selection.clone()
        })
    }
}

/// Project one canonical snapshot for a specific authenticated command context.
/// Invalid, duplicate, expired or not-yet-effective policies fail closed.
pub fn project_node_snapshot(
    snapshot: &NodeSnapshot,
    context: &NodeCommandContext,
    now_unix_ms: u64,
) -> Result<ProjectedNodeSnapshot, NodeSnapshotProjectionError> {
    // Reject an invalid policy set even when a particular object has no policy
    // row, so malformed trusted control-plane data never silently degrades.
    context
        .field_privacy_policy_for(None)
        .map_err(|_| NodeSnapshotProjectionError::InvalidFieldPolicy)?;

    let projector = SnapshotProjector::new(snapshot, context, now_unix_ms);
    let owner = projector.local_owner();
    let identity = projector.project_identity()?;
    let networks = snapshot
        .networks
        .iter()
        .map(|network| projector.project_network(network))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let peers = snapshot
        .peers
        .iter()
        .map(|peer| projector.project_peer(peer))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let embedded_services = snapshot
        .embedded_services
        .iter()
        .map(|service| projector.project_embedded_service(service))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let recent_activity = snapshot
        .recent_activity
        .iter()
        .map(|activity| projector.project_activity(activity))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let exit_selections = snapshot
        .exit_selections
        .iter()
        .filter_map(|selection| projector.project_exit_selection(selection))
        .collect::<Vec<_>>();

    Ok(ProjectedNodeSnapshot {
        revision: snapshot.revision,
        lifecycle: snapshot.lifecycle.clone(),
        control_health: snapshot.control_health,
        identity,
        configuration: owner.then(|| snapshot.configuration.clone()),
        exit_node_capabilities: snapshot.exit_node_capabilities.clone(),
        local_exit: snapshot.local_exit.clone(),
        file_capability: snapshot.file_capability.clone(),
        capabilities: snapshot.capabilities.clone(),
        permissions: snapshot.permissions.clone(),
        access_control: if owner {
            snapshot.access_control.clone()
        } else {
            NodeAccessControlSnapshot::default()
        },
        embedded_services,
        ui_mode: if owner { snapshot.ui_mode } else { None },
        tun_capabilities: owner.then(|| snapshot.tun_capabilities.clone()),
        interfaces: projector.project_interfaces()?,
        interface_problems: if owner {
            snapshot.interface_problems.clone()
        } else {
            Vec::new()
        },
        source_read_failures: if owner {
            snapshot.source_read_failures.clone()
        } else {
            Vec::new()
        },
        routing_summaries: if owner {
            snapshot.routing_summaries.clone()
        } else {
            Vec::new()
        },
        traffic_routing_page: owner
            .then(|| snapshot.traffic_routing_page.clone())
            .flatten(),
        traffic_session: snapshot.traffic_session.clone(),
        traffic_exit_name: owner.then(|| snapshot.traffic_exit_name.clone()).flatten(),
        network_profiles: snapshot.network_profiles.clone(),
        exit_selections,
        exit_node_regions: snapshot.exit_node_regions.clone(),
        memberships: if owner {
            snapshot.memberships.clone()
        } else {
            Vec::new()
        },
        discovery_index: snapshot.discovery_index.clone(),
        networks,
        peers,
        connections: if owner {
            snapshot.connections.clone()
        } else {
            Vec::new()
        },
        relay_connections: if owner {
            snapshot.relay_connections.clone()
        } else {
            Vec::new()
        },
        recent_activity,
        logs: if owner {
            snapshot.logs.clone()
        } else {
            Vec::new()
        },
        last_error: owner.then(|| snapshot.last_error.clone()).flatten(),
        topology: projector.project_topology()?,
    })
}

fn merge_topology(target: &mut TopologySnapshot, source: TopologySnapshot) {
    target.truncated |= source.truncated;
    target.boundaries.extend(source.boundaries);
    target.clusters.extend(source.clusters);

    for node in source.nodes {
        if let Some(existing) = target
            .nodes
            .iter_mut()
            .find(|existing| existing.node_id == node.node_id)
        {
            let existing_networks = existing
                .networks
                .iter()
                .map(|network| network.network_id.clone())
                .collect::<BTreeSet<_>>();
            existing.networks.extend(
                node.networks
                    .into_iter()
                    .filter(|network| !existing_networks.contains(&network.network_id)),
            );
            existing.capabilities.extend(node.capabilities);
            existing.capabilities.sort();
            existing.capabilities.dedup();
            if node.health.severity() > existing.health.severity() {
                existing.health = node.health;
            }
            if existing.display_name.is_none() {
                existing.display_name = node.display_name;
            }
        } else {
            target.nodes.push(node);
        }
    }

    for connection in source.connections {
        if let Some(existing) = target
            .connections
            .iter_mut()
            .find(|existing| existing.connection_id == connection.connection_id)
        {
            existing.networks.extend(connection.networks);
            existing.networks.sort();
            existing.networks.dedup();
            existing.observed_at_unix_ms = existing
                .observed_at_unix_ms
                .max(connection.observed_at_unix_ms);
        } else {
            target.connections.push(connection);
        }
    }
}
