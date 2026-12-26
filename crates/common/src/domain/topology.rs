//! Single topology model shared by Tauri, WebUI and Android.
//!
//! The topology is derived data: it never owns membership identity and it can
//! always be rebuilt from the authoritative roster plus live session
//! observations. Four invariants are enforced here so every surface renders the
//! same graph:
//!
//! * one node object per `NodeId`, even when the node belongs to many networks;
//! * one connection object per unordered node pair, carrying every network that
//!   observed the link;
//! * only nodes reachable through a network the viewer may see are projected,
//!   and oversized networks are aggregated instead of dumped;
//! * a connection whose observations have gone stale is never reported as an
//!   active link.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::capability::CapabilityKind;
use super::ids::{ContentHash, NetworkId, NodeId};
use super::membership::{
    MembershipRole, NetworkMemberOnlineState, NetworkMemberPresence, NetworkMemberStatus,
};
use super::{DomainError, DomainResult};

/// Above this many members a network is aggregated until the viewer expands it.
pub const MAX_VISIBLE_MEMBERS_PER_NETWORK: usize = 64;
/// A connection observation older than this is stale, never "active".
pub const CONNECTION_STALE_AFTER_MS: u64 = 60_000;
/// Fixed angular slots keep anchors and node positions stable across refreshes.
pub const ANCHOR_SLOTS: u16 = 12;
pub const NODE_SLOTS_PER_RING: u16 = 16;

/// Aggregated node health. `Unknown` is deliberately distinct from `Healthy`
/// so a surface can never claim a healthy node it has not observed.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TopologyNodeHealth {
    Healthy,
    Unknown,
    Degraded,
    Unreachable,
}

impl TopologyNodeHealth {
    /// Larger is worse. Aggregation uses the maximum across networks.
    pub fn severity(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Unknown => 1,
            Self::Degraded => 2,
            Self::Unreachable => 3,
        }
    }

    pub fn from_member(status: NetworkMemberStatus, presence: NetworkMemberPresence) -> Self {
        match status {
            NetworkMemberStatus::Degraded => Self::Degraded,
            NetworkMemberStatus::Suspended => Self::Unreachable,
            NetworkMemberStatus::Active => match presence.state {
                NetworkMemberOnlineState::Online => Self::Healthy,
                NetworkMemberOnlineState::Offline => Self::Unreachable,
                NetworkMemberOnlineState::Unknown => Self::Unknown,
            },
            NetworkMemberStatus::Approved
            | NetworkMemberStatus::Pending
            | NetworkMemberStatus::Exited
            | NetworkMemberStatus::Removed
            | NetworkMemberStatus::Expired => Self::Unknown,
        }
    }
}

/// Link state as observed, not as assumed. `Stale` is terminal for rendering
/// purposes: it never counts as an active link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyConnectionState {
    Active,
    Idle,
    Stale,
}

/// Who is asking. Only networks in `visible_networks` contribute node
/// identities to the projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyViewer {
    pub node_id: NodeId,
    pub visible_networks: BTreeSet<NetworkId>,
}

impl TopologyViewer {
    pub fn new(node_id: NodeId, visible_networks: impl IntoIterator<Item = NetworkId>) -> Self {
        Self {
            node_id,
            visible_networks: visible_networks.into_iter().collect(),
        }
    }
}

/// One roster member as the server is allowed to expose it to this viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyMemberInput {
    pub node_id: NodeId,
    pub display_name: Option<String>,
    pub avatar: Option<String>,
    pub role: MembershipRole,
    pub status: NetworkMemberStatus,
    pub presence: NetworkMemberPresence,
    pub capabilities: Vec<CapabilityKind>,
}

impl TopologyMemberInput {
    pub fn new(node_id: NodeId, role: MembershipRole) -> Self {
        Self {
            node_id,
            display_name: None,
            avatar: None,
            role,
            status: NetworkMemberStatus::Approved,
            presence: NetworkMemberPresence::unknown(),
            capabilities: Vec::new(),
        }
    }

    pub fn with_display_name(mut self, display_name: impl Into<String>) -> Self {
        self.display_name = Some(display_name.into());
        self
    }

    pub fn with_avatar(mut self, avatar: impl Into<String>) -> Self {
        self.avatar = Some(avatar.into());
        self
    }

    pub fn with_status(mut self, status: NetworkMemberStatus) -> Self {
        self.status = status;
        self
    }

    pub fn with_presence(mut self, presence: NetworkMemberPresence) -> Self {
        self.presence = presence;
        self
    }

    pub fn with_capabilities(
        mut self,
        capabilities: impl IntoIterator<Item = CapabilityKind>,
    ) -> Self {
        self.capabilities = capabilities.into_iter().collect();
        self
    }

    /// Pending, exited, removed and expired identities are not part of the
    /// network graph and are therefore never projected.
    fn is_graph_member(&self) -> bool {
        matches!(
            self.status,
            NetworkMemberStatus::Approved
                | NetworkMemberStatus::Active
                | NetworkMemberStatus::Degraded
                | NetworkMemberStatus::Suspended
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyNetworkInput {
    pub network_id: NetworkId,
    pub name: String,
    pub members: Vec<TopologyMemberInput>,
}

impl TopologyNetworkInput {
    pub fn new(network_id: NetworkId, name: impl Into<String>) -> Self {
        Self {
            network_id,
            name: name.into(),
            members: Vec::new(),
        }
    }

    pub fn with_member(mut self, member: TopologyMemberInput) -> Self {
        self.members.push(member);
        self
    }

    pub fn with_members(mut self, members: impl IntoIterator<Item = TopologyMemberInput>) -> Self {
        self.members.extend(members);
        self
    }
}

/// How traffic between two nodes is currently carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyPath {
    Direct,
    Relay,
}

/// A single observation of a data-plane link. Observations are deduplicated by
/// unordered node pair at build time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyLinkObservation {
    pub from: NodeId,
    pub to: NodeId,
    pub network_id: NetworkId,
    pub observed_at_unix_ms: u64,
    pub active: bool,
    pub path: Option<TopologyPath>,
    pub relay_node_id: Option<NodeId>,
}

impl TopologyLinkObservation {
    pub fn new(
        from: NodeId,
        to: NodeId,
        network_id: NetworkId,
        observed_at_unix_ms: u64,
        active: bool,
    ) -> Self {
        Self {
            from,
            to,
            network_id,
            observed_at_unix_ms,
            active,
            path: None,
            relay_node_id: None,
        }
    }

    pub fn with_path(mut self, path: TopologyPath) -> Self {
        self.path = Some(path);
        self
    }

    pub fn with_relay(mut self, relay_node_id: NodeId) -> Self {
        self.path = Some(TopologyPath::Relay);
        self.relay_node_id = Some(relay_node_id);
        self
    }
}

/// Accumulates authoritative roster data plus live observations and projects
/// them into a privacy-filtered, deterministic snapshot.
#[derive(Debug, Clone)]
pub struct TopologyBuilder {
    viewer: TopologyViewer,
    revision: u64,
    generated_at_unix_ms: u64,
    max_visible_members_per_network: usize,
    expanded_networks: BTreeSet<NetworkId>,
    networks: BTreeMap<NetworkId, TopologyNetworkInput>,
    links: Vec<TopologyLinkObservation>,
}

impl TopologyBuilder {
    pub fn new(viewer: TopologyViewer, revision: u64, generated_at_unix_ms: u64) -> Self {
        Self {
            viewer,
            revision,
            generated_at_unix_ms,
            max_visible_members_per_network: MAX_VISIBLE_MEMBERS_PER_NETWORK,
            expanded_networks: BTreeSet::new(),
            networks: BTreeMap::new(),
            links: Vec::new(),
        }
    }

    pub fn with_visible_member_limit(mut self, limit: usize) -> Self {
        self.max_visible_members_per_network = limit.max(1);
        self
    }

    /// On-demand expansion: a network listed here is never aggregated.
    pub fn expand_network(mut self, network_id: NetworkId) -> Self {
        self.expanded_networks.insert(network_id);
        self
    }

    pub fn add_network(mut self, network: TopologyNetworkInput) -> Self {
        self.networks.insert(network.network_id.clone(), network);
        self
    }

    pub fn observe_link(mut self, observation: TopologyLinkObservation) -> Self {
        self.links.push(observation);
        self
    }

    pub fn viewer(&self) -> &TopologyViewer {
        &self.viewer
    }

    pub fn build(self) -> DomainResult<TopologySnapshot> {
        let mut boundaries = Vec::new();
        let mut clusters = Vec::new();
        // `node_id -> (display name, avatar, per-network entries)`
        let mut nodes: BTreeMap<NodeId, (Option<String>, Option<String>, Vec<TopologyNodeNetwork>)> =
            BTreeMap::new();
        let mut visible_networks = BTreeSet::new();

        for network in self.networks.values() {
            if !self.viewer.visible_networks.contains(&network.network_id) {
                // Fail closed: an invisible network contributes neither
                // identities nor counts.
                continue;
            }
            visible_networks.insert(network.network_id.clone());
            let mut members: Vec<&TopologyMemberInput> = network
                .members
                .iter()
                .filter(|member| member.is_graph_member())
                .collect();
            members.sort_by(|left, right| left.node_id.cmp(&right.node_id));
            if members
                .windows(2)
                .any(|pair| pair[0].node_id == pair[1].node_id)
            {
                return Err(DomainError::invariant(
                    "topology network contains duplicate members",
                ));
            }
            let total = members.len();
            let show_all = total <= self.max_visible_members_per_network
                || self.expanded_networks.contains(&network.network_id);
            let visible: Vec<&TopologyMemberInput> = if show_all {
                members
            } else {
                let (shown, hidden) = members.split_at(self.max_visible_members_per_network);
                clusters.push(TopologyCluster {
                    network_id: network.network_id.clone(),
                    hidden_member_count: hidden.len() as u32,
                    sample: hidden
                        .iter()
                        .take(3)
                        .map(|member| member.node_id.clone())
                        .collect(),
                    expandable: true,
                });
                shown.to_vec()
            };
            let mut capabilities = BTreeSet::new();
            let mut viewer_role = None;
            for member in &visible {
                capabilities.extend(member.capabilities.iter().copied());
                if member.node_id == self.viewer.node_id {
                    viewer_role = Some(member.role);
                }
            }
            boundaries.push(TopologyBoundary {
                network_id: network.network_id.clone(),
                name: network.name.clone(),
                member_count: total as u32,
                visible_member_count: visible.len() as u32,
                viewer_role,
                capabilities: capabilities.into_iter().collect(),
            });
            for member in visible {
                let entry = nodes
                    .entry(member.node_id.clone())
                    .or_insert_with(|| (None, None, Vec::new()));
                if entry.0.is_none() {
                    entry.0 = member
                        .display_name
                        .clone()
                        .filter(|name| !name.trim().is_empty());
                }
                if entry.1.is_none() {
                    entry.1 = member
                        .avatar
                        .clone()
                        .filter(|avatar| !avatar.trim().is_empty());
                }
                entry.2.push(TopologyNodeNetwork {
                    network_id: network.network_id.clone(),
                    role: member.role,
                    status: member.status,
                    presence: member.presence.clone(),
                    health: TopologyNodeHealth::from_member(member.status, member.presence.clone()),
                    capabilities: sorted_capabilities(&member.capabilities),
                });
            }
        }

        let mut projected = Vec::with_capacity(nodes.len());
        for (node_id, (display_name, avatar, mut entries)) in nodes {
            entries.sort_by(|left, right| left.network_id.cmp(&right.network_id));
            let mut capabilities = BTreeSet::new();
            for entry in &entries {
                capabilities.extend(entry.capabilities.iter().copied());
            }
            let health = entries
                .iter()
                .map(|entry| entry.health)
                .max_by_key(|health| health.severity())
                .unwrap_or(TopologyNodeHealth::Unknown);
            projected.push(TopologyNode {
                is_self: node_id == self.viewer.node_id,
                node_id,
                display_name,
                avatar,
                capabilities: capabilities.into_iter().collect(),
                health,
                networks: entries,
            });
        }

        let mut connections = BTreeMap::<ContentHash, TopologyConnection>::new();
        for observation in &self.links {
            if !visible_networks.contains(&observation.network_id) {
                continue;
            }
            let (from, to) = canonical_pair(&observation.from, &observation.to);
            if !projected.iter().any(|node| node.node_id == *from)
                || !projected.iter().any(|node| node.node_id == *to)
            {
                // Privacy: a link to an unprojected node is not rendered.
                continue;
            }
            let connection_id = connection_id(from, to);
            let fresh = self
                .generated_at_unix_ms
                .saturating_sub(observation.observed_at_unix_ms)
                <= CONNECTION_STALE_AFTER_MS;
            let entry =
                connections
                    .entry(connection_id.clone())
                    .or_insert_with(|| TopologyConnection {
                        connection_id,
                        from: from.clone(),
                        to: to.clone(),
                        networks: Vec::new(),
                        state: TopologyConnectionState::Stale,
                        observed_at_unix_ms: None,
                        path: None,
                        relay_node_id: None,
                    });
            if !entry.networks.contains(&observation.network_id) {
                entry.networks.push(observation.network_id.clone());
                entry.networks.sort();
            }
            let fresher = entry
                .observed_at_unix_ms
                .is_none_or(|current| observation.observed_at_unix_ms >= current);
            if fresher {
                entry.path = observation.path;
                entry.relay_node_id = match observation.path {
                    Some(TopologyPath::Relay) => observation.relay_node_id.clone(),
                    _ => None,
                };
            }
            entry.observed_at_unix_ms = Some(
                entry
                    .observed_at_unix_ms
                    .map_or(observation.observed_at_unix_ms, |current| {
                        current.max(observation.observed_at_unix_ms)
                    }),
            );
            let next = if fresh && observation.active {
                TopologyConnectionState::Active
            } else if fresh {
                TopologyConnectionState::Idle
            } else {
                TopologyConnectionState::Stale
            };
            entry.state = match (entry.state, next) {
                (TopologyConnectionState::Active, _) | (_, TopologyConnectionState::Active) => {
                    TopologyConnectionState::Active
                }
                (TopologyConnectionState::Idle, _) | (_, TopologyConnectionState::Idle) => {
                    TopologyConnectionState::Idle
                }
                _ => TopologyConnectionState::Stale,
            };
        }

        Ok(TopologySnapshot {
            revision: self.revision,
            generated_at_unix_ms: self.generated_at_unix_ms,
            viewer: self.viewer.node_id,
            truncated: !clusters.is_empty(),
            boundaries,
            nodes: projected,
            connections: connections.into_values().collect(),
            clusters,
        })
    }
}

fn canonical_pair<'a>(left: &'a NodeId, right: &'a NodeId) -> (&'a NodeId, &'a NodeId) {
    if left <= right {
        (left, right)
    } else {
        (right, left)
    }
}

fn connection_id(from: &NodeId, to: &NodeId) -> ContentHash {
    ContentHash::from_bytes(format!("{from}|{to}").as_bytes())
}

fn sorted_capabilities(capabilities: &[CapabilityKind]) -> Vec<CapabilityKind> {
    capabilities
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// One network boundary. `member_count` is the authoritative count, while
/// `visible_member_count` reflects aggregation so a surface can explain it.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TopologyBoundary {
    pub network_id: NetworkId,
    pub name: String,
    pub member_count: u32,
    pub visible_member_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_role: Option<MembershipRole>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityKind>,
}

/// The node's relationship with one visible network.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TopologyNodeNetwork {
    pub network_id: NetworkId,
    pub role: MembershipRole,
    pub status: NetworkMemberStatus,
    pub presence: NetworkMemberPresence,
    pub health: TopologyNodeHealth,
    #[serde(default)]
    pub capabilities: Vec<CapabilityKind>,
}

/// Exactly one entry per `NodeId`, regardless of how many networks it joins.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TopologyNode {
    pub node_id: NodeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    pub is_self: bool,
    pub health: TopologyNodeHealth,
    #[serde(default)]
    pub capabilities: Vec<CapabilityKind>,
    /// Sorted by network id so both UIs render the same order.
    pub networks: Vec<TopologyNodeNetwork>,
}

impl TopologyNode {
    pub fn belongs_to(&self, network_id: &NetworkId) -> bool {
        self.networks
            .iter()
            .any(|network| &network.network_id == network_id)
    }

    pub fn role_in(&self, network_id: &NetworkId) -> Option<MembershipRole> {
        self.networks
            .iter()
            .find(|network| &network.network_id == network_id)
            .map(|network| network.role)
    }
}

/// One unordered node pair, with every network that observed it.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TopologyConnection {
    pub connection_id: ContentHash,
    pub from: NodeId,
    pub to: NodeId,
    #[serde(default)]
    pub networks: Vec<NetworkId>,
    pub state: TopologyConnectionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_unix_ms: Option<u64>,
    /// Data path of the freshest observation: direct or relayed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<TopologyPath>,
    /// Node currently relaying this connection, when the path is relayed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_node_id: Option<NodeId>,
}

/// Aggregated remainder of an oversized network.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TopologyCluster {
    pub network_id: NetworkId,
    pub hidden_member_count: u32,
    #[serde(default)]
    pub sample: Vec<NodeId>,
    pub expandable: bool,
}

/// Server-owned, privacy-filtered topology projection.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TopologySnapshot {
    pub revision: u64,
    pub generated_at_unix_ms: u64,
    pub viewer: NodeId,
    pub truncated: bool,
    pub boundaries: Vec<TopologyBoundary>,
    pub nodes: Vec<TopologyNode>,
    pub connections: Vec<TopologyConnection>,
    #[serde(default)]
    pub clusters: Vec<TopologyCluster>,
}

impl TopologySnapshot {
    pub fn node(&self, node_id: &NodeId) -> Option<&TopologyNode> {
        self.nodes.iter().find(|node| &node.node_id == node_id)
    }

    pub fn node_ids(&self) -> Vec<NodeId> {
        self.nodes.iter().map(|node| node.node_id.clone()).collect()
    }

    pub fn boundary(&self, network_id: &NetworkId) -> Option<&TopologyBoundary> {
        self.boundaries
            .iter()
            .find(|boundary| &boundary.network_id == network_id)
    }

    /// Only links that are currently active. Stale and idle links must never be
    /// drawn as live paths.
    pub fn active_connections(&self) -> Vec<&TopologyConnection> {
        self.connections
            .iter()
            .filter(|connection| connection.state == TopologyConnectionState::Active)
            .collect()
    }

    /// Deterministic layout for the current snapshot.
    pub fn layout(&self, viewport: TopologyViewport) -> TopologyLayout {
        let mut anchors = Vec::new();
        for (position, boundary) in self.boundaries.iter().enumerate() {
            let slot = position as u16;
            let (x, y) = anchor_position(viewport, slot);
            anchors.push(TopologyAnchor {
                network_id: boundary.network_id.clone(),
                slot,
                x,
                y,
            });
        }
        let mut next_slot: BTreeMap<NetworkId, u16> = BTreeMap::new();
        let mut placements = Vec::new();
        for node in &self.nodes {
            let Some(anchor) = primary_anchor(&anchors, node) else {
                continue;
            };
            let slot = next_slot.entry(anchor.network_id.clone()).or_insert(0);
            let placement_slot = *slot;
            *slot += 1;
            let (x, y) = node_position(Some(anchor), placement_slot);
            placements.push(TopologyPlacement {
                node_id: node.node_id.clone(),
                anchor_network_id: anchor.network_id.clone(),
                slot: placement_slot,
                x,
                y,
            });
        }
        TopologyLayout {
            viewport,
            anchors,
            placements,
        }
    }

    /// Incremental layout: retained nodes keep their anchor slot and node slot,
    /// so a refresh never moves or duplicates an existing object. Only new
    /// nodes take a free slot and only new boundaries take a free anchor slot.
    pub fn layout_preserving(
        &self,
        previous: &TopologyLayout,
        viewport: TopologyViewport,
    ) -> TopologyLayout {
        let mut anchors = Vec::new();
        let mut used_anchor_slots = BTreeSet::new();
        for previous_anchor in &previous.anchors {
            if self.boundary(&previous_anchor.network_id).is_some() {
                used_anchor_slots.insert(previous_anchor.slot);
                anchors.push(TopologyAnchor {
                    network_id: previous_anchor.network_id.clone(),
                    slot: previous_anchor.slot,
                    ..anchor_positioned(viewport, previous_anchor.slot, &previous_anchor.network_id)
                });
            }
        }
        for boundary in &self.boundaries {
            if anchors
                .iter()
                .any(|anchor| anchor.network_id == boundary.network_id)
            {
                continue;
            }
            let slot = (0..=u16::MAX)
                .find(|slot| !used_anchor_slots.contains(slot))
                .unwrap_or(0);
            used_anchor_slots.insert(slot);
            anchors.push(anchor_positioned(viewport, slot, &boundary.network_id));
        }
        anchors.sort_by(|left, right| left.network_id.cmp(&right.network_id));

        let mut used_slots: BTreeMap<NetworkId, BTreeSet<u16>> = BTreeMap::new();
        let mut placements = Vec::new();
        for node in &self.nodes {
            let previous_placement = previous
                .placements
                .iter()
                .find(|placement| placement.node_id == node.node_id);
            let anchor_network_id = match previous_placement {
                Some(placement) if self.boundary(&placement.anchor_network_id).is_some() => {
                    placement.anchor_network_id.clone()
                }
                _ => match primary_anchor(&anchors, node) {
                    Some(anchor) => anchor.network_id.clone(),
                    None => continue,
                },
            };
            let slot = match previous_placement {
                Some(placement)
                    if placement.anchor_network_id == anchor_network_id
                        && !used_slots
                            .get(&anchor_network_id)
                            .is_some_and(|slots| slots.contains(&placement.slot)) =>
                {
                    placement.slot
                }
                _ => {
                    let slots = used_slots.entry(anchor_network_id.clone()).or_default();
                    (0..=u16::MAX)
                        .find(|candidate| !slots.contains(candidate))
                        .unwrap_or(0)
                }
            };
            used_slots
                .entry(anchor_network_id.clone())
                .or_default()
                .insert(slot);
            let anchor = anchors
                .iter()
                .find(|anchor| anchor.network_id == anchor_network_id);
            let (x, y) = match anchor {
                Some(anchor) => node_position(Some(anchor), slot),
                None => (
                    (viewport.width / 2.0).round() as i32,
                    (viewport.height / 2.0).round() as i32,
                ),
            };
            placements.push(TopologyPlacement {
                node_id: node.node_id.clone(),
                anchor_network_id,
                slot,
                x,
                y,
            });
        }
        TopologyLayout {
            viewport,
            anchors,
            placements,
        }
    }

    /// Selection survives a refresh only while the node still exists.
    pub fn retain_selection(&self, selected: Option<&NodeId>) -> Option<NodeId> {
        selected
            .filter(|node_id| self.node(node_id).is_some())
            .cloned()
    }

    /// The same filter vocabulary as the member list, applied to the projected
    /// graph so a search result is identical in both surfaces.
    pub fn query(&self, query: &TopologyQuery) -> Vec<&TopologyNode> {
        let needle = query.search.trim().to_lowercase();
        self.nodes
            .iter()
            .filter(|node| {
                if !query.roles.is_empty()
                    && !node
                        .networks
                        .iter()
                        .any(|network| query.roles.contains(&network.role))
                {
                    return false;
                }
                if !query.capabilities.is_empty()
                    && !query
                        .capabilities
                        .iter()
                        .any(|capability| node.capabilities.contains(capability))
                {
                    return false;
                }
                if !query.health.is_empty() && !query.health.contains(&node.health) {
                    return false;
                }
                if let Some(network_id) = &query.network_id {
                    if !node.belongs_to(network_id) {
                        return false;
                    }
                }
                if needle.is_empty() {
                    return true;
                }
                node.display_name
                    .as_deref()
                    .map(|name| name.to_lowercase().contains(&needle))
                    .unwrap_or(false)
                    || node.node_id.as_str().to_lowercase().starts_with(&needle)
            })
            .collect()
    }

    /// Incremental diff between two revisions of the same projection.
    pub fn diff(&self, previous: &TopologySnapshot) -> TopologyDiff {
        let previous_nodes: BTreeMap<&NodeId, &TopologyNode> = previous
            .nodes
            .iter()
            .map(|node| (&node.node_id, node))
            .collect();
        let current_nodes: BTreeMap<&NodeId, &TopologyNode> = self
            .nodes
            .iter()
            .map(|node| (&node.node_id, node))
            .collect();
        let mut diff = TopologyDiff {
            base_revision: previous.revision,
            revision: self.revision,
            added_nodes: current_nodes
                .keys()
                .filter(|node| !previous_nodes.contains_key(**node))
                .map(|node| (*node).clone())
                .collect(),
            updated_nodes: current_nodes
                .iter()
                .filter(|(node_id, node)| {
                    previous_nodes
                        .get(*node_id)
                        .is_some_and(|previous| previous != *node)
                })
                .map(|(node_id, _)| (*node_id).clone())
                .collect(),
            removed_nodes: previous_nodes
                .keys()
                .filter(|node| !current_nodes.contains_key(**node))
                .map(|node| (*node).clone())
                .collect(),
            added_connections: Vec::new(),
            updated_connections: Vec::new(),
            removed_connections: Vec::new(),
            added_boundaries: Vec::new(),
            removed_boundaries: Vec::new(),
            unchanged_node_count: 0,
        };
        diff.unchanged_node_count = current_nodes
            .len()
            .saturating_sub(diff.added_nodes.len() + diff.updated_nodes.len())
            as u32;
        let previous_connections: BTreeMap<&ContentHash, &TopologyConnection> = previous
            .connections
            .iter()
            .map(|connection| (&connection.connection_id, connection))
            .collect();
        let current_connections: BTreeMap<&ContentHash, &TopologyConnection> = self
            .connections
            .iter()
            .map(|connection| (&connection.connection_id, connection))
            .collect();
        for (connection_id, connection) in &current_connections {
            match previous_connections.get(*connection_id) {
                None => diff.added_connections.push((*connection_id).clone()),
                Some(previous) if *previous != *connection => {
                    diff.updated_connections.push((*connection_id).clone())
                }
                Some(_) => {}
            }
        }
        for connection_id in previous_connections.keys() {
            if !current_connections.contains_key(*connection_id) {
                diff.removed_connections.push((*connection_id).clone());
            }
        }
        let previous_boundaries: BTreeSet<&NetworkId> = previous
            .boundaries
            .iter()
            .map(|boundary| &boundary.network_id)
            .collect();
        let current_boundaries: BTreeSet<&NetworkId> = self
            .boundaries
            .iter()
            .map(|boundary| &boundary.network_id)
            .collect();
        diff.added_boundaries = current_boundaries
            .difference(&previous_boundaries)
            .map(|network| (*network).clone())
            .collect();
        diff.removed_boundaries = previous_boundaries
            .difference(&current_boundaries)
            .map(|network| (*network).clone())
            .collect();
        diff
    }
}

#[derive(Debug, Clone, Copy, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct TopologyViewport {
    pub width: f32,
    pub height: f32,
}

impl TopologyViewport {
    pub fn new(width: f32, height: f32) -> Self {
        Self { width, height }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TopologyAnchor {
    pub network_id: NetworkId,
    pub slot: u16,
    pub x: i32,
    pub y: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TopologyPlacement {
    pub node_id: NodeId,
    pub anchor_network_id: NetworkId,
    pub slot: u16,
    pub x: i32,
    pub y: i32,
}

#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct TopologyLayout {
    pub viewport: TopologyViewport,
    pub anchors: Vec<TopologyAnchor>,
    pub placements: Vec<TopologyPlacement>,
}

impl TopologyLayout {
    pub fn placement(&self, node_id: &NodeId) -> Option<&TopologyPlacement> {
        self.placements
            .iter()
            .find(|placement| &placement.node_id == node_id)
    }
}

fn anchor_position(viewport: TopologyViewport, slot: u16) -> (i32, i32) {
    let ring = (slot / ANCHOR_SLOTS) as f32;
    let index = (slot % ANCHOR_SLOTS) as f32;
    let radius_x = viewport.width * (0.34 + ring * 0.16);
    let radius_y = viewport.height * (0.32 + ring * 0.16);
    let angle = std::f32::consts::TAU * index / ANCHOR_SLOTS as f32 - std::f32::consts::FRAC_PI_2;
    (
        (viewport.width / 2.0 + radius_x * angle.cos()).round() as i32,
        (viewport.height / 2.0 + radius_y * angle.sin()).round() as i32,
    )
}

fn anchor_positioned(
    viewport: TopologyViewport,
    slot: u16,
    network_id: &NetworkId,
) -> TopologyAnchor {
    let (x, y) = anchor_position(viewport, slot);
    TopologyAnchor {
        network_id: network_id.clone(),
        slot,
        x,
        y,
    }
}

fn anchors_slot<'a>(
    anchors: &'a [TopologyAnchor],
    network_id: &NetworkId,
) -> Option<&'a TopologyAnchor> {
    anchors
        .iter()
        .find(|anchor| &anchor.network_id == network_id)
}

/// Nodes are grouped by their first (sorted) network so a multi-network node is
/// still drawn exactly once.
fn primary_anchor<'a>(
    anchors: &'a [TopologyAnchor],
    node: &TopologyNode,
) -> Option<&'a TopologyAnchor> {
    for network in &node.networks {
        if let Some(anchor) = anchors_slot(anchors, &network.network_id) {
            return Some(anchor);
        }
    }
    None
}

fn node_position(anchor: Option<&TopologyAnchor>, slot: u16) -> (i32, i32) {
    let (base_x, base_y) = anchor.map_or((0, 0), |anchor| (anchor.x, anchor.y));
    let ring = (slot / NODE_SLOTS_PER_RING) as f32;
    let index = (slot % NODE_SLOTS_PER_RING) as f32;
    let radius = 56.0 + ring * 30.0;
    let angle =
        std::f32::consts::TAU * index / NODE_SLOTS_PER_RING as f32 - std::f32::consts::FRAC_PI_2;
    (
        base_x + (radius * angle.cos()).round() as i32,
        base_y + (radius * angle.sin()).round() as i32,
    )
}

/// Shared query vocabulary for the topology and the member list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopologyQuery {
    pub search: String,
    pub roles: Vec<MembershipRole>,
    pub capabilities: Vec<CapabilityKind>,
    pub health: Vec<TopologyNodeHealth>,
    pub network_id: Option<NetworkId>,
}

impl TopologyQuery {
    pub fn search(mut self, search: impl Into<String>) -> Self {
        self.search = search.into();
        self
    }

    pub fn with_network(mut self, network_id: NetworkId) -> Self {
        self.network_id = Some(network_id);
        self
    }

    pub fn with_roles(mut self, roles: impl IntoIterator<Item = MembershipRole>) -> Self {
        self.roles = roles.into_iter().collect();
        self
    }

    pub fn with_capabilities(
        mut self,
        capabilities: impl IntoIterator<Item = CapabilityKind>,
    ) -> Self {
        self.capabilities = capabilities.into_iter().collect();
        self
    }

    pub fn with_health(mut self, health: impl IntoIterator<Item = TopologyNodeHealth>) -> Self {
        self.health = health.into_iter().collect();
        self
    }
}

/// Incremental difference between two projected revisions.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TopologyDiff {
    pub base_revision: u64,
    pub revision: u64,
    pub added_nodes: Vec<NodeId>,
    pub updated_nodes: Vec<NodeId>,
    pub removed_nodes: Vec<NodeId>,
    pub added_connections: Vec<ContentHash>,
    pub updated_connections: Vec<ContentHash>,
    pub removed_connections: Vec<ContentHash>,
    pub added_boundaries: Vec<NetworkId>,
    pub removed_boundaries: Vec<NetworkId>,
    pub unchanged_node_count: u32,
}
