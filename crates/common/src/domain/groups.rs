//! Static, dynamic and nested network groups.
//!
//! Groups are a pure authorization input: evaluating them never mutates
//! membership identity, never executes user-supplied expressions and never
//! grants access on its own. The catalog resolves every group to a
//! deterministic, explainable `NodeId` set and leaves the final decision to
//! the permission engine, where a matching deny always wins.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::capability::CapabilityKind;
use super::ids::{ContentHash, GroupId, NetworkId, NodeId, SecurityRuleId};
use super::permissions::{
    evaluate_network_permissions, AccessContext, GroupDefinition, GroupKind, NetworkGroup,
    NetworkRole, PermissionDecision, PermissionRequest, PermissionRule, SubjectSelector,
};
use super::{DomainError, DomainResult};

/// Maximum nesting depth for nested groups. The root group counts as depth 1.
pub const MAX_GROUP_NESTING_DEPTH: usize = 8;
/// Hard bound so a network cannot build an unbounded group graph.
pub const MAX_GROUPS_PER_NETWORK: usize = 256;

/// Durable system roles that can never be redefined, renamed or deleted.
///
/// The runtime-only emergency Coordinator role is deliberately absent because
/// it is not a durable network membership.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SystemGroupRole {
    Owner,
    Administrator,
    Member,
}

impl SystemGroupRole {
    pub const ALL: [Self; 3] = [Self::Owner, Self::Administrator, Self::Member];

    pub fn network_role(self) -> NetworkRole {
        match self {
            Self::Owner => NetworkRole::Owner,
            Self::Administrator => NetworkRole::Administrator,
            Self::Member => NetworkRole::Member,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Administrator => "administrator",
            Self::Member => "member",
        }
    }
}

/// Reserved system roles are accepted only as role selectors; a custom group
/// must never shadow their names.
pub const RESERVED_SYSTEM_ROLES: [SystemGroupRole; 3] = SystemGroupRole::ALL;

fn name_is_reserved(name: &str) -> bool {
    let normalized = name.trim().to_ascii_lowercase();
    RESERVED_SYSTEM_ROLES
        .iter()
        .any(|role| role.name() == normalized)
}

/// One roster member as seen by group evaluation. `membership_active` is
/// carried into the access context rather than folded into group membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterMember {
    pub node_id: NodeId,
    pub role: NetworkRole,
    pub capabilities: BTreeSet<CapabilityKind>,
    pub membership_active: bool,
}

impl RosterMember {
    pub fn new(node_id: NodeId, role: NetworkRole) -> Self {
        Self {
            node_id,
            role,
            capabilities: BTreeSet::new(),
            membership_active: true,
        }
    }

    pub fn with_capabilities(
        mut self,
        capabilities: impl IntoIterator<Item = CapabilityKind>,
    ) -> Self {
        self.capabilities = capabilities.into_iter().collect();
        self
    }

    pub fn with_active(mut self, active: bool) -> Self {
        self.membership_active = active;
        self
    }
}

/// Sanitized roster used for deterministic group evaluation. Members are
/// keyed by NodeId, so a group can never hold stale or duplicate identities.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MemberRoster {
    members: BTreeMap<NodeId, RosterMember>,
}

impl MemberRoster {
    pub fn new(members: impl IntoIterator<Item = RosterMember>) -> DomainResult<Self> {
        let mut roster = BTreeMap::new();
        for member in members {
            if roster.insert(member.node_id.clone(), member).is_some() {
                return Err(DomainError::invariant(
                    "member roster contains duplicate nodes",
                ));
            }
        }
        Ok(Self { members: roster })
    }

    pub fn get(&self, node_id: &NodeId) -> Option<&RosterMember> {
        self.members.get(node_id)
    }

    pub fn contains(&self, node_id: &NodeId) -> bool {
        self.members.contains_key(node_id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &RosterMember> {
        self.members.values()
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

/// Deterministic, explainable resolution of a single group.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct GroupEvaluation {
    pub group_id: GroupId,
    pub kind: GroupKind,
    /// Members matched directly by the group's own definition.
    pub direct_members: Vec<NodeId>,
    /// Sorted union of direct and nested members that exist in the roster.
    pub resolved_members: Vec<NodeId>,
    /// For nested members, the child groups that contributed the node.
    pub via: BTreeMap<NodeId, Vec<GroupId>>,
}

/// Per-group member diff produced by a preview.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct GroupMemberChange {
    pub group_id: GroupId,
    pub added_nodes: Vec<NodeId>,
    pub removed_nodes: Vec<NodeId>,
}

/// Serializable projection of a [`PermissionDecision`]. The decision code is
/// kept so a preview can explain why access changed, while the internal layer
/// tag stays out of the wire format.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct AccessDecisionView {
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl AccessDecisionView {
    pub fn from_decision(decision: &PermissionDecision) -> Self {
        match decision {
            PermissionDecision::Allow => Self {
                allowed: true,
                code: None,
            },
            PermissionDecision::Deny { code, .. } => Self {
                allowed: false,
                code: Some(code.clone()),
            },
        }
    }
}

/// Access change for one roster member between two catalog revisions.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct MemberAccessChange {
    pub node_id: NodeId,
    pub before: AccessDecisionView,
    pub after: AccessDecisionView,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupReferenceSource {
    NestedGroup { group_id: GroupId },
    PermissionRule { rule_id: SecurityRuleId },
}

/// A reference that blocks deletion of a group.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct GroupReference {
    pub group_id: GroupId,
    pub source: GroupReferenceSource,
}

/// A single group deletion. A replacement is only honoured for nested group
/// references; permission rules must be updated first so no policy can keep a
/// dangling grant.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct GroupDelete {
    pub group_id: GroupId,
    pub replacement: Option<GroupId>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct GroupChange {
    pub expected_revision: u64,
    #[serde(default)]
    pub upserts: Vec<NetworkGroup>,
    #[serde(default)]
    pub deletes: Vec<GroupDelete>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkGroupEdit {
    Change {
        upserts: Vec<NetworkGroup>,
        deletes: Vec<GroupDelete>,
    },
    Rollback,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkGroupChange {
    pub network_id: NetworkId,
    pub expected_revision: u64,
    pub edit: NetworkGroupEdit,
}

impl NetworkGroupChange {
    pub fn validate(&self) -> DomainResult<()> {
        if self.expected_revision == 0 {
            return Err(DomainError::invalid_value("missing group catalog revision"));
        }
        if let NetworkGroupEdit::Change { upserts, deletes } = &self.edit {
            if upserts.len() + deletes.len() == 0
                || upserts.len() + deletes.len() > MAX_GROUPS_PER_NETWORK * 2
            {
                return Err(DomainError::invalid_value("invalid group change size"));
            }
            for group in upserts {
                if group.network_id != self.network_id {
                    return Err(DomainError::invariant("group belongs to another network"));
                }
                group.validate()?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkGroupState {
    pub catalog: GroupCatalog,
    pub evaluations: Vec<GroupEvaluation>,
    pub available_members: Vec<GroupRosterEntry>,
    pub can_rollback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct GroupRosterEntry {
    pub node_id: NodeId,
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkGroupPreview {
    pub network_id: NetworkId,
    pub changes: GroupChangePreview,
    pub affected_rule_ids: Vec<SecurityRuleId>,
    pub acl_impact: Vec<NetworkGroupAclImpact>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkGroupAclImpact {
    pub node_id: NodeId,
    pub resource: super::ResourceKind,
    pub action: super::PolicyAction,
    pub before: AccessDecisionView,
    pub after: AccessDecisionView,
}

// These JSON-encoded values ride in appended postcard signaling variants, so
// the tagged edit/rule types never change the existing member-directory wire format.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkGroupOperation {
    Read,
    Resolve {
        subject: NodeId,
        group_ids: BTreeSet<GroupId>,
    },
    Preview {
        change: NetworkGroupChange,
        acl: Option<Box<super::NetworkAcl>>,
        local_rules: Vec<PermissionRule>,
    },
    Apply {
        change: NetworkGroupChange,
        acl: Option<Box<super::NetworkAcl>>,
        local_rules: Vec<PermissionRule>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum NetworkGroupReply {
    State(Box<NetworkGroupState>),
    Preview(Box<NetworkGroupPreview>),
    Resolved(ResolvedNetworkGroups),
    Rejected(NetworkGroupError),
}

/// Membership evidence for one authenticated request and its requested IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedNetworkGroups {
    pub network_id: NetworkId,
    pub subject: NodeId,
    pub revision: u64,
    pub access_epoch: u64,
    pub memberships: BTreeMap<GroupId, bool>,
}

impl ResolvedNetworkGroups {
    pub fn groups_for(
        &self,
        network_id: &NetworkId,
        subject: &NodeId,
        required: &BTreeSet<GroupId>,
    ) -> Option<BTreeSet<GroupId>> {
        if self.network_id != *network_id
            || self.subject != *subject
            || self.revision == 0
            || self.access_epoch == 0
            || !required.iter().all(|id| self.memberships.contains_key(id))
        {
            return None;
        }
        Some(
            required
                .iter()
                .filter(|id| self.memberships[*id])
                .cloned()
                .collect(),
        )
    }
}

pub fn referenced_groups<'a>(
    subjects: impl IntoIterator<Item = &'a SubjectSelector>,
) -> BTreeSet<GroupId> {
    subjects
        .into_iter()
        .filter_map(|subject| match subject {
            SubjectSelector::Group(id) => Some(id.clone()),
            _ => None,
        })
        .collect()
}

/// Groups whose membership can affect this request in either policy layer.
pub fn permission_group_references<'a>(
    rules: impl IntoIterator<Item = &'a PermissionRule>,
    grants: impl IntoIterator<Item = &'a super::NetworkAclGrant>,
    action: super::PolicyAction,
    resource: super::ResourceKind,
    now_unix_ms: u64,
) -> BTreeSet<GroupId> {
    let rule_subjects = rules
        .into_iter()
        .filter(|rule| rule.actions.contains(&action) && rule.resources.contains(&resource))
        .flat_map(|rule| &rule.subjects);
    let grant_subjects = grants
        .into_iter()
        .filter(|grant| {
            grant.is_active(now_unix_ms)
                && grant.actions.contains(&action)
                && grant.resources.contains(&resource)
        })
        .flat_map(|grant| &grant.subjects);
    referenced_groups(rule_subjects.chain(grant_subjects))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkGroupError {
    Forbidden,
    Frozen,
    StaleRevision,
    Referenced,
    Unavailable,
    Invalid,
    Cycle,
    DepthLimit,
    UnknownGroup,
}

/// Preview of a prospective group change. Nothing is applied here.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct GroupChangePreview {
    pub base_revision: u64,
    pub candidate_revision: u64,
    pub added_group_ids: Vec<GroupId>,
    pub removed_group_ids: Vec<GroupId>,
    pub updated_group_ids: Vec<GroupId>,
    pub member_changes: Vec<GroupMemberChange>,
    pub permission_impact: Vec<MemberAccessChange>,
    /// Groups change authorization inputs only. Membership identity is never
    /// rewritten, so this is always zero.
    pub identity_changes: u32,
    /// References that must be resolved before the change can be applied.
    pub blocking_references: Vec<GroupReference>,
    pub applicable: bool,
}

/// Result of an atomic apply. The rollback token can restore the previous
/// revision only while the applied revision is still current.
#[derive(Debug, Clone)]
pub struct GroupApplyOutcome {
    pub catalog: GroupCatalog,
    pub preview: GroupChangePreview,
    pub rollback: GroupRollback,
}

#[derive(Debug, Clone)]
pub struct GroupRollback {
    network_id: NetworkId,
    applied_revision: u64,
    applied_digest: ContentHash,
    previous: GroupCatalog,
}

/// Versioned, immutable-per-revision group catalog.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct GroupCatalog {
    pub network_id: NetworkId,
    pub revision: u64,
    #[serde(default)]
    pub groups: Vec<NetworkGroup>,
}

impl GroupCatalog {
    pub fn new(
        network_id: NetworkId,
        revision: u64,
        groups: impl IntoIterator<Item = NetworkGroup>,
    ) -> DomainResult<Self> {
        let mut catalog = Self {
            network_id,
            revision,
            groups: groups.into_iter().collect(),
        };
        catalog
            .groups
            .sort_by(|left, right| left.group_id.cmp(&right.group_id));
        catalog.validate()?;
        Ok(catalog)
    }

    pub fn validate(&self) -> DomainResult<()> {
        if self.revision == 0 {
            return Err(DomainError::invalid_value(
                "group catalog revision must be positive",
            ));
        }
        if self.groups.len() > MAX_GROUPS_PER_NETWORK {
            return Err(DomainError::invariant(
                "group catalog exceeds the per-network limit",
            ));
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for group in &self.groups {
            if group.network_id != self.network_id {
                return Err(DomainError::invariant("group belongs to another network"));
            }
            group.validate()?;
            if name_is_reserved(&group.name) {
                return Err(DomainError::invalid_value(
                    "group name is reserved by a system role",
                ));
            }
            if !ids.insert(&group.group_id) {
                return Err(DomainError::invariant("duplicate group id"));
            }
            let normalized = group.name.trim().to_ascii_lowercase();
            if !names.insert(normalized) {
                return Err(DomainError::invariant("duplicate group name"));
            }
        }
        self.validate_references()
    }

    fn validate_references(&self) -> DomainResult<()> {
        let by_id: BTreeMap<&GroupId, &NetworkGroup> = self
            .groups
            .iter()
            .map(|group| (&group.group_id, group))
            .collect();
        for group in &self.groups {
            let mut stack = Vec::new();
            self.visit(&by_id, &group.group_id, 1, &mut stack)?;
        }
        Ok(())
    }

    fn visit<'a>(
        &self,
        by_id: &BTreeMap<&'a GroupId, &'a NetworkGroup>,
        group_id: &'a GroupId,
        depth: usize,
        stack: &mut Vec<&'a GroupId>,
    ) -> DomainResult<()> {
        if depth > MAX_GROUP_NESTING_DEPTH {
            return Err(DomainError::new(
                "domain.group_depth_exceeded",
                "nested group depth exceeds the limit",
            ));
        }
        if stack.contains(&group_id) {
            return Err(DomainError::new(
                "domain.group_cycle",
                "nested groups must not form a cycle",
            ));
        }
        let group = by_id.get(group_id).ok_or_else(|| {
            DomainError::new(
                "domain.group_unknown_reference",
                "nested group references an unknown group",
            )
        })?;
        if let GroupDefinition::Nested { members } = &group.definition {
            stack.push(group_id);
            for child in members {
                self.visit(by_id, child, depth + 1, stack)?;
            }
            stack.pop();
        }
        Ok(())
    }

    pub fn group(&self, group_id: &GroupId) -> Option<&NetworkGroup> {
        self.groups.iter().find(|group| &group.group_id == group_id)
    }

    pub fn content_hash(&self) -> DomainResult<ContentHash> {
        let bytes = serde_json::to_vec(self)
            .map_err(|_| DomainError::invalid_value("group catalog cannot be encoded"))?;
        Ok(ContentHash::from_bytes(&bytes))
    }

    /// Resolve one group against the current roster. Nested groups are
    /// resolved recursively with cycle and depth checks at evaluation time as
    /// well, so no code path can loop forever.
    pub fn evaluate(
        &self,
        group_id: &GroupId,
        roster: &MemberRoster,
    ) -> DomainResult<GroupEvaluation> {
        let mut memo = BTreeMap::new();
        let mut stack = Vec::new();
        let resolved = self.resolve(group_id, roster, &mut memo, &mut stack, 1)?;
        let group = self.group(group_id).ok_or_else(|| {
            DomainError::new(
                "domain.group_unknown_reference",
                "group does not exist in this catalog",
            )
        })?;
        let direct_members = self.direct_members(group, roster);
        let mut via: BTreeMap<NodeId, Vec<GroupId>> = BTreeMap::new();
        if let GroupDefinition::Nested { members } = &group.definition {
            for child in members {
                let child_group = self.group(child).ok_or_else(|| {
                    DomainError::new(
                        "domain.group_unknown_reference",
                        "nested group references an unknown group",
                    )
                })?;
                let child_members = self.resolve(child, roster, &mut memo, &mut stack, 2)?;
                for node in child_members {
                    let entry = via.entry(node).or_default();
                    if !entry.contains(&child_group.group_id) {
                        entry.push(child_group.group_id.clone());
                    }
                }
            }
        }
        Ok(GroupEvaluation {
            group_id: group_id.clone(),
            kind: group.kind(),
            direct_members: direct_members.into_iter().collect(),
            resolved_members: resolved.into_iter().collect(),
            via,
        })
    }

    fn direct_members(&self, group: &NetworkGroup, roster: &MemberRoster) -> BTreeSet<NodeId> {
        match &group.definition {
            GroupDefinition::Manual { members } => members
                .iter()
                .filter(|node| roster.contains(node))
                .cloned()
                .collect(),
            GroupDefinition::Dynamic { selector } => roster
                .iter()
                .filter(|member| {
                    selector.matches_member(member.role, &member.node_id, &member.capabilities)
                })
                .map(|member| member.node_id.clone())
                .collect(),
            GroupDefinition::Nested { .. } => BTreeSet::new(),
        }
    }

    fn resolve(
        &self,
        group_id: &GroupId,
        roster: &MemberRoster,
        memo: &mut BTreeMap<GroupId, BTreeSet<NodeId>>,
        stack: &mut Vec<GroupId>,
        depth: usize,
    ) -> DomainResult<BTreeSet<NodeId>> {
        if depth > MAX_GROUP_NESTING_DEPTH {
            return Err(DomainError::new(
                "domain.group_depth_exceeded",
                "nested group depth exceeds the limit",
            ));
        }
        if let Some(resolved) = memo.get(group_id) {
            return Ok(resolved.clone());
        }
        if stack.contains(group_id) {
            return Err(DomainError::new(
                "domain.group_cycle",
                "nested groups must not form a cycle",
            ));
        }
        let group = self.group(group_id).ok_or_else(|| {
            DomainError::new(
                "domain.group_unknown_reference",
                "nested group references an unknown group",
            )
        })?;
        let resolved = match &group.definition {
            GroupDefinition::Manual { .. } | GroupDefinition::Dynamic { .. } => {
                self.direct_members(group, roster)
            }
            GroupDefinition::Nested { members } => {
                stack.push(group_id.clone());
                let mut union = BTreeSet::new();
                for child in members {
                    union.extend(self.resolve(child, roster, memo, stack, depth + 1)?);
                }
                stack.pop();
                union
            }
        };
        memo.insert(group_id.clone(), resolved.clone());
        Ok(resolved)
    }

    /// Every group whose resolved membership contains `node_id`.
    pub fn access_groups(&self, roster: &MemberRoster, node_id: &NodeId) -> BTreeSet<GroupId> {
        let mut groups = BTreeSet::new();
        for group in &self.groups {
            if let Ok(evaluation) = self.evaluate(&group.group_id, roster) {
                if evaluation
                    .resolved_members
                    .iter()
                    .any(|member| member == node_id)
                {
                    groups.insert(group.group_id.clone());
                }
            }
        }
        groups
    }

    pub fn preview(
        &self,
        change: &GroupChange,
        rules: &[PermissionRule],
        roster: &MemberRoster,
        request: &PermissionRequest,
    ) -> DomainResult<GroupChangePreview> {
        let mut preview = self.preview_membership(change, rules, roster)?;
        if !preview.applicable {
            return Ok(preview);
        }
        let candidate = self.candidate(change)?;
        for member in roster.iter() {
            let before =
                evaluate_network_permissions(rules, request, &self.access_context(roster, member));
            let after = evaluate_network_permissions(
                rules,
                request,
                &candidate.access_context(roster, member),
            );
            if before != after {
                preview.permission_impact.push(MemberAccessChange {
                    node_id: member.node_id.clone(),
                    before: AccessDecisionView::from_decision(&before),
                    after: AccessDecisionView::from_decision(&after),
                });
            }
        }
        Ok(preview)
    }

    pub fn preview_membership(
        &self,
        change: &GroupChange,
        rules: &[PermissionRule],
        roster: &MemberRoster,
    ) -> DomainResult<GroupChangePreview> {
        self.next_revision(change.expected_revision)?;
        // Deletion is refused before anything else: a group that is still
        // referenced must never leave a dangling nested or policy reference
        // behind, so the preview reports the blocking references instead of a
        // generic validation error.
        let blocking_references = self.blocking_references(change, rules);
        if !blocking_references.is_empty() {
            return Ok(GroupChangePreview {
                base_revision: self.revision,
                candidate_revision: self.revision + 1,
                added_group_ids: Vec::new(),
                removed_group_ids: Vec::new(),
                updated_group_ids: Vec::new(),
                member_changes: Vec::new(),
                permission_impact: Vec::new(),
                identity_changes: 0,
                blocking_references,
                applicable: false,
            });
        }
        let candidate = self.candidate(change)?;
        let old_ids: BTreeSet<&GroupId> = self.groups.iter().map(|group| &group.group_id).collect();
        let new_ids: BTreeSet<&GroupId> = candidate
            .groups
            .iter()
            .map(|group| &group.group_id)
            .collect();
        let added_group_ids: Vec<GroupId> = new_ids
            .difference(&old_ids)
            .map(|id| (*id).clone())
            .collect();
        let removed_group_ids: Vec<GroupId> = old_ids
            .difference(&new_ids)
            .map(|id| (*id).clone())
            .collect();
        let mut updated_group_ids = Vec::new();
        let mut member_changes = Vec::new();
        let union: BTreeSet<&GroupId> = old_ids.union(&new_ids).copied().collect();
        for group_id in union {
            let before = self.evaluate(group_id, roster).ok();
            let after = candidate.evaluate(group_id, roster).ok();
            let before_members: BTreeSet<NodeId> = before
                .as_ref()
                .map(|evaluation| evaluation.resolved_members.iter().cloned().collect())
                .unwrap_or_default();
            let after_members: BTreeSet<NodeId> = after
                .as_ref()
                .map(|evaluation| evaluation.resolved_members.iter().cloned().collect())
                .unwrap_or_default();
            if before_members != after_members {
                member_changes.push(GroupMemberChange {
                    group_id: group_id.clone(),
                    added_nodes: after_members.difference(&before_members).cloned().collect(),
                    removed_nodes: before_members.difference(&after_members).cloned().collect(),
                });
            }
            if matches!((self.group(group_id), candidate.group(group_id)),
                (Some(before), Some(after)) if before != after)
            {
                updated_group_ids.push(group_id.clone());
            }
        }

        Ok(GroupChangePreview {
            base_revision: self.revision,
            candidate_revision: candidate.revision,
            added_group_ids,
            removed_group_ids,
            updated_group_ids,
            member_changes,
            permission_impact: Vec::new(),
            identity_changes: 0,
            blocking_references: Vec::new(),
            applicable: true,
        })
    }

    /// Apply a change atomically. The candidate catalog is fully validated
    /// before it replaces the current revision, so a failed change leaves the
    /// live catalog untouched.
    pub fn apply(
        self,
        change: &GroupChange,
        rules: &[PermissionRule],
        roster: &MemberRoster,
        request: &PermissionRequest,
    ) -> DomainResult<GroupApplyOutcome> {
        let preview = self.preview(change, rules, roster, request)?;
        if !preview.applicable {
            return Err(DomainError::new(
                "domain.group_change_blocked",
                "group deletion is referenced by nested groups or permission rules",
            ));
        }
        let candidate = self.candidate(change)?;
        let digest = candidate.content_hash()?;
        let rollback = GroupRollback {
            network_id: self.network_id.clone(),
            applied_revision: candidate.revision,
            applied_digest: digest,
            previous: self,
        };
        Ok(GroupApplyOutcome {
            catalog: candidate,
            preview,
            rollback,
        })
    }

    /// Restore the catalog captured by an apply. This fails closed if any
    /// later revision or a different catalog is currently live.
    pub fn rollback(self, token: GroupRollback) -> DomainResult<GroupCatalog> {
        if token.network_id != self.network_id {
            return Err(DomainError::invariant(
                "rollback token belongs to another network",
            ));
        }
        if self.revision != token.applied_revision || self.content_hash()? != token.applied_digest {
            return Err(DomainError::new(
                "domain.group_stale_revision",
                "group catalog changed after the rollback token was issued",
            ));
        }
        Ok(token.previous)
    }

    fn access_context(&self, roster: &MemberRoster, member: &RosterMember) -> AccessContext {
        AccessContext {
            network_id: self.network_id.clone(),
            actor: member.node_id.clone(),
            role: member.role,
            groups: self.access_groups(roster, &member.node_id),
            membership_active: member.membership_active,
            recent_reauthentication: true,
            emergency_coordinator: false,
        }
    }

    fn next_revision(&self, expected_revision: u64) -> DomainResult<u64> {
        if expected_revision != self.revision {
            return Err(DomainError::new(
                "domain.group_stale_revision",
                "group catalog revision changed before the request was applied",
            ));
        }
        self.revision
            .checked_add(1)
            .ok_or_else(|| DomainError::invariant("group revision overflow"))
    }

    pub fn candidate(&self, change: &GroupChange) -> DomainResult<GroupCatalog> {
        let revision = self.next_revision(change.expected_revision)?;
        let mut by_id: BTreeMap<GroupId, NetworkGroup> = self
            .groups
            .iter()
            .map(|group| (group.group_id.clone(), group.clone()))
            .collect();
        let delete_ids: BTreeSet<&GroupId> = change
            .deletes
            .iter()
            .map(|delete| &delete.group_id)
            .collect();
        if delete_ids.len() != change.deletes.len() {
            return Err(DomainError::invariant("duplicate group deletion"));
        }
        for delete in &change.deletes {
            if !by_id.contains_key(&delete.group_id) {
                return Err(DomainError::new(
                    "domain.group_unknown_reference",
                    "deleted group does not exist",
                ));
            }
        }
        let mut upsert_ids = BTreeSet::new();
        for group in &change.upserts {
            if group.network_id != self.network_id {
                return Err(DomainError::invariant("group belongs to another network"));
            }
            if delete_ids.contains(&group.group_id) {
                return Err(DomainError::invariant(
                    "group change both upserts and deletes the same group",
                ));
            }
            if !upsert_ids.insert(&group.group_id) {
                return Err(DomainError::invariant("duplicate group upsert"));
            }
        }
        // Deletions are applied after rewriting nested references so a
        // replacement never leaves a dangling group id behind.
        let replacements: BTreeMap<&GroupId, &GroupId> = change
            .deletes
            .iter()
            .filter_map(|delete| {
                delete
                    .replacement
                    .as_ref()
                    .map(|replacement| (&delete.group_id, replacement))
            })
            .collect();
        for delete in &change.deletes {
            if by_id.remove(&delete.group_id).is_none() {
                return Err(DomainError::new(
                    "domain.group_unknown_reference",
                    "group to delete does not exist",
                ));
            }
        }
        for group in by_id.values_mut() {
            if let GroupDefinition::Nested { members } = &mut group.definition {
                for member in members.iter_mut() {
                    if let Some(replacement) = replacements.get(member) {
                        *member = (*replacement).clone();
                    }
                }
            }
        }
        for group in change.upserts.iter() {
            by_id.insert(group.group_id.clone(), group.clone());
        }
        let groups: Vec<NetworkGroup> = by_id.into_values().collect();
        GroupCatalog::new(self.network_id.clone(), revision, groups)
    }

    /// Every reference that would dangle if the deletion were applied as-is.
    /// Nested references are only rewritten when the deletion supplies a
    /// replacement group; permission rules must be updated by their owner
    /// first so no policy can keep a stale grant.
    fn blocking_references(
        &self,
        change: &GroupChange,
        rules: &[PermissionRule],
    ) -> Vec<GroupReference> {
        let deleted: BTreeSet<&GroupId> = change
            .deletes
            .iter()
            .map(|delete| &delete.group_id)
            .collect();
        let mut references = Vec::new();
        for delete in &change.deletes {
            if delete.replacement.is_none() {
                let sources = self
                    .groups
                    .iter()
                    .filter(|group| {
                        !change
                            .upserts
                            .iter()
                            .any(|next| next.group_id == group.group_id)
                    })
                    .chain(change.upserts.iter())
                    .filter(|group| !deleted.contains(&group.group_id));
                for group in sources {
                    if let GroupDefinition::Nested { members } = &group.definition {
                        if members.contains(&delete.group_id) {
                            references.push(GroupReference {
                                group_id: delete.group_id.clone(),
                                source: GroupReferenceSource::NestedGroup {
                                    group_id: group.group_id.clone(),
                                },
                            });
                        }
                    }
                }
            }
            for rule in rules {
                if rule
                    .subjects
                    .iter()
                    .any(|subject| matches!(subject, SubjectSelector::Group(id) if id == &delete.group_id))
                {
                    references.push(GroupReference {
                        group_id: delete.group_id.clone(),
                        source: GroupReferenceSource::PermissionRule {
                            rule_id: rule.rule_id.clone(),
                        },
                    });
                }
            }
        }
        references
    }
}
