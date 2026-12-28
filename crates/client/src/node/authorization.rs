//! Server-side authorization for the shared node command bus.
//!
//! Authorization context is transport-owned and deliberately not part of any
//! request body. A UI may hide or show an action, but the command bus always
//! re-evaluates the authenticated actor, capability, network scope and role
//! ceiling before a handler is dispatched.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use fuckipv6_common::domain::{
    evaluate_effective_access, permission_group_references, resolve_field_privacy_policy,
    role_baseline_policy, AccessContext, CoordinatorEmergencyLeaderState, FieldPrivacyPolicy,
    FieldPrivacyPolicyError, GroupId, MembershipRole, MembershipState, NetworkAcl, NetworkId,
    NetworkRole, NodeLocalAccessPolicy, OperationId, PermissionDenialCode, PermissionIntent,
    PermissionRequest, PermissionRule, PolicyAction, PrivacyViewer, ResourceKind, ResourceRef,
    TrafficAction,
};

use super::command::{NodeCommand, NodeCommandKind};
use super::state::{NodeAccessControlSnapshot, NodePermission, NodeSnapshot};

/// A trusted, adapter-constructed command principal. The fields are private so
/// callers cannot turn untrusted wire data into an owner context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCommandContext {
    actor: fuckipv6_common::domain::NodeId,
    source: String,
    capabilities: HashSet<NodePermission>,
    local_policy: Vec<PermissionRule>,
    local_access_policy: Option<NodeLocalAccessPolicy>,
    access_control_invalid: bool,
    field_privacy_policies: Vec<FieldPrivacyPolicy>,
    field_privacy_invalid: bool,
    network_scopes: BTreeMap<String, NetworkCommandScope>,
    governance_frozen_networks: BTreeSet<NetworkId>,
    recent_reauthentication: bool,
    local_owner: bool,
    authenticated: bool,
    audit_operation_id: Option<OperationId>,
}

/// One network membership resolved by the authenticated transport.
///
/// The policy rules and group memberships are copied from server-side state.
/// They are never accepted from a command payload or a UI capability hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkCommandScope {
    network_id: NetworkId,
    role: NetworkRole,
    membership_state: MembershipState,
    groups: Option<BTreeSet<GroupId>>,
    policy: Vec<PermissionRule>,
    network_acl: Option<NetworkAcl>,
}

impl NetworkCommandScope {
    pub fn new(
        network_id: NetworkId,
        role: NetworkRole,
        membership_state: MembershipState,
        policy: Vec<PermissionRule>,
    ) -> Self {
        Self {
            network_id,
            role,
            membership_state,
            groups: None,
            policy,
            network_acl: None,
        }
    }

    pub fn with_groups(mut self, groups: impl IntoIterator<Item = GroupId>) -> Self {
        self.groups = Some(groups.into_iter().collect());
        self
    }

    pub fn network_id(&self) -> &NetworkId {
        &self.network_id
    }

    pub fn role(&self) -> NetworkRole {
        self.role
    }
}

impl NodeCommandContext {
    /// The local OS owner boundary: same-UID IPC, desktop UI, CLI or a verified
    /// Passkey owner session. This principal owns the node and therefore may
    /// exercise the node's final local-control authority.
    pub fn local_owner(actor: fuckipv6_common::domain::NodeId, source: impl Into<String>) -> Self {
        Self {
            actor,
            source: source.into(),
            capabilities: NodePermission::ALL.into_iter().collect(),
            local_policy: Vec::new(),
            local_access_policy: None,
            access_control_invalid: false,
            field_privacy_policies: Vec::new(),
            field_privacy_invalid: false,
            network_scopes: BTreeMap::new(),
            governance_frozen_networks: BTreeSet::new(),
            recent_reauthentication: true,
            local_owner: true,
            authenticated: true,
            audit_operation_id: None,
        }
    }

    /// A verified owner session with explicit reauthentication freshness.
    pub fn owner_session(
        actor: fuckipv6_common::domain::NodeId,
        source: impl Into<String>,
        recently_reauthenticated: bool,
    ) -> Self {
        let mut context = Self::local_owner(actor, source);
        context.recent_reauthentication = recently_reauthenticated;
        context
    }

    /// Derive the owner actor from the current node identity snapshot.
    pub fn local_owner_for_snapshot(snapshot: &NodeSnapshot, source: impl Into<String>) -> Self {
        let mut context = Self::local_owner(actor_from_snapshot(snapshot), source);
        for membership in &snapshot.memberships {
            let Ok(network_id) = NetworkId::parse(membership.network_id.as_str()) else {
                continue;
            };
            context.attach_role_baseline(
                membership.network_name.clone(),
                network_id,
                network_role_from_membership(membership.role),
                membership.state,
            );
        }
        context
            .with_governance_snapshot(snapshot)
            .with_access_control_snapshot(&snapshot.access_control)
    }

    /// Derive a verified WebUI owner context from the current node identity
    /// snapshot. Unlike the desktop OS-session boundary, WebUI sessions carry
    /// an explicit Passkey reauthentication freshness bit.
    pub fn owner_session_for_snapshot(
        snapshot: &NodeSnapshot,
        source: impl Into<String>,
        recently_reauthenticated: bool,
    ) -> Self {
        let mut context = Self::local_owner_for_snapshot(snapshot, source);
        context.recent_reauthentication = recently_reauthenticated;
        context
    }

    /// A network-scoped principal. Every map entry is an authenticated network
    /// binding resolved on the server; command payloads cannot widen it.
    pub fn network_session(
        actor: fuckipv6_common::domain::NodeId,
        source: impl Into<String>,
        capabilities: impl IntoIterator<Item = NodePermission>,
        scopes: impl IntoIterator<Item = (String, NetworkCommandScope)>,
        recently_reauthenticated: bool,
    ) -> Self {
        let mut network_scopes = BTreeMap::new();
        for (label, scope) in scopes {
            insert_network_scope(&mut network_scopes, label, scope);
        }
        Self {
            actor,
            source: source.into(),
            capabilities: capabilities.into_iter().collect(),
            local_policy: Vec::new(),
            local_access_policy: None,
            access_control_invalid: false,
            field_privacy_policies: Vec::new(),
            field_privacy_invalid: false,
            network_scopes,
            governance_frozen_networks: BTreeSet::new(),
            recent_reauthentication: recently_reauthenticated,
            local_owner: false,
            authenticated: true,
            audit_operation_id: None,
        }
    }

    /// Attach trusted network bindings to a local-owner session. Node ownership
    /// alone never creates a network role; transports must resolve these
    /// bindings from authenticated membership state rather than request data.
    pub fn with_network_scopes(
        mut self,
        scopes: impl IntoIterator<Item = (String, NetworkCommandScope)>,
    ) -> Self {
        for (label, scope) in scopes {
            insert_network_scope(&mut self.network_scopes, label, scope);
        }
        self
    }

    pub(crate) fn attach_verified_groups(
        &mut self,
        network_id: &NetworkId,
        groups: BTreeSet<GroupId>,
    ) {
        for scope in self
            .network_scopes
            .values_mut()
            .filter(|scope| &scope.network_id == network_id)
        {
            scope.groups = Some(groups.clone());
        }
    }

    /// Attach the Coordinator control-plane observations used by the command
    /// layer's emergency governance gate. A missing candidate projection stays
    /// unobserved; an observed non-writable or active-emergency network freezes
    /// governance writes for that network only.
    ///
    /// A network that has not installed an authoritative term yet is not frozen:
    /// there is no established authority to protect, and its creator still has
    /// to admit the first members. Candidate health remains the Coordinator's own
    /// admission gate, and term-bound writes stay rejected there, so this does
    /// not widen authority.
    pub(crate) fn with_governance_snapshot(mut self, snapshot: &NodeSnapshot) -> Self {
        self.governance_frozen_networks = snapshot
            .embedded_services
            .iter()
            .filter_map(|service| service.coordinator_candidates.as_ref())
            .filter(|status| {
                status
                    .emergency_leader
                    .as_ref()
                    .is_some_and(|leader| leader.state == CoordinatorEmergencyLeaderState::Active)
                    || (!status.control_plane.governance_writable && status.latest_term.is_some())
            })
            .map(|status| status.network_id.clone())
            .collect();
        self
    }

    /// Attach the trusted baseline gate implied by one authenticated durable
    /// membership. This is deliberately not derived from a command payload or
    /// from node ownership: the network role comes from the membership record,
    /// and the hard ceiling still prevents that role from being widened.
    fn attach_role_baseline(
        &mut self,
        label: String,
        network_id: NetworkId,
        role: NetworkRole,
        membership_state: MembershipState,
    ) {
        let policy = role_baseline_policy(&network_id, role);
        self.local_policy.extend(policy.iter().cloned());
        insert_network_scope(
            &mut self.network_scopes,
            label,
            NetworkCommandScope::new(network_id, role, membership_state, policy),
        );
    }

    /// Attach the owner-authored local restrictions and every network ACL from
    /// an authoritative snapshot. Missing ACLs mean "no additional ACL"; an
    /// ambiguous duplicate makes all policy-scoped commands fail closed.
    pub(crate) fn with_access_control_snapshot(
        mut self,
        snapshot: &NodeAccessControlSnapshot,
    ) -> Self {
        self.local_access_policy = snapshot.local_policy.clone();
        let mut invalid = false;
        for scope in self.network_scopes.values_mut() {
            match snapshot.network_acl_for(&scope.network_id) {
                Ok(acl) => scope.network_acl = acl.cloned(),
                Err(()) => {
                    invalid = true;
                    scope.network_acl = None;
                }
            }
        }
        self.access_control_invalid |= invalid;

        self.field_privacy_policies = snapshot.field_privacy_policies.clone();
        let mut seen = BTreeSet::new();
        let now = unix_time_ms();
        self.field_privacy_invalid = self.field_privacy_policies.iter().any(|policy| {
            !seen.insert(policy.network_id.clone()) || policy.validate_at(now).is_err()
        });
        self
    }

    /// A transport with no verified principal, such as the legacy loopback TCP
    /// compatibility endpoint.
    pub fn untrusted(source: impl Into<String>) -> Self {
        Self {
            actor: fuckipv6_common::domain::NodeId::from_public_key(
                b"fuckipv6-unauthenticated-command-actor",
            ),
            source: source.into(),
            capabilities: HashSet::new(),
            local_policy: Vec::new(),
            local_access_policy: None,
            access_control_invalid: false,
            field_privacy_policies: Vec::new(),
            field_privacy_invalid: false,
            network_scopes: BTreeMap::new(),
            governance_frozen_networks: BTreeSet::new(),
            recent_reauthentication: false,
            local_owner: false,
            authenticated: false,
            audit_operation_id: None,
        }
    }

    /// Associate a trusted transport-created operation with the execution
    /// audit record. This value must never be sourced from request JSON.
    pub(crate) fn with_audit_operation_id(mut self, operation_id: OperationId) -> Self {
        self.audit_operation_id = Some(operation_id);
        self
    }

    pub(crate) fn audit_operation_id(&self) -> Option<&OperationId> {
        self.audit_operation_id.as_ref()
    }

    pub fn actor(&self) -> &fuckipv6_common::domain::NodeId {
        &self.actor
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// Render the effective role(s) for audit without inventing a single role
    /// when one session carries peer-specific bindings for several networks.
    pub(crate) fn roles_for_command(&self, command: &NodeCommand) -> String {
        if self.local_owner {
            return "owner".into();
        }
        let roles = match command_network_targets(command) {
            NetworkTargets::Named(names) => names
                .iter()
                .filter_map(|name| self.network_scopes.get(name))
                .map(|scope| role_name(scope.role))
                .collect::<BTreeSet<_>>(),
            NetworkTargets::None | NetworkTargets::All => BTreeSet::new(),
        };
        if roles.is_empty() {
            return "scoped".into();
        }
        roles.into_iter().collect::<Vec<_>>().join(",")
    }

    pub(crate) fn network_id_for_command(&self, command: &NodeCommand) -> Option<NetworkId> {
        let NetworkTargets::Named(names) = command_network_targets(command) else {
            return None;
        };
        let mut ids = names
            .iter()
            .filter_map(|name| self.network_scopes.get(name))
            .map(|scope| scope.network_id.clone());
        let first = ids.next()?;
        if ids.next().is_none() {
            Some(first)
        } else {
            None
        }
    }

    /// Build the verified disclosure viewer for one network boundary. A
    /// temporary coordinator remains a network member for read visibility and
    /// is never promoted to a durable administrator.
    pub(crate) fn privacy_viewer_for(&self, network_id: Option<&NetworkId>) -> PrivacyViewer {
        let scoped = network_id.and_then(|network_id| {
            self.network_scopes
                .values()
                .find(|scope| &scope.network_id == network_id)
        });
        if self.local_owner {
            return match (network_id, scoped) {
                (Some(network_id), Some(scope)) => PrivacyViewer::node_owner_in_network(
                    self.actor.clone(),
                    network_id.clone(),
                    membership_role_for_privacy(scope.role),
                    scope.membership_state,
                ),
                (Some(network_id), None) => {
                    PrivacyViewer::node_owner(self.actor.clone(), Some(network_id.clone()))
                }
                (None, _) => PrivacyViewer::node_owner(self.actor.clone(), None),
            };
        }
        match (network_id, scoped) {
            (Some(network_id), Some(scope)) => PrivacyViewer::network(
                self.actor.clone(),
                network_id.clone(),
                membership_role_for_privacy(scope.role),
                scope.membership_state,
            ),
            (Some(network_id), None) => {
                PrivacyViewer::public(self.actor.clone(), Some(network_id.clone()))
            }
            (None, _) => PrivacyViewer::public(self.actor.clone(), None),
        }
    }

    /// Resolve the one active field policy for a network. Ambiguous, expired,
    /// not-yet-effective or malformed policies fail closed.
    pub(crate) fn field_privacy_policy_for(
        &self,
        network_id: Option<&NetworkId>,
    ) -> Result<Option<&FieldPrivacyPolicy>, FieldPrivacyPolicyError> {
        if self.field_privacy_invalid {
            return Err(FieldPrivacyPolicyError::Invalid);
        }
        resolve_field_privacy_policy(&self.field_privacy_policies, network_id, unix_time_ms())
    }

    pub fn recently_reauthenticated(&self) -> bool {
        self.recent_reauthentication
    }

    pub fn is_local_owner(&self) -> bool {
        self.local_owner
    }
}

#[derive(Debug)]
pub(crate) struct CommandDenial {
    pub(crate) code: String,
    pub(crate) reason: String,
    pub(crate) unresolved_groups: Option<(NetworkId, BTreeSet<GroupId>)>,
}

impl CommandDenial {
    fn new(code: &str, reason: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            reason: reason.into(),
            unresolved_groups: None,
        }
    }
}

pub(crate) fn authorize_command(
    context: &NodeCommandContext,
    command: &NodeCommand,
) -> Result<(), CommandDenial> {
    if !context.authenticated {
        return Err(CommandDenial::new(
            PermissionDenialCode::AuthenticationRequired.as_str(),
            "actor is not authenticated",
        ));
    }

    if context.access_control_invalid {
        return Err(CommandDenial::new(
            PermissionDenialCode::PolicyDenied.as_str(),
            "trusted access control snapshot is ambiguous or invalid",
        ));
    }

    let kind = command.kind();
    let permission = required_permission(kind);
    if !context.capabilities.contains(&permission) {
        return Err(CommandDenial::new(
            PermissionDenialCode::CapabilityDenied.as_str(),
            "required node capability is not granted",
        ));
    }

    // Local node ownership is the final local-control boundary. Network
    // governance can never revoke it, but it also cannot use this path to act on
    // a different node. Owner-only global projections remain owner-only even
    // when a network member has ViewState capability in one network.
    if is_local_owner_only(kind) && !context.local_owner {
        return Err(CommandDenial::new(
            PermissionDenialCode::LocalOwnerRequired.as_str(),
            "command requires the local node owner",
        ));
    }

    let (action, resource) = policy_target_kind(kind);

    // Sensitive commands require a fresh WebUI ceremony regardless of whether
    // they are local host operations or network governance. Local owner status
    // is not a substitute for recent authentication.
    if kind.requires_recent_reauthentication() && !context.recent_reauthentication {
        return Err(CommandDenial::new(
            PermissionDenialCode::RecentAuthenticationRequired.as_str(),
            "recent owner reauthentication is required",
        ));
    }

    if let Some(reason) = coordinator_governance_freeze_denial(context, command) {
        return Err(CommandDenial::new(
            PermissionDenialCode::CoordinatorGovernanceFrozen.as_str(),
            reason,
        ));
    }

    // Node ownership is local authority, not an implicit network role. Pure
    // host operations remain available to the owner, while network governance
    // must resolve an authenticated scope and pass both policy layers below.
    if context.local_owner && !is_network_governance(kind) {
        return Ok(());
    }
    let targets = command_network_targets(command);
    let names = match targets {
        NetworkTargets::Named(names) if !names.is_empty() => names,
        NetworkTargets::Named(_) | NetworkTargets::None => {
            return Err(CommandDenial::new(
                PermissionDenialCode::NetworkScopeDenied.as_str(),
                "network-scoped command requires at least one authenticated network target",
            ));
        }
        NetworkTargets::All => {
            return Err(CommandDenial::new(
                PermissionDenialCode::NetworkScopeDenied.as_str(),
                "network-scoped actor cannot select all networks",
            ));
        }
    };

    let mut seen = BTreeSet::new();
    for network_name in names {
        if !seen.insert(network_name.clone()) {
            continue;
        }
        let scope = context.network_scopes.get(&network_name).ok_or_else(|| {
            CommandDenial::new(
                PermissionDenialCode::NetworkScopeDenied.as_str(),
                "command target is outside the authenticated network scope",
            )
        })?;
        if !scope.membership_state.can_access_network_resources() {
            return Err(CommandDenial::new(
                PermissionDenialCode::MembershipInactive.as_str(),
                format!(
                    "network membership state does not grant resource access: {}",
                    membership_state_name(scope.membership_state)
                ),
            ));
        }
        // Policy/ACL subsystem has been removed: an authenticated local owner
        // holding an active Owner / Administrator / TemporaryCoordinator role
        // on the target network is directly authorized for network governance.
        if context.local_owner
            && matches!(
                scope.role,
                NetworkRole::Owner
                    | NetworkRole::Administrator
                    | NetworkRole::TemporaryCoordinator
            )
        {
            continue;
        }
        let request = PermissionRequest {
            action,
            resource: ResourceRef {
                kind: resource,
                network_id: scope.network_id.clone(),
                object_id: None,
            },
            intent: if kind.is_governance_write() {
                PermissionIntent::GovernanceWrite
            } else if kind.is_write() {
                PermissionIntent::Mutating
            } else {
                PermissionIntent::ReadOnly
            },
        };
        let now = unix_time_ms();
        if scope.groups.is_none() {
            let acl = scope.network_acl.as_ref();
            let local = context
                .local_access_policy
                .as_ref()
                .filter(|policy| policy.network_scope.allows(&scope.network_id));
            let groups = permission_group_references(
                context
                    .local_policy
                    .iter()
                    .chain(&scope.policy)
                    .chain(acl.into_iter().flat_map(|acl| &acl.rules))
                    .chain(local.into_iter().flat_map(|policy| &policy.rules)),
                acl.into_iter().flat_map(|acl| &acl.grants),
                action,
                resource,
                now,
            );
            if !groups.is_empty() {
                let mut denial = CommandDenial::new(
                    PermissionDenialCode::PolicyDenied.as_str(),
                    "authoritative group membership is unavailable",
                );
                denial.unresolved_groups = Some((scope.network_id.clone(), groups));
                return Err(denial);
            }
        }
        let access = AccessContext {
            network_id: scope.network_id.clone(),
            actor: context.actor.clone(),
            role: scope.role,
            groups: scope.groups.clone().unwrap_or_default(),
            membership_active: true,
            recent_reauthentication: context.recent_reauthentication,
            emergency_coordinator: scope.role == NetworkRole::TemporaryCoordinator,
        };
        let decision = evaluate_effective_access(
            &context.local_policy,
            &scope.policy,
            scope.network_acl.as_ref(),
            context.local_access_policy.as_ref(),
            &request,
            &access,
            now,
        );
        if !decision.allowed {
            let code = decision
                .code
                .as_deref()
                .unwrap_or(PermissionDenialCode::PolicyDenied.as_str());
            let reason = decision.explanation(&network_name);
            return Err(CommandDenial::new(code, reason));
        }
    }

    Ok(())
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn role_name(role: NetworkRole) -> &'static str {
    match role {
        NetworkRole::Owner => "owner",
        NetworkRole::Administrator => "administrator",
        NetworkRole::Member => "member",
        NetworkRole::TemporaryCoordinator => "temporary_coordinator",
    }
}

fn is_network_governance(kind: NodeCommandKind) -> bool {
    matches!(
        kind,
        NodeCommandKind::UpdateNetworkProfile
            | NodeCommandKind::PublishNetworkDiscovery
            | NodeCommandKind::UpdateNetworkDiscovery
            | NodeCommandKind::UnpublishNetworkDiscovery
            | NodeCommandKind::ReviewJoinRequest
            | NodeCommandKind::BatchReviewJoinRequests
            | NodeCommandKind::ChangeMemberLifecycle
            | NodeCommandKind::ChangeMemberLifecycleBatch
            | NodeCommandKind::ListNetworkGroups
            | NodeCommandKind::PreviewNetworkGroups
            | NodeCommandKind::ApplyNetworkGroups
            | NodeCommandKind::CreateInvitation
            | NodeCommandKind::RevokeInvitation
            | NodeCommandKind::SetNetworkRole
            | NodeCommandKind::BanClient
            | NodeCommandKind::UnbanClient
            | NodeCommandKind::UpdateNetworkAllocation
            | NodeCommandKind::SubmitAdminRecovery
            | NodeCommandKind::RevokeAdminRecovery
            | NodeCommandKind::ExecuteAdminRecovery
    )
}

fn coordinator_governance_freeze_denial(
    context: &NodeCommandContext,
    command: &NodeCommand,
) -> Option<String> {
    if !command.kind().is_governance_write() || context.governance_frozen_networks.is_empty() {
        return None;
    }

    let affected = match governance_write_targets(command) {
        GovernanceWriteTargets::Networks(targets) => {
            for target in targets {
                let network_id = context
                    .network_scopes
                    .get(&target)
                    .map(|scope| scope.network_id.clone())
                    .or_else(|| NetworkId::parse(target.clone()).ok());
                let Some(network_id) = network_id else {
                    return Some(
                        "governance target cannot be resolved while Coordinator governance is frozen"
                            .into(),
                    );
                };
                if context.governance_frozen_networks.contains(&network_id) {
                    return Some(format!(
                        "Coordinator governance is frozen for network {network_id}"
                    ));
                }
            }
            false
        }
        GovernanceWriteTargets::Global => true,
        GovernanceWriteTargets::None => false,
    };

    affected.then(|| {
        "Coordinator governance is frozen; global governance cannot be changed until writable authority recovers"
            .into()
    })
}

#[derive(Debug)]
enum GovernanceWriteTargets {
    Networks(BTreeSet<String>),
    Global,
    None,
}

fn governance_write_targets(command: &NodeCommand) -> GovernanceWriteTargets {
    match command {
        NodeCommand::ApplyConfiguration(command) => {
            if command.networks.is_empty() {
                GovernanceWriteTargets::Global
            } else {
                GovernanceWriteTargets::Networks(command.networks.keys().cloned().collect())
            }
        }
        NodeCommand::RollbackConfiguration(_) => GovernanceWriteTargets::Global,
        NodeCommand::ApplyPolicy(command) => {
            if command.includes_local_policy || command.candidate.local_policy.is_some() {
                return GovernanceWriteTargets::Global;
            }
            let mut targets = command.network_ids.iter().cloned().collect::<BTreeSet<_>>();
            targets.extend(
                command
                    .candidate
                    .network_acls
                    .iter()
                    .map(|acl| acl.network_id.to_string()),
            );
            if targets.is_empty() {
                GovernanceWriteTargets::Global
            } else {
                GovernanceWriteTargets::Networks(targets)
            }
        }
        NodeCommand::RollbackPolicy(command) => {
            if command.includes_local_policy || command.network_ids.is_empty() {
                GovernanceWriteTargets::Global
            } else {
                GovernanceWriteTargets::Networks(command.network_ids.iter().cloned().collect())
            }
        }
        NodeCommand::ApplyTrafficPolicy(command) => {
            let mut targets = BTreeSet::new();
            if let TrafficAction::Network(network_id) = &command.draft.default_policy.action {
                targets.insert(network_id.to_string());
            }
            for rule in &command.draft.rules {
                if let TrafficAction::Network(network_id) = &rule.action {
                    targets.insert(network_id.to_string());
                }
            }
            if targets.is_empty() {
                // Direct, Exit and Reject fallback semantics are node-wide, so
                // the command cannot be proven to leave frozen networks alone.
                GovernanceWriteTargets::Global
            } else {
                GovernanceWriteTargets::Networks(targets)
            }
        }
        NodeCommand::RollbackTrafficPolicy(_) => GovernanceWriteTargets::Global,
        _ => match command_network_targets(command) {
            NetworkTargets::Named(names) if !names.is_empty() => {
                GovernanceWriteTargets::Networks(names.into_iter().collect())
            }
            NetworkTargets::Named(_) => GovernanceWriteTargets::None,
            NetworkTargets::None | NetworkTargets::All => GovernanceWriteTargets::Global,
        },
    }
}

fn insert_network_scope(
    scopes: &mut BTreeMap<String, NetworkCommandScope>,
    label: String,
    scope: NetworkCommandScope,
) {
    // Transports historically keyed scopes by the local network name, while
    // typed command payloads carry the stable network ID. Index both aliases
    // so a valid binding cannot fail open or be mistaken for an out-of-scope
    // target based only on which representation the command uses.
    scopes.insert(scope.network_id.to_string(), scope.clone());
    scopes.insert(label, scope);
}

fn network_role_from_membership(role: MembershipRole) -> NetworkRole {
    match role {
        MembershipRole::Owner => NetworkRole::Owner,
        MembershipRole::Administrator => NetworkRole::Administrator,
        MembershipRole::Member => NetworkRole::Member,
    }
}

fn membership_role_for_privacy(role: NetworkRole) -> MembershipRole {
    match role {
        NetworkRole::Owner => MembershipRole::Owner,
        NetworkRole::Administrator => MembershipRole::Administrator,
        // Emergency coordinators are temporary read principals, not durable
        // administrators. Their visibility ceiling is ordinary membership.
        NetworkRole::Member | NetworkRole::TemporaryCoordinator => MembershipRole::Member,
    }
}

fn membership_state_name(state: MembershipState) -> &'static str {
    match state {
        MembershipState::Discovered => "discovered",
        MembershipState::Applying => "applying",
        MembershipState::PendingApproval => "pending_approval",
        MembershipState::Accepted => "accepted",
        MembershipState::KeyReady => "key_ready",
        MembershipState::Connecting => "connecting",
        MembershipState::Active => "active",
        MembershipState::Degraded => "degraded",
        MembershipState::Leaving => "leaving",
        MembershipState::Left => "left",
        MembershipState::Rejected => "rejected",
        MembershipState::Suspended => "suspended",
        MembershipState::Cancelled => "cancelled",
    }
}

pub(crate) fn actor_from_snapshot(snapshot: &NodeSnapshot) -> fuckipv6_common::domain::NodeId {
    snapshot
        .identity
        .as_ref()
        .and_then(|identity| fuckipv6_common::domain::NodeId::parse(identity.node_id.as_str()).ok())
        .unwrap_or_else(|| {
            fuckipv6_common::domain::NodeId::from_public_key(b"fuckipv6-uninitialized-local-owner")
        })
}

fn required_permission(kind: NodeCommandKind) -> NodePermission {
    match kind {
        NodeCommandKind::GetSnapshot
        | NodeCommandKind::GetUiManifest
        | NodeCommandKind::GetDiagnostics
        | NodeCommandKind::GetBlacklist
        | NodeCommandKind::GetNetworkAllocation
        | NodeCommandKind::GetConfiguration
        | NodeCommandKind::PreviewConfiguration
        | NodeCommandKind::PreviewNetworkProfile
        | NodeCommandKind::PreviewJoinNetwork
        | NodeCommandKind::ListJoinRequests
        | NodeCommandKind::ListNetworkMembers
        | NodeCommandKind::ListNetworkGroups
        | NodeCommandKind::PreviewNetworkGroups
        | NodeCommandKind::PreviewMemberRemoval
        | NodeCommandKind::ListInvitations
        | NodeCommandKind::GetInvitationStatus
        | NodeCommandKind::RefreshDiscoveryIndex
        | NodeCommandKind::RetryDiscoveryIndex
        | NodeCommandKind::GetConfigurationHistory
        | NodeCommandKind::GetPolicy
        | NodeCommandKind::PreviewPolicy
        | NodeCommandKind::PreviewPolicyRollback
        | NodeCommandKind::GetPolicyHistory
        | NodeCommandKind::GetTrafficPolicy
        | NodeCommandKind::GetTrafficPolicyHistory
        | NodeCommandKind::GetCoordinatorCandidates
        | NodeCommandKind::GetAdminRecoveryStatus
        | NodeCommandKind::ListAdminRecoveries => NodePermission::ViewState,
        NodeCommandKind::PreviewTrafficPolicy
        | NodeCommandKind::PreviewTrafficPolicyRollback
        | NodeCommandKind::ApplyTrafficPolicy
        | NodeCommandKind::RollbackTrafficPolicy
        | NodeCommandKind::TestTrafficPolicy => NodePermission::ChangeRouting,
        NodeCommandKind::UpdateRouting => NodePermission::ChangeRouting,
        NodeCommandKind::SetNetworkRole => NodePermission::ManageRoles,
        NodeCommandKind::ApplyNetworkGroups => NodePermission::ManageNetworks,
        NodeCommandKind::ProbePeer => NodePermission::ProbePeers,
        NodeCommandKind::StopNode | NodeCommandKind::Shutdown => NodePermission::StopNode,
        NodeCommandKind::StartNetworks
        | NodeCommandKind::StopNetworks
        | NodeCommandKind::RestartNetworks
        | NodeCommandKind::RebuildTun
        | NodeCommandKind::CreateNetwork
        | NodeCommandKind::UpdateNetworkProfile
        | NodeCommandKind::PublishNetworkDiscovery
        | NodeCommandKind::UpdateNetworkDiscovery
        | NodeCommandKind::UnpublishNetworkDiscovery
        | NodeCommandKind::JoinNetwork
        | NodeCommandKind::SubmitJoinRequest
        | NodeCommandKind::ReviewJoinRequest
        | NodeCommandKind::BatchReviewJoinRequests
        | NodeCommandKind::ChangeMemberLifecycle
        | NodeCommandKind::ChangeMemberLifecycleBatch
        | NodeCommandKind::WithdrawJoinRequest
        | NodeCommandKind::ResubmitJoinRequest
        | NodeCommandKind::CreateInvitation
        | NodeCommandKind::RevokeInvitation
        | NodeCommandKind::PreviewInvitation
        | NodeCommandKind::RedeemInvitation
        | NodeCommandKind::LeaveNetwork
        | NodeCommandKind::AcknowledgeMembershipPolicy
        | NodeCommandKind::BanClient
        | NodeCommandKind::UnbanClient
        | NodeCommandKind::UpdateNetworkAllocation
        | NodeCommandKind::SetLocalExitCapability
        | NodeCommandKind::SetNodeDisplayName
        | NodeCommandKind::RotateNodeIdentity
        | NodeCommandKind::StartNode
        | NodeCommandKind::RestartNode
        | NodeCommandKind::CleanupResiduals
        | NodeCommandKind::ApplyConfiguration
        | NodeCommandKind::RollbackConfiguration
        | NodeCommandKind::ApplyPolicy
        | NodeCommandKind::RollbackPolicy
        | NodeCommandKind::TestPolicy
        | NodeCommandKind::UpdateCoordinatorCandidates
        | NodeCommandKind::PublishCoordinatorCandidateDeclaration
        | NodeCommandKind::SubmitAdminRecovery
        | NodeCommandKind::RevokeAdminRecovery
        | NodeCommandKind::ExecuteAdminRecovery => NodePermission::ManageNetworks,
    }
}

fn is_local_owner_only(kind: NodeCommandKind) -> bool {
    matches!(
        kind,
        NodeCommandKind::GetSnapshot
            | NodeCommandKind::GetUiManifest
            | NodeCommandKind::GetDiagnostics
            | NodeCommandKind::RebuildTun
            | NodeCommandKind::UpdateRouting
            | NodeCommandKind::CreateNetwork
            | NodeCommandKind::PreviewNetworkProfile
            | NodeCommandKind::UpdateNetworkProfile
            | NodeCommandKind::PublishNetworkDiscovery
            | NodeCommandKind::UpdateNetworkDiscovery
            | NodeCommandKind::UnpublishNetworkDiscovery
            | NodeCommandKind::RefreshDiscoveryIndex
            | NodeCommandKind::RetryDiscoveryIndex
            | NodeCommandKind::PreviewJoinNetwork
            | NodeCommandKind::JoinNetwork
            | NodeCommandKind::SubmitJoinRequest
            | NodeCommandKind::WithdrawJoinRequest
            | NodeCommandKind::ResubmitJoinRequest
            | NodeCommandKind::PreviewInvitation
            | NodeCommandKind::RedeemInvitation
            | NodeCommandKind::LeaveNetwork
            | NodeCommandKind::AcknowledgeMembershipPolicy
            | NodeCommandKind::SetLocalExitCapability
            | NodeCommandKind::SetNodeDisplayName
            | NodeCommandKind::RotateNodeIdentity
            | NodeCommandKind::StartNode
            | NodeCommandKind::StopNode
            | NodeCommandKind::RestartNode
            | NodeCommandKind::CleanupResiduals
            | NodeCommandKind::Shutdown
            | NodeCommandKind::GetConfiguration
            | NodeCommandKind::PreviewConfiguration
            | NodeCommandKind::ApplyConfiguration
            | NodeCommandKind::RollbackConfiguration
            | NodeCommandKind::GetConfigurationHistory
            | NodeCommandKind::GetPolicy
            | NodeCommandKind::PreviewPolicy
            | NodeCommandKind::PreviewPolicyRollback
            | NodeCommandKind::ApplyPolicy
            | NodeCommandKind::RollbackPolicy
            | NodeCommandKind::GetPolicyHistory
            | NodeCommandKind::GetTrafficPolicy
            | NodeCommandKind::PreviewTrafficPolicy
            | NodeCommandKind::PreviewTrafficPolicyRollback
            | NodeCommandKind::ApplyTrafficPolicy
            | NodeCommandKind::RollbackTrafficPolicy
            | NodeCommandKind::GetTrafficPolicyHistory
            | NodeCommandKind::TestTrafficPolicy
            | NodeCommandKind::GetCoordinatorCandidates
            | NodeCommandKind::PublishCoordinatorCandidateDeclaration
    )
}

fn policy_target_kind(kind: NodeCommandKind) -> (PolicyAction, ResourceKind) {
    match kind {
        NodeCommandKind::ListNetworkGroups => (PolicyAction::Read, ResourceKind::Group),
        NodeCommandKind::PreviewNetworkGroups | NodeCommandKind::ApplyNetworkGroups => {
            (PolicyAction::Update, ResourceKind::Group)
        }
        NodeCommandKind::GetSnapshot
        | NodeCommandKind::GetUiManifest
        | NodeCommandKind::GetDiagnostics
        | NodeCommandKind::GetBlacklist
        | NodeCommandKind::GetNetworkAllocation
        | NodeCommandKind::PreviewNetworkProfile
        | NodeCommandKind::PreviewJoinNetwork
        | NodeCommandKind::ListJoinRequests
        | NodeCommandKind::ListNetworkMembers
        | NodeCommandKind::PreviewMemberRemoval
        | NodeCommandKind::RefreshDiscoveryIndex
        | NodeCommandKind::RetryDiscoveryIndex
        | NodeCommandKind::GetCoordinatorCandidates
        | NodeCommandKind::GetAdminRecoveryStatus
        | NodeCommandKind::ListAdminRecoveries => (PolicyAction::Read, ResourceKind::Network),
        NodeCommandKind::GetConfiguration
        | NodeCommandKind::PreviewConfiguration
        | NodeCommandKind::GetConfigurationHistory => (PolicyAction::Read, ResourceKind::Keys),
        NodeCommandKind::GetPolicy
        | NodeCommandKind::PreviewPolicy
        | NodeCommandKind::PreviewPolicyRollback
        | NodeCommandKind::GetPolicyHistory => (PolicyAction::Read, ResourceKind::SecurityPolicy),
        NodeCommandKind::GetTrafficPolicy | NodeCommandKind::GetTrafficPolicyHistory => {
            (PolicyAction::Read, ResourceKind::TrafficPolicy)
        }
        NodeCommandKind::PreviewTrafficPolicy | NodeCommandKind::PreviewTrafficPolicyRollback => {
            (PolicyAction::Read, ResourceKind::TrafficPolicy)
        }
        NodeCommandKind::ApplyTrafficPolicy => (PolicyAction::Update, ResourceKind::TrafficPolicy),
        NodeCommandKind::RollbackTrafficPolicy => {
            (PolicyAction::Recover, ResourceKind::TrafficPolicy)
        }
        NodeCommandKind::TestTrafficPolicy => (PolicyAction::Test, ResourceKind::TrafficPolicy),
        NodeCommandKind::ApplyConfiguration
        | NodeCommandKind::SetNodeDisplayName
        | NodeCommandKind::RotateNodeIdentity => (PolicyAction::Update, ResourceKind::Keys),
        NodeCommandKind::RollbackConfiguration => (PolicyAction::Recover, ResourceKind::Keys),
        NodeCommandKind::ApplyPolicy => (PolicyAction::Update, ResourceKind::SecurityPolicy),
        NodeCommandKind::RollbackPolicy => (PolicyAction::Recover, ResourceKind::SecurityPolicy),
        NodeCommandKind::StartNetworks => (PolicyAction::Enable, ResourceKind::Network),
        NodeCommandKind::StopNetworks => (PolicyAction::Disable, ResourceKind::Network),
        NodeCommandKind::RestartNetworks
        | NodeCommandKind::RebuildTun
        | NodeCommandKind::UpdateNetworkAllocation
        | NodeCommandKind::UpdateNetworkProfile
        | NodeCommandKind::PublishNetworkDiscovery
        | NodeCommandKind::UpdateNetworkDiscovery
        | NodeCommandKind::UnpublishNetworkDiscovery
        | NodeCommandKind::UpdateCoordinatorCandidates
        | NodeCommandKind::PublishCoordinatorCandidateDeclaration
        | NodeCommandKind::RestartNode => (PolicyAction::Update, ResourceKind::Network),
        NodeCommandKind::SubmitAdminRecovery
        | NodeCommandKind::RevokeAdminRecovery
        | NodeCommandKind::ExecuteAdminRecovery => (PolicyAction::Recover, ResourceKind::Network),
        NodeCommandKind::CreateNetwork | NodeCommandKind::StartNode => {
            (PolicyAction::Create, ResourceKind::Network)
        }
        NodeCommandKind::JoinNetwork
        | NodeCommandKind::SubmitJoinRequest
        | NodeCommandKind::CreateInvitation
        | NodeCommandKind::RedeemInvitation => (PolicyAction::Create, ResourceKind::Membership),
        NodeCommandKind::ListInvitations
        | NodeCommandKind::GetInvitationStatus
        | NodeCommandKind::PreviewInvitation => (PolicyAction::Read, ResourceKind::Membership),
        NodeCommandKind::RevokeInvitation => (PolicyAction::Remove, ResourceKind::Membership),
        NodeCommandKind::ReviewJoinRequest
        | NodeCommandKind::BatchReviewJoinRequests
        | NodeCommandKind::ChangeMemberLifecycle
        | NodeCommandKind::ChangeMemberLifecycleBatch
        | NodeCommandKind::WithdrawJoinRequest
        | NodeCommandKind::ResubmitJoinRequest => (PolicyAction::Update, ResourceKind::Membership),
        NodeCommandKind::LeaveNetwork => (PolicyAction::Remove, ResourceKind::Membership),
        NodeCommandKind::AcknowledgeMembershipPolicy => {
            (PolicyAction::Update, ResourceKind::Membership)
        }
        NodeCommandKind::UpdateRouting => (PolicyAction::Update, ResourceKind::TrafficPolicy),
        NodeCommandKind::SetNetworkRole | NodeCommandKind::SetLocalExitCapability => {
            (PolicyAction::Update, ResourceKind::Capability)
        }
        NodeCommandKind::BanClient | NodeCommandKind::UnbanClient => {
            (PolicyAction::Update, ResourceKind::SecurityPolicy)
        }
        NodeCommandKind::ProbePeer => (PolicyAction::Test, ResourceKind::Capability),
        NodeCommandKind::StopNode | NodeCommandKind::Shutdown => {
            (PolicyAction::Disable, ResourceKind::Capability)
        }
        NodeCommandKind::CleanupResiduals => (PolicyAction::Recover, ResourceKind::Network),
        NodeCommandKind::TestPolicy => (PolicyAction::Test, ResourceKind::SecurityPolicy),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NetworkTargets {
    None,
    Named(Vec<String>),
    All,
}

fn command_network_targets(command: &NodeCommand) -> NetworkTargets {
    match command {
        NodeCommand::GetSnapshot
        | NodeCommand::GetUiManifest
        | NodeCommand::GetDiagnostics
        | NodeCommand::CreateNetwork(_)
        | NodeCommand::PreviewJoinNetwork(_)
        | NodeCommand::JoinNetwork(_)
        | NodeCommand::SetLocalExitCapability(_)
        | NodeCommand::SetNodeDisplayName(_)
        | NodeCommand::RotateNodeIdentity(_)
        | NodeCommand::StartNode
        | NodeCommand::StopNode
        | NodeCommand::RestartNode
        | NodeCommand::Shutdown
        | NodeCommand::GetConfiguration
        | NodeCommand::PreviewConfiguration(_)
        | NodeCommand::ApplyConfiguration(_)
        | NodeCommand::RollbackConfiguration(_)
        | NodeCommand::RefreshDiscoveryIndex { .. }
        | NodeCommand::RetryDiscoveryIndex
        | NodeCommand::GetConfigurationHistory
        | NodeCommand::GetPolicy
        | NodeCommand::PreviewPolicy(_)
        | NodeCommand::PreviewPolicyRollback(_)
        | NodeCommand::ApplyPolicy(_)
        | NodeCommand::RollbackPolicy(_)
        | NodeCommand::GetPolicyHistory
        | NodeCommand::GetTrafficPolicy
        | NodeCommand::PreviewTrafficPolicy(_)
        | NodeCommand::PreviewTrafficPolicyRollback(_)
        | NodeCommand::ApplyTrafficPolicy(_)
        | NodeCommand::RollbackTrafficPolicy(_)
        | NodeCommand::GetTrafficPolicyHistory
        | NodeCommand::TestTrafficPolicy(_) => NetworkTargets::None,
        NodeCommand::StartNetworks { selection } => match selection {
            super::NodeNetworkSelection::Named(names) => NetworkTargets::Named(names.clone()),
            super::NodeNetworkSelection::None => NetworkTargets::None,
            super::NodeNetworkSelection::Default | super::NodeNetworkSelection::All => {
                NetworkTargets::All
            }
        },
        NodeCommand::StopNetworks { networks, all }
        | NodeCommand::RestartNetworks { networks, all } => {
            if *all {
                NetworkTargets::All
            } else {
                NetworkTargets::Named(networks.clone())
            }
        }
        NodeCommand::RebuildTun { network_name } => {
            NetworkTargets::Named(vec![network_name.clone()])
        }
        NodeCommand::GetCoordinatorCandidates(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::UpdateCoordinatorCandidates(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::PublishCoordinatorCandidateDeclaration(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::SubmitAdminRecovery(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::GetAdminRecoveryStatus(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::ListAdminRecoveries(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::RevokeAdminRecovery(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::ExecuteAdminRecovery(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::ListJoinRequests(command) => {
            NetworkTargets::Named(vec![command.network_id.clone()])
        }
        NodeCommand::ListNetworkGroups { network_id } => {
            NetworkTargets::Named(vec![network_id.to_string()])
        }
        NodeCommand::PreviewNetworkGroups(command) | NodeCommand::ApplyNetworkGroups(command) => {
            NetworkTargets::Named(vec![command.network_id.to_string()])
        }
        NodeCommand::ListNetworkMembers(command) => {
            NetworkTargets::Named(vec![command.network_id.clone()])
        }
        NodeCommand::PreviewMemberRemoval(command) => {
            NetworkTargets::Named(vec![command.network_id.clone()])
        }
        NodeCommand::ChangeMemberLifecycle(command) => {
            NetworkTargets::Named(vec![command.network_id.clone()])
        }
        NodeCommand::ChangeMemberLifecycleBatch(command) => {
            NetworkTargets::Named(vec![command.network_id.to_string()])
        }
        NodeCommand::SubmitJoinRequest(command) => {
            NetworkTargets::Named(vec![command.network_id.clone()])
        }
        NodeCommand::ReviewJoinRequest(command) => {
            NetworkTargets::Named(vec![command.network_id.clone()])
        }
        NodeCommand::BatchReviewJoinRequests(command) => {
            NetworkTargets::Named(vec![command.network_id.clone()])
        }
        NodeCommand::WithdrawJoinRequest(command) => {
            NetworkTargets::Named(vec![command.network_id.clone()])
        }
        NodeCommand::ResubmitJoinRequest(command) => {
            NetworkTargets::Named(vec![command.network_id.clone()])
        }
        NodeCommand::TestPolicy(command) => {
            NetworkTargets::Named(vec![command.network_id.to_string()])
        }
        NodeCommand::CreateInvitation(command) => {
            NetworkTargets::Named(vec![command.network_id.to_string()])
        }
        NodeCommand::ListInvitations(command) => {
            NetworkTargets::Named(vec![command.network_id.to_string()])
        }
        NodeCommand::GetInvitationStatus(command) => {
            NetworkTargets::Named(vec![command.network_id.to_string()])
        }
        NodeCommand::RevokeInvitation(command) => {
            NetworkTargets::Named(vec![command.network_id.to_string()])
        }
        NodeCommand::PreviewInvitation(command) => {
            NetworkTargets::Named(vec![command.network_id.to_string()])
        }
        NodeCommand::RedeemInvitation(command) => {
            NetworkTargets::Named(vec![command.request.network_id.to_string()])
        }
        NodeCommand::LeaveNetwork(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::AcknowledgeMembershipPolicy(command) => {
            NetworkTargets::Named(vec![command.network_id.clone()])
        }
        NodeCommand::UpdateRouting(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::SetNetworkRole(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::GetBlacklist { network_name }
        | NodeCommand::GetNetworkAllocation { network_name } => {
            NetworkTargets::Named(vec![network_name.clone()])
        }
        NodeCommand::PreviewNetworkProfile(command)
        | NodeCommand::UpdateNetworkProfile(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::PublishNetworkDiscovery(command)
        | NodeCommand::UpdateNetworkDiscovery(command)
        | NodeCommand::UnpublishNetworkDiscovery(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::BanClient(command) | NodeCommand::UnbanClient(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::UpdateNetworkAllocation(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::ProbePeer(command) => {
            NetworkTargets::Named(vec![command.network_name.clone()])
        }
        NodeCommand::CleanupResiduals { networks, all } => {
            if *all {
                NetworkTargets::All
            } else {
                NetworkTargets::Named(networks.clone())
            }
        }
    }
}
