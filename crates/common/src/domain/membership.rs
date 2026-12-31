use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::capability::CapabilityKind;
use super::ids::{ContentHash, NetworkId, NodeId};
use super::membership_lifecycle::{MemberLifecycleAction, MemberLifecycleStatus};
use super::{DomainError, DomainResult};

/// A member's governance role. Temporary Coordinator authority is intentionally
/// represented by `CoordinatorTerm`, never by mutating this durable role.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MembershipRole {
    Owner,
    Administrator,
    Member,
}

/// The durable state of one node's relationship with one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipState {
    Discovered,
    Applying,
    PendingApproval,
    Accepted,
    KeyReady,
    Connecting,
    Active,
    Degraded,
    Leaving,
    Left,
    Rejected,
    Suspended,
    Cancelled,
}

impl MembershipState {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Left | Self::Rejected | Self::Cancelled)
    }

    /// Data-plane resources are available only after keys are ready and the
    /// node is actually connected. Acceptance alone never grants access.
    pub fn can_access_network_resources(self) -> bool {
        matches!(self, Self::Active | Self::Degraded)
    }

    pub fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Discovered, Self::Applying)
                | (Self::Applying, Self::PendingApproval)
                | (Self::Applying, Self::Accepted)
                | (Self::Applying, Self::Cancelled)
                | (Self::PendingApproval, Self::Accepted)
                | (Self::PendingApproval, Self::Rejected)
                | (Self::Accepted, Self::KeyReady)
                | (Self::Accepted, Self::Leaving)
                | (Self::KeyReady, Self::Connecting)
                | (Self::KeyReady, Self::Leaving)
                | (Self::Connecting, Self::Active)
                | (Self::Connecting, Self::Degraded)
                | (Self::Connecting, Self::Leaving)
                | (Self::Active, Self::Degraded)
                | (Self::Active, Self::Leaving)
                | (Self::Active, Self::Suspended)
                | (Self::Degraded, Self::Active)
                | (Self::Degraded, Self::Leaving)
                | (Self::Degraded, Self::Suspended)
                | (Self::Suspended, Self::Active)
                | (Self::Suspended, Self::Leaving)
                | (Self::Leaving, Self::Left)
        )
    }
}

/// Exit contribution is an explicit network admission obligation, not a
/// capability silently enabled by joining.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitContributionObligation {
    Required,
    #[default]
    NotRequired,
}

/// Explicit Exit contribution policy. The legacy obligation/scope pair remains
/// on the wire for compatibility, but it cannot distinguish voluntary
/// contribution from a prohibition or an authorization flow. New policies bind
/// this mode into terms hashes and signed network data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitContributionMode {
    /// Members may explicitly opt in; joining never enables Exit locally.
    Autonomous,
    /// The member must provide Exit capacity as a condition of joining.
    RequiredOnJoin,
    /// Members may not contribute Exit capacity to this network.
    #[default]
    Disabled,
    /// Members may request authorization before contributing Exit capacity.
    ApprovalRequired,
}

impl ExitContributionMode {
    pub fn from_legacy(obligation: ExitContributionObligation) -> Self {
        match obligation {
            ExitContributionObligation::Required => Self::RequiredOnJoin,
            ExitContributionObligation::NotRequired => Self::Disabled,
        }
    }

    pub fn permits_contribution(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub fn requires_join_commitment(self) -> bool {
        matches!(self, Self::RequiredOnJoin)
    }

    pub fn requires_authorization(self) -> bool {
        matches!(self, Self::ApprovalRequired)
    }
}

/// The membership population covered by an Exit contribution obligation.
/// `NotApplicable` is the only valid scope when contribution is not required.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitContributionScope {
    #[default]
    NotApplicable,
    /// New members accept the obligation when they join. Existing members
    /// retain their previously acknowledged scope.
    JoiningMembers,
    /// Extends the obligation to existing members. Members who have not
    /// accepted that scope must consent before contributing Exit.
    AllMembers,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize)]
pub struct MembershipTerms {
    pub network_policy_revision: u64,
    pub privacy_policy_revision: u64,
    pub exit_contribution: ExitContributionObligation,
    #[serde(default)]
    pub exit_contribution_scope: ExitContributionScope,
    /// Explicit four-mode policy. Omitted from the canonical hash for legacy
    /// Required/JoiningMembers and NotRequired/NotApplicable records so their
    /// acknowledgements and signatures remain verifiable.
    #[serde(default)]
    pub exit_contribution_mode: ExitContributionMode,
    /// Capacity shown when these terms were acknowledged. Omitted for legacy
    /// memberships so their content hash remains stable.
    #[serde(default)]
    pub member_limit: Option<u32>,
}

impl MembershipTerms {
    pub fn content_hash(&self) -> DomainResult<ContentHash> {
        // Required/JoiningMembers and NotRequired/NotApplicable are the
        // canonical meaning of the pre-scope terms documents. Omitting the
        // field for those exact pairs keeps old acknowledgements verifiable;
        // AllMembers and any future non-legacy policy carries the field.
        #[derive(Serialize)]
        struct CanonicalTerms<'a> {
            network_policy_revision: u64,
            privacy_policy_revision: u64,
            exit_contribution: ExitContributionObligation,
            #[serde(skip_serializing_if = "Option::is_none")]
            exit_contribution_scope: Option<ExitContributionScope>,
            #[serde(skip_serializing_if = "Option::is_none")]
            exit_contribution_mode: Option<ExitContributionMode>,
            #[serde(skip_serializing_if = "Option::is_none")]
            member_limit: Option<u32>,
            #[serde(skip)]
            _marker: std::marker::PhantomData<&'a ()>,
        }

        let canonical = CanonicalTerms {
            network_policy_revision: self.network_policy_revision,
            privacy_policy_revision: self.privacy_policy_revision,
            exit_contribution: self.exit_contribution,
            exit_contribution_scope: (!self.has_legacy_exit_contribution_scope())
                .then_some(self.exit_contribution_scope),
            exit_contribution_mode: (!self.has_legacy_exit_contribution_mode())
                .then_some(self.exit_contribution_mode),
            member_limit: self.member_limit,
            _marker: std::marker::PhantomData,
        };
        let bytes = serde_json::to_vec(&canonical)
            .map_err(|_| DomainError::invalid_value("membership terms cannot be encoded"))?;
        Ok(ContentHash::from_bytes(&bytes))
    }

    fn has_legacy_exit_contribution_scope(&self) -> bool {
        self.exit_contribution_scope == legacy_exit_contribution_scope(self.exit_contribution)
            && !(self.exit_contribution == ExitContributionObligation::Required
                && self.exit_contribution_scope == ExitContributionScope::AllMembers)
    }

    pub(crate) fn has_legacy_exit_contribution_mode(&self) -> bool {
        self.exit_contribution_mode == ExitContributionMode::from_legacy(self.exit_contribution)
    }

    pub fn validate(&self) -> DomainResult<()> {
        if self.network_policy_revision == 0 || self.privacy_policy_revision == 0 {
            return Err(DomainError::invalid_value(
                "membership policy revisions must be positive",
            ));
        }
        if self.member_limit == Some(0) {
            return Err(DomainError::invalid_value(
                "membership member limit must be positive when set",
            ));
        }
        validate_exit_contribution_policy(
            self.exit_contribution,
            self.exit_contribution_scope,
            self.exit_contribution_mode,
        )
    }
}

impl<'de> Deserialize<'de> for MembershipTerms {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            #[derive(Deserialize)]
            struct RawMembershipTerms {
                network_policy_revision: u64,
                privacy_policy_revision: u64,
                exit_contribution: ExitContributionObligation,
                #[serde(default)]
                exit_contribution_scope: Option<ExitContributionScope>,
                #[serde(default)]
                exit_contribution_mode: Option<ExitContributionMode>,
                #[serde(default)]
                member_limit: Option<u32>,
            }

            let raw = RawMembershipTerms::deserialize(deserializer)?;
            Ok(Self {
                network_policy_revision: raw.network_policy_revision,
                privacy_policy_revision: raw.privacy_policy_revision,
                exit_contribution: raw.exit_contribution,
                exit_contribution_scope: raw
                    .exit_contribution_scope
                    .unwrap_or_else(|| legacy_exit_contribution_scope(raw.exit_contribution)),
                exit_contribution_mode: raw
                    .exit_contribution_mode
                    .unwrap_or_else(|| ExitContributionMode::from_legacy(raw.exit_contribution)),
                member_limit: raw.member_limit,
            })
        } else {
            #[derive(Deserialize)]
            struct WireMembershipTerms {
                network_policy_revision: u64,
                privacy_policy_revision: u64,
                exit_contribution: ExitContributionObligation,
                exit_contribution_scope: ExitContributionScope,
                exit_contribution_mode: ExitContributionMode,
                member_limit: Option<u32>,
            }

            let wire = WireMembershipTerms::deserialize(deserializer)?;
            Ok(Self {
                network_policy_revision: wire.network_policy_revision,
                privacy_policy_revision: wire.privacy_policy_revision,
                exit_contribution: wire.exit_contribution,
                exit_contribution_scope: wire.exit_contribution_scope,
                exit_contribution_mode: wire.exit_contribution_mode,
                member_limit: wire.member_limit,
            })
        }
    }
}

pub(crate) fn legacy_exit_contribution_scope(
    obligation: ExitContributionObligation,
) -> ExitContributionScope {
    match obligation {
        ExitContributionObligation::Required => ExitContributionScope::JoiningMembers,
        ExitContributionObligation::NotRequired => ExitContributionScope::NotApplicable,
    }
}

pub fn validate_exit_contribution_policy(
    obligation: ExitContributionObligation,
    scope: ExitContributionScope,
    mode: ExitContributionMode,
) -> DomainResult<()> {
    let obligation_matches = match mode {
        ExitContributionMode::RequiredOnJoin => {
            obligation == ExitContributionObligation::Required
                && scope != ExitContributionScope::NotApplicable
        }
        ExitContributionMode::Autonomous
        | ExitContributionMode::Disabled
        | ExitContributionMode::ApprovalRequired => {
            obligation == ExitContributionObligation::NotRequired
                && scope == ExitContributionScope::NotApplicable
        }
    };
    if !obligation_matches {
        return Err(DomainError::invalid_value(
            "exit contribution mode, obligation and scope must agree",
        ));
    }
    Ok(())
}

/// Proof that the owner was shown the exact terms before applying to a network.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct JoinTermsAck {
    pub terms_hash: ContentHash,
    pub acknowledged_at_unix_ms: u64,
}

/// Authoritative, sanitized member status shown by governance surfaces.
///
/// This is deliberately distinct from [`MembershipState`], which tracks the
/// local node's connection workflow. In particular, an approved roster member
/// is not reported as active until a live data-plane session observes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMemberStatus {
    Pending,
    Approved,
    Active,
    Degraded,
    Suspended,
    Exited,
    Removed,
    Expired,
}

/// Three-state presence. Unknown means the Coordinator has never observed the
/// member's data-plane session and must never be presented as offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMemberOnlineState {
    Online,
    Offline,
    Unknown,
}

/// Why presence has its current value. The timestamp lets both UIs display the
/// observation's freshness without inventing a client-side observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMemberObservationSource {
    LiveSession,
    DisconnectObserved,
    NotObserved,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkMemberPresence {
    pub state: NetworkMemberOnlineState,
    pub source: NetworkMemberObservationSource,
    #[serde(default)]
    pub observed_at_unix_ms: Option<u64>,
}

impl NetworkMemberPresence {
    pub fn unknown() -> Self {
        Self {
            state: NetworkMemberOnlineState::Unknown,
            source: NetworkMemberObservationSource::NotObserved,
            observed_at_unix_ms: None,
        }
    }

    pub fn live(observed_at_unix_ms: u64) -> Self {
        Self {
            state: NetworkMemberOnlineState::Online,
            source: NetworkMemberObservationSource::LiveSession,
            observed_at_unix_ms: Some(observed_at_unix_ms),
        }
    }

    pub fn disconnected(observed_at_unix_ms: u64) -> Self {
        Self {
            state: NetworkMemberOnlineState::Offline,
            source: NetworkMemberObservationSource::DisconnectObserved,
            observed_at_unix_ms: Some(observed_at_unix_ms),
        }
    }
}

/// One sanitized directory row. Fields that are not authorized or not known are
/// omitted rather than populated from unrelated network-wide declarations.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Deserialize)]
pub struct NetworkMember {
    pub node_id: NodeId,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub identity_fingerprint: Option<String>,
    pub role: MembershipRole,
    #[serde(default)]
    pub capabilities: Option<Vec<CapabilityKind>>,
    pub status: NetworkMemberStatus,
    /// Durable governance state. This is distinct from live connection status
    /// and is always supplied by the lifecycle ledger or an authoritative
    /// roster/request projection.
    pub lifecycle_state: MemberLifecycleStatus,
    /// Compare-and-swap revision for lifecycle mutations.
    pub revision: u64,
    /// Access generation used to invalidate old credentials and transfers.
    pub access_epoch: u64,
    /// Actions the authenticated viewer may currently attempt. The server still
    /// re-authorizes and re-checks the transition on mutation.
    #[serde(default)]
    pub available_actions: Vec<MemberLifecycleAction>,
    pub presence: NetworkMemberPresence,
    /// Authoritative Exit observation for this member. A roster declaration is
    /// not an observation, so missing evidence remains `unknown`.
    #[serde(default)]
    pub exit_availability: super::exit_contribution::ExitContributionAvailability,
    #[serde(default)]
    pub joined_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub avatar: Option<String>,
}

impl Serialize for NetworkMember {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        // JSON governance projections intentionally omit hidden optional
        // fields. Postcard is positional, so every field must still be emitted;
        // omitting an Option removes its tag and corrupts the next field.
        if serializer.is_human_readable() {
            #[derive(Serialize)]
            struct HumanReadable<'a> {
                node_id: &'a NodeId,
                #[serde(skip_serializing_if = "Option::is_none")]
                display_name: &'a Option<String>,
                #[serde(skip_serializing_if = "Option::is_none")]
                identity_fingerprint: &'a Option<String>,
                role: MembershipRole,
                #[serde(skip_serializing_if = "Option::is_none")]
                capabilities: &'a Option<Vec<CapabilityKind>>,
                status: NetworkMemberStatus,
                lifecycle_state: MemberLifecycleStatus,
                revision: u64,
                access_epoch: u64,
                available_actions: &'a [MemberLifecycleAction],
                presence: &'a NetworkMemberPresence,
                exit_availability: &'a super::exit_contribution::ExitContributionAvailability,
                #[serde(skip_serializing_if = "Option::is_none")]
                joined_at_unix_ms: &'a Option<u64>,
                #[serde(skip_serializing_if = "Option::is_none")]
                avatar: &'a Option<String>,
            }

            HumanReadable {
                node_id: &self.node_id,
                display_name: &self.display_name,
                identity_fingerprint: &self.identity_fingerprint,
                role: self.role,
                capabilities: &self.capabilities,
                status: self.status,
                lifecycle_state: self.lifecycle_state,
                revision: self.revision,
                access_epoch: self.access_epoch,
                available_actions: &self.available_actions,
                presence: &self.presence,
                exit_availability: &self.exit_availability,
                joined_at_unix_ms: &self.joined_at_unix_ms,
                avatar: &self.avatar,
            }
            .serialize(serializer)
        } else {
            #[derive(Serialize)]
            struct Wire<'a> {
                node_id: &'a NodeId,
                display_name: &'a Option<String>,
                identity_fingerprint: &'a Option<String>,
                role: MembershipRole,
                capabilities: &'a Option<Vec<CapabilityKind>>,
                status: NetworkMemberStatus,
                lifecycle_state: MemberLifecycleStatus,
                revision: u64,
                access_epoch: u64,
                available_actions: &'a [MemberLifecycleAction],
                presence: &'a NetworkMemberPresence,
                exit_availability: &'a super::exit_contribution::ExitContributionAvailability,
                joined_at_unix_ms: &'a Option<u64>,
                avatar: &'a Option<String>,
            }

            Wire {
                node_id: &self.node_id,
                display_name: &self.display_name,
                identity_fingerprint: &self.identity_fingerprint,
                role: self.role,
                capabilities: &self.capabilities,
                status: self.status,
                lifecycle_state: self.lifecycle_state,
                revision: self.revision,
                access_epoch: self.access_epoch,
                available_actions: &self.available_actions,
                presence: &self.presence,
                exit_availability: &self.exit_availability,
                joined_at_unix_ms: &self.joined_at_unix_ms,
                avatar: &self.avatar,
            }
            .serialize(serializer)
        }
    }
}

/// Server-owned snapshot. A directory never carries endpoints, invitation
/// material, approval prose, public-key bytes or transfer metadata.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkMemberDirectory {
    pub network_id: NetworkId,
    pub generated_at_unix_ms: u64,
    /// Role observed from the authoritative roster, never from a client claim.
    pub viewer_role: MembershipRole,
    pub can_manage_members: bool,
    /// Administrator Exit selection policy for this network. This is part of
    /// the authenticated member projection so per-member rules are only exposed
    /// to network members.
    #[serde(default)]
    pub exit_selection_policy: super::exit_selection::ExitSelectionPolicy,
    /// Revision of the network policy carried with the directory. Consumers
    /// must reject older revisions instead of replacing fresher governance.
    #[serde(default)]
    pub exit_selection_policy_revision: u64,
    /// Monotonic revision of the authoritative network record represented by
    /// this directory. Consumers use it to reject stale capability grants.
    #[serde(default)]
    pub network_revision: u64,
    /// Owner-declared capabilities from the same authoritative network record.
    /// This is an authorization input, not proof that any member enabled the
    /// capability locally. Missing declarations fail closed.
    #[serde(default)]
    pub capability_declarations: Vec<super::CapabilityKind>,
    pub members: Vec<NetworkMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct NetworkMembership {
    pub network_id: NetworkId,
    pub node_id: NodeId,
    pub state: MembershipState,
    pub role: MembershipRole,
    pub local_policy_revision: u64,
    pub terms: Option<MembershipTerms>,
    pub terms_ack: Option<JoinTermsAck>,
    /// Latest signed network terms observed by this node. This may be newer
    /// than `terms` while an existing member is deciding whether to accept a
    /// policy migration. It is never treated as acknowledged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_terms: Option<MembershipTerms>,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub suspension_reason: Option<String>,
}

impl NetworkMembership {
    pub fn new(
        network_id: NetworkId,
        node_id: NodeId,
        role: MembershipRole,
        now_unix_ms: u64,
    ) -> Self {
        Self {
            network_id,
            node_id,
            state: MembershipState::Discovered,
            role,
            local_policy_revision: 1,
            terms: None,
            terms_ack: None,
            current_terms: None,
            created_at_unix_ms: now_unix_ms,
            updated_at_unix_ms: now_unix_ms,
            suspension_reason: None,
        }
    }

    /// Capture the mandatory disclosure and move to `applying`. The caller must
    /// pass proof that this exact terms document was shown to the owner.
    pub fn begin_apply(
        &mut self,
        terms: MembershipTerms,
        ack: JoinTermsAck,
        now_unix_ms: u64,
    ) -> DomainResult<()> {
        terms.validate()?;
        if ack.terms_hash != terms.content_hash()? {
            return Err(DomainError::new(
                "domain.terms_not_acknowledged",
                "join terms acknowledgement does not match the displayed terms",
            ));
        }
        self.ensure_transition(MembershipState::Applying)?;
        self.current_terms = Some(terms.clone());
        self.terms = Some(terms);
        self.terms_ack = Some(ack);
        self.transition_to(MembershipState::Applying, now_unix_ms)
    }

    /// Record the latest signed network terms without treating them as an
    /// acknowledgement. Only a new Exit obligation for existing members
    /// requires their confirmation.
    /// Returns whether the locally persisted observation changed.
    pub fn observe_current_terms(
        &mut self,
        terms: MembershipTerms,
        now_unix_ms: u64,
    ) -> DomainResult<bool> {
        terms.validate()?;
        if now_unix_ms < self.updated_at_unix_ms {
            return Err(DomainError::invariant(
                "membership policy observation time moved backwards",
            ));
        }
        let unchanged = self
            .current_terms
            .as_ref()
            .map(MembershipTerms::content_hash)
            .transpose()?
            == Some(terms.content_hash()?);
        if unchanged {
            return Ok(false);
        }
        self.current_terms = Some(terms);
        self.updated_at_unix_ms = now_unix_ms;
        Ok(true)
    }

    /// Acknowledge exactly the current terms a member was shown. `AllMembers`
    /// migrations are invalidated unless the expected hash still matches the
    /// latest observation. Exit consent is validated by the node layer, where
    /// host capability is known.
    pub fn acknowledge_current_terms(
        &mut self,
        expected_terms_hash: &ContentHash,
        ack: JoinTermsAck,
        now_unix_ms: u64,
    ) -> DomainResult<()> {
        let current = self.current_terms.as_ref().ok_or_else(|| {
            DomainError::new(
                "domain.terms_not_acknowledged",
                "membership has no current network terms to acknowledge",
            )
        })?;
        let current_hash = current.content_hash()?;
        if &current_hash != expected_terms_hash || ack.terms_hash != current_hash {
            return Err(DomainError::new(
                "domain.membership_policy_changed",
                "membership policy changed after it was displayed",
            ));
        }
        if now_unix_ms < self.updated_at_unix_ms {
            return Err(DomainError::invariant(
                "membership policy acknowledgement time moved backwards",
            ));
        }
        self.terms = Some(current.clone());
        self.terms_ack = Some(ack);
        self.local_policy_revision = self.local_policy_revision.saturating_add(1);
        self.updated_at_unix_ms = now_unix_ms;
        Ok(())
    }

    /// Whether the current Exit obligation extends to existing members who
    /// have not consented to that scope. Policy revisions alone do not count.
    pub fn policy_confirmation_required(&self) -> bool {
        self.current_terms
            .as_ref()
            .is_some_and(|terms| terms.exit_contribution_scope == ExitContributionScope::AllMembers)
            && !(self.terms_ack.is_some()
                && self.terms.as_ref().is_some_and(|terms| {
                    terms.exit_contribution_scope == ExitContributionScope::AllMembers
                }))
    }

    pub fn require_approval(&mut self, now_unix_ms: u64) -> DomainResult<()> {
        self.transition_to(MembershipState::PendingApproval, now_unix_ms)
    }

    pub fn accept(&mut self, now_unix_ms: u64) -> DomainResult<()> {
        self.transition_to(MembershipState::Accepted, now_unix_ms)
    }

    pub fn reject(&mut self, now_unix_ms: u64) -> DomainResult<()> {
        self.transition_to(MembershipState::Rejected, now_unix_ms)
    }

    pub fn cancel(&mut self, now_unix_ms: u64) -> DomainResult<()> {
        self.transition_to(MembershipState::Cancelled, now_unix_ms)
    }

    pub fn mark_key_ready(&mut self, now_unix_ms: u64) -> DomainResult<()> {
        if self.terms_ack.is_none() {
            return Err(DomainError::new(
                "domain.terms_not_acknowledged",
                "membership has no accepted join terms",
            ));
        }
        self.transition_to(MembershipState::KeyReady, now_unix_ms)
    }

    pub fn transition_to(&mut self, target: MembershipState, now_unix_ms: u64) -> DomainResult<()> {
        self.ensure_transition(target)?;
        if now_unix_ms < self.updated_at_unix_ms {
            return Err(DomainError::invariant(
                "membership update time moved backwards",
            ));
        }
        self.state = target;
        self.updated_at_unix_ms = now_unix_ms;
        if !matches!(target, MembershipState::Suspended) {
            self.suspension_reason = None;
        }
        Ok(())
    }

    pub fn suspend(&mut self, reason: impl Into<String>, now_unix_ms: u64) -> DomainResult<()> {
        let reason = reason.into();
        if reason.is_empty() || reason.len() > 256 {
            return Err(DomainError::invalid_value(
                "membership suspension reason is invalid",
            ));
        }
        self.transition_to(MembershipState::Suspended, now_unix_ms)?;
        self.suspension_reason = Some(reason);
        Ok(())
    }

    /// Runtime-only states do not survive a process restart as if their old
    /// connections still existed. Durable governance state is preserved.
    pub fn recover_after_restart(&mut self, now_unix_ms: u64) -> DomainResult<()> {
        let recovered = match self.state {
            MembershipState::Applying => MembershipState::Discovered,
            MembershipState::Connecting | MembershipState::Active | MembershipState::Degraded => {
                MembershipState::KeyReady
            }
            state => state,
        };
        if recovered != self.state {
            if now_unix_ms < self.updated_at_unix_ms {
                return Err(DomainError::invariant(
                    "membership recovery time moved backwards",
                ));
            }
            // Recovery is a process-boundary reconciliation, not a normal
            // protocol transition; old live connections are never trusted.
            self.state = recovered;
            self.updated_at_unix_ms = now_unix_ms;
            self.suspension_reason = None;
        }
        Ok(())
    }

    pub fn validate(&self) -> DomainResult<()> {
        if self.local_policy_revision == 0 {
            return Err(DomainError::invalid_value(
                "local membership policy revision must be positive",
            ));
        }
        if self.updated_at_unix_ms < self.created_at_unix_ms {
            return Err(DomainError::invariant(
                "membership update time predates creation",
            ));
        }
        if self.state != MembershipState::Discovered && self.terms_ack.is_none() {
            return Err(DomainError::new(
                "domain.terms_not_acknowledged",
                "membership advanced without accepted join terms",
            ));
        }
        if let Some(terms) = &self.terms {
            terms.validate()?;
            if self.terms_ack.as_ref().map(|ack| &ack.terms_hash) != Some(&terms.content_hash()?) {
                return Err(DomainError::invariant(
                    "membership terms acknowledgement is inconsistent",
                ));
            }
        }
        if let Some(current) = &self.current_terms {
            current.validate()?;
        }
        Ok(())
    }

    fn ensure_transition(&self, target: MembershipState) -> DomainResult<()> {
        if !self.state.can_transition_to(target) {
            return Err(DomainError::new(
                "domain.invalid_membership_transition",
                format!(
                    "membership cannot transition from {:?} to {:?}",
                    self.state, target
                ),
            ));
        }
        Ok(())
    }
}
