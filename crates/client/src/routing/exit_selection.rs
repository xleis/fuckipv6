//! Runtime enforcement of administrator-owned Exit selection.
//!
//! The shared domain resolution owns deny-first rule semantics. This module is
//! the trusted boundary between an authenticated member directory and the data
//! plane: it validates directory freshness and policy revision monotonicity,
//! turns roster observations into health evidence, and fails closed whenever a
//! decision cannot be proven from fresh authority.

use std::collections::BTreeMap;

use fuckipv6_common::domain::{
    DomainError, ExitAvailabilitySource, ExitAvailabilityState, ExitContributionAvailability,
    ExitSelectionResolution, ExitSessionTransition, NetworkId, NetworkMember,
    NetworkMemberDirectory, NetworkMemberOnlineState, NodeId,
};

pub(crate) const EXIT_SELECTION_DIRECTORY_MAX_AGE_MS: u64 = 90_000;
pub(crate) const EXIT_SELECTION_AVAILABILITY_MAX_AGE_MS: u64 = 90_000;

/// Result of merging a directory into the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitSelectionDirectoryUpdate {
    Applied,
    /// The existing directory is newer by policy revision or generation and was
    /// deliberately retained. This is not permission to clear the gate.
    IgnoredStale,
}

/// A directory rejected before it can influence selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExitSelectionRuntimeDenial {
    MissingNetworkContext,
    DirectoryNetworkMismatch,
    InvalidPolicyRevision,
    InvalidPolicy(DomainError),
    DirectoryUnavailable,
    RequesterNotInRoster,
    RequesterNotActive,
    Selection(DomainError),
}

impl ExitSelectionRuntimeDenial {
    pub(crate) fn reason_code(&self) -> &str {
        match self {
            Self::MissingNetworkContext => "exit.selection.missing_network_context",
            Self::DirectoryNetworkMismatch => "exit.selection.directory_network_mismatch",
            Self::InvalidPolicyRevision => "exit.selection.invalid_policy_revision",
            Self::InvalidPolicy(error) => error.code(),
            Self::DirectoryUnavailable => "exit.selection.directory_unavailable",
            Self::RequesterNotInRoster => "exit.selection.requester_not_in_roster",
            Self::RequesterNotActive => "exit.selection.requester_not_active",
            Self::Selection(error) => error.code(),
        }
    }
}

/// Stateful per-network selection gate. Policy and roster updates are pushed by
/// the runtime control plane; packet handling only reads this cached authority.
#[derive(Debug)]
pub(crate) struct ExitSelectionGate {
    local_node_id: NodeId,
    network_id: Option<NetworkId>,
    member_directory: Option<NetworkMemberDirectory>,
    member_directory_received_at_unix_ms: Option<u64>,
    current_exit: Option<NodeId>,
    pending_exit: Option<NodeId>,
}

impl ExitSelectionGate {
    pub(crate) fn new(local_node_id: NodeId, network_id: Option<NetworkId>) -> Self {
        Self {
            local_node_id,
            network_id,
            member_directory: None,
            member_directory_received_at_unix_ms: None,
            current_exit: None,
            pending_exit: None,
        }
    }

    /// Merge an authenticated directory projection. A lower policy revision or
    /// an older generation at the same revision never replaces fresher state.
    pub(crate) fn replace_member_directory(
        &mut self,
        directory: NetworkMemberDirectory,
        received_at_unix_ms: u64,
    ) -> Result<ExitSelectionDirectoryUpdate, ExitSelectionRuntimeDenial> {
        let network_id = self
            .network_id
            .as_ref()
            .ok_or(ExitSelectionRuntimeDenial::MissingNetworkContext)?;
        if directory.network_id != *network_id {
            return Err(ExitSelectionRuntimeDenial::DirectoryNetworkMismatch);
        }
        if directory.exit_selection_policy_revision == 0 {
            return Err(ExitSelectionRuntimeDenial::InvalidPolicyRevision);
        }
        directory
            .exit_selection_policy
            .validate()
            .map_err(ExitSelectionRuntimeDenial::InvalidPolicy)?;

        if let Some(current) = self.member_directory.as_ref() {
            let incoming_is_older = directory.exit_selection_policy_revision
                < current.exit_selection_policy_revision
                || (directory.exit_selection_policy_revision
                    == current.exit_selection_policy_revision
                    && directory.generated_at_unix_ms < current.generated_at_unix_ms);
            if incoming_is_older {
                return Ok(ExitSelectionDirectoryUpdate::IgnoredStale);
            }
        }

        self.member_directory = Some(directory);
        self.member_directory_received_at_unix_ms = Some(received_at_unix_ms);
        Ok(ExitSelectionDirectoryUpdate::Applied)
    }

    pub(crate) fn current_exit_name(&self) -> Option<&str> {
        let exit = self.current_exit.as_ref()?;
        self.member_directory
            .as_ref()?
            .members
            .iter()
            .find(|member| &member.node_id == exit)?
            .display_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
    }

    pub(crate) fn clear_member_directory(&mut self) {
        self.member_directory = None;
        self.member_directory_received_at_unix_ms = None;
        self.current_exit = None;
        self.pending_exit = None;
    }

    /// Record the Exit currently carrying this node's established session.
    pub(crate) fn set_current_exit(&mut self, exit: Option<NodeId>) {
        self.current_exit = exit;
    }

    pub(crate) fn current_exit(&self) -> Option<&NodeId> {
        self.current_exit.as_ref()
    }

    /// Stage an administrator-authorized replacement without changing the
    /// established Exit. Packet admission must stay closed until recovery
    /// evidence commits this pending target.
    pub(crate) fn begin_pending_exit(&mut self, exit: NodeId) -> bool {
        if self.pending_exit.is_some() || self.current_exit.as_ref() == Some(&exit) {
            return false;
        }
        self.pending_exit = Some(exit);
        true
    }

    pub(crate) fn pending_exit(&self) -> Option<&NodeId> {
        self.pending_exit.as_ref()
    }

    /// Commit exactly the staged target. Callers must only invoke this after a
    /// successful recovery pass with complete traffic-session validation.
    pub(crate) fn commit_pending_exit(&mut self) -> Option<NodeId> {
        let pending = self.pending_exit.take()?;
        self.current_exit = Some(pending.clone());
        Some(pending)
    }

    pub(crate) fn discard_pending_exit(&mut self) {
        self.pending_exit = None;
    }

    /// Resolve the final administrator-authorized set for the local member.
    /// Missing, stale or invalid authority always fails closed.
    pub(crate) fn resolution(
        &self,
        now_unix_ms: u64,
    ) -> Result<ExitSelectionResolution, ExitSelectionRuntimeDenial> {
        let directory = trusted_directory(
            self.network_id.as_ref(),
            self.member_directory.as_ref(),
            self.member_directory_received_at_unix_ms,
            now_unix_ms,
        )?;
        resolve_directory_exit_selection(&self.local_node_id, directory, now_unix_ms)
    }

    /// Select the Exit for a new or reopened session. `requested` is the local
    /// preference and may not escape the administrator-authorized set.
    pub(crate) fn select_for_session(
        &self,
        now_unix_ms: u64,
        requested: Option<&NodeId>,
    ) -> Result<NodeId, ExitSelectionRuntimeDenial> {
        self.resolution(now_unix_ms)?
            .select_for_session(requested)
            .map_err(ExitSelectionRuntimeDenial::Selection)
    }

    /// Plan the transition for the established session using the current
    /// directory policy. The caller applies the returned action before routing
    /// another packet through the old Exit.
    pub(crate) fn plan_current_session_transition(
        &self,
        now_unix_ms: u64,
    ) -> Result<ExitSessionTransition, ExitSelectionRuntimeDenial> {
        let directory = self.fresh_directory(now_unix_ms)?;
        let resolution = self.resolution(now_unix_ms)?;
        Ok(resolution
            .plan_session_transition(self.current_exit.as_ref(), &directory.exit_selection_policy))
    }

    fn fresh_directory(
        &self,
        now_unix_ms: u64,
    ) -> Result<&NetworkMemberDirectory, ExitSelectionRuntimeDenial> {
        trusted_directory(
            self.network_id.as_ref(),
            self.member_directory.as_ref(),
            self.member_directory_received_at_unix_ms,
            now_unix_ms,
        )
    }
}

/// Validate the one directory snapshot that both runtime admission and the UI
/// authority projection are allowed to trust. Keeping freshness and identity
/// checks here prevents the state store from growing a second, weaker gate.
pub(crate) fn trusted_directory<'a>(
    expected_network_id: Option<&NetworkId>,
    directory: Option<&'a NetworkMemberDirectory>,
    received_at_unix_ms: Option<u64>,
    now_unix_ms: u64,
) -> Result<&'a NetworkMemberDirectory, ExitSelectionRuntimeDenial> {
    let network_id =
        expected_network_id.ok_or(ExitSelectionRuntimeDenial::MissingNetworkContext)?;
    let directory = directory.ok_or(ExitSelectionRuntimeDenial::DirectoryUnavailable)?;
    if directory.network_id != *network_id || directory.exit_selection_policy_revision == 0 {
        return Err(ExitSelectionRuntimeDenial::DirectoryUnavailable);
    }
    let received_at =
        received_at_unix_ms.ok_or(ExitSelectionRuntimeDenial::DirectoryUnavailable)?;
    let received_is_fresh =
        now_unix_ms.saturating_sub(received_at) <= EXIT_SELECTION_DIRECTORY_MAX_AGE_MS;
    let generated_is_fresh = now_unix_ms.saturating_sub(directory.generated_at_unix_ms)
        <= EXIT_SELECTION_DIRECTORY_MAX_AGE_MS;
    if !received_is_fresh || !generated_is_fresh {
        return Err(ExitSelectionRuntimeDenial::DirectoryUnavailable);
    }
    directory
        .exit_selection_policy
        .validate()
        .map_err(ExitSelectionRuntimeDenial::InvalidPolicy)?;
    Ok(directory)
}

/// Resolve one subject against a directory already validated by
/// [`trusted_directory`]. This is the shared implementation consumed by both
/// data-plane admission and the node snapshot projection.
pub(crate) fn resolve_directory_exit_selection(
    subject_node_id: &NodeId,
    directory: &NetworkMemberDirectory,
    now_unix_ms: u64,
) -> Result<ExitSelectionResolution, ExitSelectionRuntimeDenial> {
    let subject = directory
        .members
        .iter()
        .find(|member| &member.node_id == subject_node_id)
        .ok_or(ExitSelectionRuntimeDenial::RequesterNotInRoster)?;
    if !subject.lifecycle_state.grants_network_access() {
        return Err(ExitSelectionRuntimeDenial::RequesterNotActive);
    }

    let availability = exit_selection_availability_map(directory, now_unix_ms);
    directory
        .exit_selection_policy
        .resolve(
            directory.exit_selection_policy_revision,
            subject_node_id,
            &availability,
        )
        .map_err(ExitSelectionRuntimeDenial::Selection)
}

/// Build the health evidence used by deny-first resolution. Missing, stale,
/// inactive and offline members are never treated as selectable.
pub(crate) fn exit_selection_availability_map(
    directory: &NetworkMemberDirectory,
    now_unix_ms: u64,
) -> BTreeMap<NodeId, ExitContributionAvailability> {
    directory
        .exit_selection_policy
        .available_exits
        .iter()
        .map(|exit| {
            let observed = directory
                .members
                .iter()
                .find(|member| &member.node_id == exit)
                .map(|member| exit_member_availability(member, now_unix_ms))
                .unwrap_or_else(|| ExitContributionAvailability {
                    state: ExitAvailabilityState::Unavailable,
                    source: ExitAvailabilitySource::NotObserved,
                    observed_at_unix_ms: None,
                    declared_available: None,
                    reason_code: Some("exit.selection.exit_not_in_roster".into()),
                });
            (exit.clone(), observed)
        })
        .collect()
}

fn exit_member_availability(
    member: &NetworkMember,
    now_unix_ms: u64,
) -> ExitContributionAvailability {
    if !member.lifecycle_state.grants_network_access() {
        return unavailable_from_member(member, "exit.selection.member_inactive");
    }
    if member.presence.state == NetworkMemberOnlineState::Offline {
        return unavailable_from_member(member, "exit.selection.member_offline");
    }

    let availability = &member.exit_availability;
    if !availability.is_fresh(now_unix_ms, EXIT_SELECTION_AVAILABILITY_MAX_AGE_MS) {
        return match availability.observed_at_unix_ms {
            Some(observed_at_unix_ms) => ExitContributionAvailability {
                state: ExitAvailabilityState::Unknown,
                source: availability.source,
                observed_at_unix_ms: Some(observed_at_unix_ms),
                declared_available: availability.declared_available,
                reason_code: Some("exit.availability.stale".into()),
            },
            None => ExitContributionAvailability {
                state: ExitAvailabilityState::Unknown,
                source: availability.source,
                observed_at_unix_ms: None,
                declared_available: availability.declared_available,
                reason_code: Some("exit.selection.availability_missing".into()),
            },
        };
    }
    availability.clone()
}

fn unavailable_from_member(
    member: &NetworkMember,
    reason_code: &str,
) -> ExitContributionAvailability {
    ExitContributionAvailability {
        state: ExitAvailabilityState::Unavailable,
        source: member.exit_availability.source,
        observed_at_unix_ms: member
            .presence
            .observed_at_unix_ms
            .or(member.exit_availability.observed_at_unix_ms),
        declared_available: member.exit_availability.declared_available,
        reason_code: Some(reason_code.into()),
    }
}
