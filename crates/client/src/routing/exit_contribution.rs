//! Runtime enforcement of node-owner Exit contribution restrictions.
//!
//! The shared domain evaluator owns the actual rule semantics. This module adds
//! the trusted runtime inputs that a packet datapath needs: the local owner
//! identity, the authoritative member roster, and Exit-only usage accounting.

use fuckipv6_common::domain::{
    authorize_exit_contribution, evaluate_exit_contribution_access, ContentHash,
    ExitContributionAccessDecision, ExitContributionAccessReason,
    ExitContributionAuthorizationInput, ExitContributionAuthorizationReason,
    ExitContributionAuthorizationSnapshot, ExitContributionMemberScope, ExitContributionMode,
    ExitContributionQuotaPeriod, ExitContributionRestrictions, ExitContributionUsage, GroupId,
    NetworkId, NetworkMemberDirectory, NodeId, NodeLocalAccessPolicy,
};
use std::collections::{BTreeMap, BTreeSet};

use crate::signaling::client::SignalingClient;

/// A roster older than this is not safe evidence for an owner restriction.
pub(crate) const EXIT_MEMBER_DIRECTORY_MAX_AGE_MS: u64 = 90_000;
const EXIT_BANDWIDTH_WINDOW_MS: u64 = 1_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExitContributionNetworkContext {
    pub(crate) mode: ExitContributionMode,
    pub(crate) policy_revision: u64,
    pub(crate) terms_hash: ContentHash,
    pub(crate) policy_confirmation_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExitContributionRuntimeDenial {
    MissingNetworkContext,
    NetworkContextUnavailable,
    PolicyUnavailable,
    PolicyOwnerMismatch,
    InvalidPolicy,
    PolicyConfirmationRequired,
    MemberDirectoryUnavailable,
    RequesterNotInRoster,
    RequesterNotActive,
    AccessDenied(ExitContributionAccessReason),
    AuthorizationDenied(ExitContributionAuthorizationReason),
}

impl ExitContributionRuntimeDenial {
    pub(crate) const fn reason_code(&self) -> &'static str {
        match self {
            Self::MissingNetworkContext => "exit.contribution.missing_network_context",
            Self::NetworkContextUnavailable => "exit.contribution.network_context_unavailable",
            Self::PolicyUnavailable => "exit.contribution.policy_unavailable",
            Self::PolicyOwnerMismatch => "exit.contribution.policy_owner_mismatch",
            Self::InvalidPolicy => "exit.contribution.invalid_policy",
            Self::PolicyConfirmationRequired => "exit.contribution.policy_confirmation_required",
            Self::MemberDirectoryUnavailable => "exit.contribution.member_directory_unavailable",
            Self::RequesterNotInRoster => "exit.contribution.requester_not_in_roster",
            Self::RequesterNotActive => "exit.contribution.requester_not_active",
            Self::AccessDenied(ExitContributionAccessReason::NetworkNotAllowed) => {
                "exit.contribution.network_not_allowed"
            }
            Self::AccessDenied(ExitContributionAccessReason::LocalVeto) => {
                "exit.contribution.local_veto"
            }
            Self::AccessDenied(ExitContributionAccessReason::MemberNotAllowed) => {
                "exit.contribution.member_not_allowed"
            }
            Self::AccessDenied(ExitContributionAccessReason::OutsideAllowedTime) => {
                "exit.contribution.outside_allowed_time"
            }
            Self::AccessDenied(ExitContributionAccessReason::BandwidthLimitExceeded) => {
                "exit.contribution.bandwidth_limit_exceeded"
            }
            Self::AccessDenied(ExitContributionAccessReason::TrafficQuotaExceeded) => {
                "exit.contribution.traffic_quota_exceeded"
            }
            Self::AccessDenied(ExitContributionAccessReason::InvalidPolicy) => {
                "exit.contribution.invalid_policy"
            }
            Self::AccessDenied(ExitContributionAccessReason::Allowed) => {
                "exit.contribution.allowed"
            }
            Self::AuthorizationDenied(ExitContributionAuthorizationReason::Authorized) => {
                "exit.contribution.authorized"
            }
            Self::AuthorizationDenied(ExitContributionAuthorizationReason::NetworkDisabled) => {
                "exit.contribution.network_disabled"
            }
            Self::AuthorizationDenied(
                ExitContributionAuthorizationReason::AuthorizationRequired,
            ) => "exit.contribution.authorization_required",
            Self::AuthorizationDenied(
                ExitContributionAuthorizationReason::AuthorizationPending,
            ) => "exit.contribution.authorization_pending",
            Self::AuthorizationDenied(
                ExitContributionAuthorizationReason::AuthorizationRejected,
            ) => "exit.contribution.authorization_rejected",
            Self::AuthorizationDenied(
                ExitContributionAuthorizationReason::AuthorizationExpired,
            ) => "exit.contribution.authorization_expired",
            Self::AuthorizationDenied(
                ExitContributionAuthorizationReason::AuthorizationSuperseded,
            ) => "exit.contribution.authorization_superseded",
            Self::AuthorizationDenied(ExitContributionAuthorizationReason::LocalVeto) => {
                "exit.contribution.local_veto"
            }
            Self::AuthorizationDenied(ExitContributionAuthorizationReason::LocalRestriction) => {
                "exit.contribution.local_restriction"
            }
        }
    }
}

/// Stateful, per-network Exit admission gate. It never reads configuration
/// files on the packet path; policy and roster updates are pushed by the
/// runtime control plane.
#[derive(Debug)]
pub(crate) struct ExitContributionGate {
    owner_node_id: NodeId,
    network_id: Option<NetworkId>,
    network_context: Option<ExitContributionNetworkContext>,
    policy: Option<NodeLocalAccessPolicy>,
    member_directory: Option<NetworkMemberDirectory>,
    member_directory_received_at_unix_ms: Option<u64>,
    authorization_requests: BTreeMap<NodeId, ExitContributionAuthorizationSnapshot>,
    usage_period_started_at_unix_ms: u64,
    bytes_forwarded: u64,
    bandwidth_window_started_at_unix_ms: Option<u64>,
    bandwidth_window_bytes: u64,
}

impl ExitContributionGate {
    pub(crate) fn new(owner_node_id: NodeId, network_id: Option<NetworkId>) -> Self {
        Self {
            owner_node_id,
            network_id,
            network_context: None,
            policy: None,
            member_directory: None,
            member_directory_received_at_unix_ms: None,
            authorization_requests: BTreeMap::new(),
            usage_period_started_at_unix_ms: 0,
            bytes_forwarded: 0,
            bandwidth_window_started_at_unix_ms: None,
            bandwidth_window_bytes: 0,
        }
    }

    /// Replace the authoritative owner policy. A revision or content change
    /// starts new local usage accounting so a newly configured quota cannot be
    /// charged for Exit traffic forwarded before it was activated.
    pub(crate) fn replace_policy(&mut self, policy: Option<NodeLocalAccessPolicy>) {
        if self.policy == policy {
            return;
        }
        self.policy = policy;
        self.reset_usage();
    }

    /// Replace the signed network terms that authorize Exit contribution. A
    /// missing context is never equivalent to permission.
    pub(crate) fn replace_network_context(&mut self, context: ExitContributionNetworkContext) {
        self.network_context = Some(context);
    }

    pub(crate) fn has_network_context(&self) -> bool {
        self.network_context.is_some()
    }

    pub(crate) fn clear_network_context(&mut self) {
        self.network_context = None;
        self.clear_authorization_requests();
    }

    pub(crate) fn replace_member_directory(
        &mut self,
        directory: NetworkMemberDirectory,
        received_at_unix_ms: u64,
    ) -> Result<(), ExitContributionRuntimeDenial> {
        let network_id = self
            .network_id
            .as_ref()
            .ok_or(ExitContributionRuntimeDenial::MissingNetworkContext)?;
        if directory.network_id != *network_id {
            return Err(ExitContributionRuntimeDenial::MemberDirectoryUnavailable);
        }
        self.member_directory = Some(directory);
        self.member_directory_received_at_unix_ms = Some(received_at_unix_ms);
        Ok(())
    }

    pub(crate) fn clear_member_directory(&mut self) {
        self.member_directory = None;
        self.member_directory_received_at_unix_ms = None;
    }

    pub(crate) fn clear_authorization_requests(&mut self) {
        self.authorization_requests.clear();
    }

    /// Check one authenticated Exit request without consuming quota. Call
    /// [`record_forwarded`](Self::record_forwarded) only after every remaining
    /// forwarding authorization succeeds.
    pub(crate) async fn authorize_with_signaling(
        &self,
        signaling: &SignalingClient,
        requester: &NodeId,
        now: u64,
        fresh: bool,
    ) -> Result<ExitContributionAccessDecision, ExitContributionRuntimeDenial> {
        let baseline = self.authorize(requester, now, &[]);
        if !matches!(
            &baseline,
            Err(ExitContributionRuntimeDenial::AccessDenied(
                ExitContributionAccessReason::MemberNotAllowed,
            ))
        ) {
            return baseline;
        }
        let selection = self
            .policy
            .as_ref()
            .and_then(|policy| policy.exit_contribution.as_ref());
        let group_ids = match selection.map(|selection| &selection.members) {
            Some(ExitContributionMemberScope::Selected { groups, .. }) if !groups.is_empty() => {
                groups
            }
            _ => return baseline,
        };
        let network_id = self
            .network_id
            .as_ref()
            .ok_or(ExitContributionRuntimeDenial::MissingNetworkContext)?;
        let member = self.authoritative_member(requester, now)?;
        let required: BTreeSet<_> = group_ids.iter().cloned().collect();
        let groups = signaling
            .service_group_memberships(network_id, requester, member.access_epoch, &required, fresh)
            .await
            .ok_or(ExitContributionRuntimeDenial::AccessDenied(
                ExitContributionAccessReason::MemberNotAllowed,
            ))?;
        self.authorize(requester, now, &groups.into_iter().collect::<Vec<_>>())
    }

    fn authorize(
        &self,
        requester_node_id: &NodeId,
        now_unix_ms: u64,
        groups: &[GroupId],
    ) -> Result<ExitContributionAccessDecision, ExitContributionRuntimeDenial> {
        let network_id = self
            .network_id
            .as_ref()
            .ok_or(ExitContributionRuntimeDenial::MissingNetworkContext)?;
        let network_context = self
            .network_context
            .as_ref()
            .ok_or(ExitContributionRuntimeDenial::NetworkContextUnavailable)?;
        if network_context.policy_confirmation_required {
            return Err(ExitContributionRuntimeDenial::PolicyConfirmationRequired);
        }
        let policy = self
            .policy
            .as_ref()
            .ok_or(ExitContributionRuntimeDenial::PolicyUnavailable)?;
        if policy.node_id != self.owner_node_id {
            return Err(ExitContributionRuntimeDenial::PolicyOwnerMismatch);
        }
        if policy.validate_at(now_unix_ms).is_err() {
            return Err(ExitContributionRuntimeDenial::InvalidPolicy);
        }

        let member = self.authoritative_member(requester_node_id, now_unix_ms)?;

        let usage = self.usage_for(now_unix_ms, policy.exit_contribution.as_ref());
        let decision = evaluate_exit_contribution_access(
            policy,
            requester_node_id,
            member.role,
            groups,
            network_id,
            usage,
            now_unix_ms,
        );
        if !decision.allowed {
            return Err(ExitContributionRuntimeDenial::AccessDenied(decision.reason));
        }

        let authorization = authorize_exit_contribution(ExitContributionAuthorizationInput {
            mode: network_context.mode,
            policy_revision: network_context.policy_revision,
            terms_hash: &network_context.terms_hash,
            request: self.authorization_requests.get(requester_node_id),
            local_veto: false,
            local_access_allowed: true,
            now_unix_ms,
        });
        if authorization != ExitContributionAuthorizationReason::Authorized {
            return Err(ExitContributionRuntimeDenial::AuthorizationDenied(
                authorization,
            ));
        }
        Ok(decision)
    }

    fn authoritative_member(
        &self,
        requester_node_id: &NodeId,
        now_unix_ms: u64,
    ) -> Result<&fuckipv6_common::domain::NetworkMember, ExitContributionRuntimeDenial> {
        let network_id = self
            .network_id
            .as_ref()
            .ok_or(ExitContributionRuntimeDenial::MissingNetworkContext)?;
        let directory = self
            .member_directory
            .as_ref()
            .ok_or(ExitContributionRuntimeDenial::MemberDirectoryUnavailable)?;
        if directory.network_id != *network_id {
            return Err(ExitContributionRuntimeDenial::MemberDirectoryUnavailable);
        }
        let received_at = self
            .member_directory_received_at_unix_ms
            .ok_or(ExitContributionRuntimeDenial::MemberDirectoryUnavailable)?;
        if now_unix_ms.saturating_sub(received_at) > EXIT_MEMBER_DIRECTORY_MAX_AGE_MS {
            return Err(ExitContributionRuntimeDenial::MemberDirectoryUnavailable);
        }
        let member = directory
            .members
            .iter()
            .find(|member| member.node_id == *requester_node_id)
            .ok_or(ExitContributionRuntimeDenial::RequesterNotInRoster)?;
        if !member.lifecycle_state.grants_network_access() {
            return Err(ExitContributionRuntimeDenial::RequesterNotActive);
        }
        Ok(member)
    }

    /// Account bytes that were accepted by every Exit forwarding check.
    pub(crate) fn record_forwarded(&mut self, bytes: usize, now_unix_ms: u64) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let quit_period_start = self
            .policy
            .as_ref()
            .and_then(|policy| policy.exit_contribution.as_ref())
            .and_then(|restrictions| restrictions.traffic_quota.as_ref())
            .map(|quota| quota.period.period_start(now_unix_ms));
        let period_started_at = quit_period_start
            .unwrap_or_else(|| ExitContributionQuotaPeriod::Daily.period_start(now_unix_ms));
        if self.usage_period_started_at_unix_ms != period_started_at {
            self.usage_period_started_at_unix_ms = period_started_at;
            self.bytes_forwarded = 0;
        }
        self.bytes_forwarded = self.bytes_forwarded.saturating_add(bytes);

        let window_expired = self
            .bandwidth_window_started_at_unix_ms
            .is_none_or(|started_at| {
                now_unix_ms.saturating_sub(started_at) >= EXIT_BANDWIDTH_WINDOW_MS
            });
        if window_expired {
            self.bandwidth_window_started_at_unix_ms = Some(now_unix_ms);
            self.bandwidth_window_bytes = 0;
        }
        self.bandwidth_window_bytes = self.bandwidth_window_bytes.saturating_add(bytes);
    }

    fn usage_for(
        &self,
        now_unix_ms: u64,
        restrictions: Option<&ExitContributionRestrictions>,
    ) -> ExitContributionUsage {
        let quota_period_start = restrictions
            .and_then(|restrictions| restrictions.traffic_quota.as_ref())
            .map(|quota| quota.period.period_start(now_unix_ms));
        let bytes_forwarded = match quota_period_start {
            Some(period_start) if self.usage_period_started_at_unix_ms == period_start => {
                self.bytes_forwarded
            }
            Some(_) => 0,
            None if self.usage_period_started_at_unix_ms
                == ExitContributionQuotaPeriod::Daily.period_start(now_unix_ms) =>
            {
                self.bytes_forwarded
            }
            None => 0,
        };
        let observed_bandwidth_kbps = self
            .bandwidth_window_started_at_unix_ms
            .and_then(|started_at| {
                let elapsed_ms = now_unix_ms.saturating_sub(started_at);
                (elapsed_ms > 0 && elapsed_ms < EXIT_BANDWIDTH_WINDOW_MS).then(|| {
                    self.bandwidth_window_bytes
                        .saturating_mul(8)
                        .checked_div(elapsed_ms)
                        .unwrap_or(u64::MAX)
                })
            })
            .unwrap_or(0);
        ExitContributionUsage {
            period_started_at_unix_ms: quota_period_start
                .unwrap_or(self.usage_period_started_at_unix_ms),
            bytes_forwarded,
            observed_bandwidth_kbps,
        }
    }

    fn reset_usage(&mut self) {
        self.usage_period_started_at_unix_ms = 0;
        self.bytes_forwarded = 0;
        self.bandwidth_window_started_at_unix_ms = None;
        self.bandwidth_window_bytes = 0;
    }
}
