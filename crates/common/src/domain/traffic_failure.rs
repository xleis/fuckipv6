//! Failure handling for the traffic data plane.
//!
//! Routing failures are security decisions, not implicit hints to use the host
//! route. The default is failure-closed. Direct fallback exists only when an
//! owner/administrator has explicitly confirmed the exact failure classes that
//! may use it, and route-level hard constraints always win.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::audit::{AuditEntry, AuditOutcome};
use super::ids::{AuditId, NetworkId, NodeId};
use super::traffic_policy::{TrafficAction, TrafficDefaultConfirmedBy};
use super::{DomainError, DomainResult};

/// A condition that prevents the selected route from being used.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TrafficFailureKind {
    /// Process identity could not be established for an application condition.
    UnknownApplication,
    /// DNS resolution did not produce an answer before the deadline.
    DnsResolutionTimeout,
    /// DNS answers failed authenticity/consistency checks and may be poisoned.
    DnsPollutionDetected,
    /// The selected network or concrete Exit is no longer available.
    ExitUnavailable,
    /// No authorized network path could be selected.
    NetworkSelectionUnavailable,
    /// A connection did not establish before the policy deadline.
    ConnectionTimeout,
    /// The secure handshake with a Relay or Exit was interrupted after it
    /// started. Existing flows may have observed partial authentication state,
    /// so this class must fail closed.
    HandshakeInterrupted,
    /// The local runtime lost ownership of or disconnected from the data-plane
    /// process. It cannot prove that traffic remained inside the protected
    /// path, so this class must fail closed.
    RuntimeDisconnected,
    /// Some attempts completed and others failed, so switching routes would be
    /// ambiguous or could leak an already-established flow.
    PartialConnectionFailure,
}

impl TrafficFailureKind {
    pub const ALL: [Self; 9] = [
        Self::UnknownApplication,
        Self::DnsResolutionTimeout,
        Self::DnsPollutionDetected,
        Self::ExitUnavailable,
        Self::NetworkSelectionUnavailable,
        Self::ConnectionTimeout,
        Self::HandshakeInterrupted,
        Self::RuntimeDisconnected,
        Self::PartialConnectionFailure,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownApplication => "unknown_application",
            Self::DnsResolutionTimeout => "dns_resolution_timeout",
            Self::DnsPollutionDetected => "dns_pollution_detected",
            Self::ExitUnavailable => "exit_unavailable",
            Self::NetworkSelectionUnavailable => "network_selection_unavailable",
            Self::ConnectionTimeout => "connection_timeout",
            Self::HandshakeInterrupted => "handshake_interrupted",
            Self::RuntimeDisconnected => "runtime_disconnected",
            Self::PartialConnectionFailure => "partial_connection_failure",
        }
    }

    /// Failure classes for which the user may explicitly opt into direct
    /// fallback. DNS failures cannot safely fall back because doing so would
    /// change the security properties of name resolution. A partial failure is
    /// also never switched automatically because an established flow may
    /// already have used the failed path. Interrupted handshakes and runtime
    /// disconnects are also unsafe because the runtime cannot prove the path
    /// never carried traffic or retained protocol state.
    pub const fn can_explicitly_fallback_to_direct(self) -> bool {
        matches!(
            self,
            Self::UnknownApplication
                | Self::ExitUnavailable
                | Self::NetworkSelectionUnavailable
                | Self::ConnectionTimeout
        )
    }
}

/// Explicit, acknowledged permission to fall back to the operating-system
/// route for a bounded set of failure classes. The policy is fail-closed unless
/// this value is present and valid.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmedTrafficDirectFallback {
    pub allowed_failures: BTreeSet<TrafficFailureKind>,
    pub confirmed_by: TrafficDefaultConfirmedBy,
    pub confirmed_at_unix_ms: u64,
}

impl ConfirmedTrafficDirectFallback {
    pub fn validate(&self) -> DomainResult<()> {
        if self.allowed_failures.is_empty() {
            return Err(DomainError::invalid_value(
                "direct traffic fallback must allow at least one failure class",
            ));
        }
        if self.confirmed_at_unix_ms == 0 {
            return Err(DomainError::new(
                "domain.traffic_direct_fallback_unconfirmed",
                "direct traffic fallback must be explicitly confirmed",
            ));
        }
        if self
            .allowed_failures
            .iter()
            .any(|failure| !failure.can_explicitly_fallback_to_direct())
        {
            return Err(DomainError::new(
                "domain.traffic_direct_fallback_unsafe",
                "one or more traffic failures must always fail closed",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrafficFailurePolicy {
    /// Absence is the fail-closed default and is not shown as confirmation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_fallback: Option<ConfirmedTrafficDirectFallback>,
}

impl TrafficFailurePolicy {
    pub fn fail_closed() -> Self {
        Self::default()
    }

    pub fn with_direct_fallback(
        allowed_failures: impl IntoIterator<Item = TrafficFailureKind>,
        confirmed_by: TrafficDefaultConfirmedBy,
        confirmed_at_unix_ms: u64,
    ) -> DomainResult<Self> {
        let policy = Self {
            direct_fallback: Some(ConfirmedTrafficDirectFallback {
                allowed_failures: allowed_failures.into_iter().collect(),
                confirmed_by,
                confirmed_at_unix_ms,
            }),
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> DomainResult<()> {
        if let Some(fallback) = &self.direct_fallback {
            fallback.validate()?;
        }
        Ok(())
    }

    /// Deterministically evaluate one runtime failure. UI previews use this
    /// same method for every failure kind, so the displayed consequence and
    /// the runtime result cannot diverge.
    pub fn decide(
        &self,
        route: &TrafficFailureRouteContext,
        failure: TrafficFailureKind,
    ) -> DomainResult<TrafficFailureDecision> {
        self.validate()?;
        route.validate()?;

        let (outcome, reason) = if matches!(route.requested_action, TrafficAction::Reject) {
            (
                TrafficFailureOutcome::FailClosed,
                TrafficFailureDecisionReason::RejectRule,
            )
        } else if route.fixed_exit.is_some() {
            (
                TrafficFailureOutcome::FailClosed,
                TrafficFailureDecisionReason::FixedExit,
            )
        } else if route.fixed_network.is_some() {
            (
                TrafficFailureOutcome::FailClosed,
                TrafficFailureDecisionReason::FixedNetwork,
            )
        } else if matches!(route.requested_action, TrafficAction::Direct) {
            (
                TrafficFailureOutcome::FailClosed,
                TrafficFailureDecisionReason::DirectActionHasNoAlternate,
            )
        } else if !failure.can_explicitly_fallback_to_direct() {
            (
                TrafficFailureOutcome::FailClosed,
                TrafficFailureDecisionReason::UnsafeFailureClass,
            )
        } else if let Some(fallback) = &self.direct_fallback {
            if fallback.allowed_failures.contains(&failure) {
                (
                    TrafficFailureOutcome::DirectFallback,
                    TrafficFailureDecisionReason::ExplicitDirectFallback,
                )
            } else {
                (
                    TrafficFailureOutcome::FailClosed,
                    TrafficFailureDecisionReason::NotAllowedByPolicy,
                )
            }
        } else {
            (
                TrafficFailureOutcome::FailClosed,
                TrafficFailureDecisionReason::DefaultFailClosed,
            )
        };

        Ok(TrafficFailureDecision {
            failure,
            outcome,
            reason,
            consequence_key: consequence_key(outcome, reason).to_owned(),
            direct_fallback: if outcome == TrafficFailureOutcome::DirectFallback {
                self.direct_fallback.clone()
            } else {
                None
            },
            recovery_action: TrafficFailureRecoveryAction::RetryRequestedRoute,
        })
    }

    /// Preview every failure class before applying a policy. Each result must be
    /// shown to the user; an explicit direct fallback is never a hidden mode.
    pub fn preview(
        &self,
        route: &TrafficFailureRouteContext,
    ) -> DomainResult<Vec<TrafficFailureDecision>> {
        self.validate()?;
        TrafficFailureKind::ALL
            .into_iter()
            .map(|failure| self.decide(route, failure))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficFailureRouteContext {
    /// The action selected by the ordered policy before runtime failure.
    pub requested_action: TrafficAction,
    /// A network administrator's fixed Exit. Any direct fallback would bypass
    /// this hard constraint and is therefore forbidden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_exit: Option<NodeId>,
    /// A fixed network selection with the same non-bypass semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_network: Option<NetworkId>,
}

impl TrafficFailureRouteContext {
    pub fn new(requested_action: TrafficAction) -> Self {
        Self {
            requested_action,
            fixed_exit: None,
            fixed_network: None,
        }
    }

    pub fn validate(&self) -> DomainResult<()> {
        if let Some(fixed_exit) = &self.fixed_exit {
            if matches!(&self.requested_action, TrafficAction::Exit(exit) if exit != fixed_exit) {
                return Err(DomainError::invariant(
                    "requested Exit conflicts with the fixed Exit",
                ));
            }
        }
        if let Some(fixed_network) = &self.fixed_network {
            if matches!(
                &self.requested_action,
                TrafficAction::Network(network) if network != fixed_network
            ) {
                return Err(DomainError::invariant(
                    "requested network conflicts with the fixed network",
                ));
            }
        }
        Ok(())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TrafficFailureOutcome {
    FailClosed,
    DirectFallback,
}

impl TrafficFailureOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailClosed => "fail_closed",
            Self::DirectFallback => "direct_fallback",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TrafficFailureDecisionReason {
    DefaultFailClosed,
    NotAllowedByPolicy,
    ExplicitDirectFallback,
    UnsafeFailureClass,
    RejectRule,
    FixedExit,
    FixedNetwork,
    DirectActionHasNoAlternate,
}

impl TrafficFailureDecisionReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DefaultFailClosed => "default_fail_closed",
            Self::NotAllowedByPolicy => "not_allowed_by_policy",
            Self::ExplicitDirectFallback => "explicit_direct_fallback",
            Self::UnsafeFailureClass => "unsafe_failure_class",
            Self::RejectRule => "reject_rule",
            Self::FixedExit => "fixed_exit",
            Self::FixedNetwork => "fixed_network",
            Self::DirectActionHasNoAlternate => "direct_action_has_no_alternate",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TrafficFailureRecoveryAction {
    RetryRequestedRoute,
}

/// A complete, serializable failure decision. `consequence_key` is a stable
/// localization key that both Tauri and WebUI must display before policy apply;
/// no localized prose is duplicated in the domain layer.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TrafficFailureDecision {
    pub failure: TrafficFailureKind,
    pub outcome: TrafficFailureOutcome,
    pub reason: TrafficFailureDecisionReason,
    pub consequence_key: String,
    /// Present only for an explicitly confirmed direct fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_fallback: Option<ConfirmedTrafficDirectFallback>,
    pub recovery_action: TrafficFailureRecoveryAction,
}

impl TrafficFailureDecision {
    pub fn requires_audit(&self) -> bool {
        // Every failure decision is auditable. In particular, every direct
        // fallback record is mandatory and cannot be represented as an
        // ephemeral UI-only event.
        true
    }

    pub fn runtime_degradation(&self) -> TrafficRuntimeDegradation {
        TrafficRuntimeDegradation {
            state: match self.outcome {
                TrafficFailureOutcome::FailClosed => {
                    TrafficRuntimeDegradationState::DegradedFailClosed
                }
                TrafficFailureOutcome::DirectFallback => {
                    TrafficRuntimeDegradationState::DegradedDirectFallback
                }
            },
            failure: self.failure,
            consequence_key: self.consequence_key.clone(),
            recovery_action: self.recovery_action,
            audit_required: self.requires_audit(),
        }
    }

    /// Build the durable audit record for this decompensation. Callers must
    /// append the returned entry before presenting the degraded state as
    /// complete.
    pub fn audit_entry(&self, context: TrafficFailureAuditContext) -> DomainResult<AuditEntry> {
        context.validate()?;
        let mut details = BTreeMap::new();
        details.insert("failure_kind".into(), self.failure.as_str().into());
        details.insert("outcome".into(), self.outcome.as_str().into());
        details.insert("reason_code".into(), self.reason.as_str().into());
        details.insert("consequence_key".into(), self.consequence_key.clone());
        details.insert(
            "route_action".into(),
            serde_json::to_string(&context.requested_action).map_err(|_| {
                DomainError::invalid_value("traffic failure route action cannot be encoded")
            })?,
        );
        details.insert("audit_required".into(), "true".into());
        if let Some(exit) = &context.fixed_exit {
            details.insert("fixed_exit".into(), exit.to_string());
        }
        if let Some(network) = &context.fixed_network {
            details.insert("fixed_network".into(), network.to_string());
        }
        if let Some(fallback) = &self.direct_fallback {
            details.insert(
                "direct_fallback_confirmed_by".into(),
                match fallback.confirmed_by {
                    TrafficDefaultConfirmedBy::Owner => "owner".into(),
                    TrafficDefaultConfirmedBy::Administrator => "administrator".into(),
                },
            );
            details.insert(
                "direct_fallback_confirmed_at_unix_ms".into(),
                fallback.confirmed_at_unix_ms.to_string(),
            );
        }
        if let Some(diagnostic_id) = &context.diagnostic_id {
            details.insert("diagnostic_id".into(), diagnostic_id.clone());
        }

        let entry = AuditEntry {
            audit_id: context.audit_id,
            operation_id: None,
            actor: context.actor,
            network_id: context.network_id,
            action: match self.outcome {
                TrafficFailureOutcome::FailClosed => "traffic.failure.fail_closed",
                TrafficFailureOutcome::DirectFallback => "traffic.failure.direct_fallback",
            }
            .into(),
            resource: "traffic-policy:local".into(),
            outcome: match self.outcome {
                TrafficFailureOutcome::FailClosed => AuditOutcome::Failed,
                TrafficFailureOutcome::DirectFallback => AuditOutcome::Succeeded,
            },
            occurred_at_unix_ms: context.occurred_at_unix_ms,
            summary: match self.outcome {
                TrafficFailureOutcome::FailClosed => {
                    "Traffic was stopped because its selected route failed"
                }
                TrafficFailureOutcome::DirectFallback => {
                    "Traffic used an explicitly confirmed direct fallback"
                }
            }
            .into(),
            details,
            sensitive_keys: BTreeSet::new(),
        };
        entry.validate()?;
        Ok(entry)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficFailureAuditContext {
    pub audit_id: AuditId,
    pub actor: NodeId,
    pub network_id: Option<NetworkId>,
    pub occurred_at_unix_ms: u64,
    pub requested_action: TrafficAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_exit: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_network: Option<NetworkId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_id: Option<String>,
}

impl TrafficFailureAuditContext {
    fn validate(&self) -> DomainResult<()> {
        TrafficFailureRouteContext {
            requested_action: self.requested_action.clone(),
            fixed_exit: self.fixed_exit.clone(),
            fixed_network: self.fixed_network.clone(),
        }
        .validate()?;
        if self.occurred_at_unix_ms == 0 {
            return Err(DomainError::invalid_value(
                "traffic failure occurrence time must be positive",
            ));
        }
        if self
            .diagnostic_id
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > 128)
        {
            return Err(DomainError::invalid_value(
                "traffic failure diagnostic id is invalid",
            ));
        }
        Ok(())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TrafficRuntimeDegradationState {
    DegradedFailClosed,
    DegradedDirectFallback,
}

/// A visible runtime state that must accompany any dynamic downgrade. It is
/// intentionally separate from `TrafficPolicy` so a UI cannot mistake
/// configured policy for current health.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TrafficRuntimeDegradation {
    pub state: TrafficRuntimeDegradationState,
    pub failure: TrafficFailureKind,
    pub consequence_key: String,
    pub recovery_action: TrafficFailureRecoveryAction,
    pub audit_required: bool,
}

fn consequence_key(
    outcome: TrafficFailureOutcome,
    reason: TrafficFailureDecisionReason,
) -> &'static str {
    match (outcome, reason) {
        (TrafficFailureOutcome::DirectFallback, _) => "traffic.failure.consequence.direct_fallback",
        (TrafficFailureOutcome::FailClosed, TrafficFailureDecisionReason::RejectRule) => {
            "traffic.failure.consequence.reject_rule"
        }
        (TrafficFailureOutcome::FailClosed, TrafficFailureDecisionReason::FixedExit) => {
            "traffic.failure.consequence.fixed_exit"
        }
        (TrafficFailureOutcome::FailClosed, TrafficFailureDecisionReason::FixedNetwork) => {
            "traffic.failure.consequence.fixed_network"
        }
        (TrafficFailureOutcome::FailClosed, TrafficFailureDecisionReason::UnsafeFailureClass) => {
            "traffic.failure.consequence.unsafe_failure"
        }
        (
            TrafficFailureOutcome::FailClosed,
            TrafficFailureDecisionReason::DirectActionHasNoAlternate,
        ) => "traffic.failure.consequence.direct_action",
        (TrafficFailureOutcome::FailClosed, TrafficFailureDecisionReason::NotAllowedByPolicy) => {
            "traffic.failure.consequence.not_allowed"
        }
        (TrafficFailureOutcome::FailClosed, TrafficFailureDecisionReason::DefaultFailClosed) => {
            "traffic.failure.consequence.default_fail_closed"
        }
        (
            TrafficFailureOutcome::FailClosed,
            TrafficFailureDecisionReason::ExplicitDirectFallback,
        ) => {
            unreachable!("explicit direct fallback must use the direct outcome")
        }
    }
}
