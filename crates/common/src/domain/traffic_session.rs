//! Authoritative projection of the local traffic-protection session.
//!
//! This state machine is deliberately evidence-based. A runtime may expose a
//! target Exit while it is connecting or migrating, but it must never project
//! `Protected` until the recovery coordinator has revalidated the TUN, policy
//! routes, DNS and reachability. Failure projections are terminal until a new
//! recovery pass begins.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::traffic_failure::{TrafficFailureDecision, TrafficFailureKind, TrafficFailureOutcome};
use super::{DomainError, DomainResult};

pub const TRAFFIC_SESSION_EVENT_LIMIT: usize = 64;

/// What the runtime can prove about the local traffic path right now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficProtectionState {
    /// No protected route has been selected yet.
    #[default]
    Idle,
    /// A route is being established and has not completed validation.
    Connecting,
    /// An existing route is being replaced and traffic is fail-closed until
    /// the replacement completes validation.
    Migrating,
    /// Fresh TUN, route, DNS and reachability evidence all passed.
    Protected,
    /// Traffic must be stopped because the selected route cannot be trusted.
    FailClosed,
    /// The owner/administrator explicitly allowed this exact failure class to
    /// use the operating-system route.
    ExplicitDirectFallback,
}

impl TrafficProtectionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Connecting => "connecting",
            Self::Migrating => "migrating",
            Self::Protected => "protected",
            Self::FailClosed => "fail_closed",
            Self::ExplicitDirectFallback => "explicit_direct_fallback",
        }
    }

    pub const fn may_carry_traffic(self) -> bool {
        matches!(self, Self::Protected | Self::ExplicitDirectFallback)
    }
}

/// Evidence required before the session may become `Protected`.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficSessionValidation {
    pub tun_validated: bool,
    pub routes_validated: bool,
    pub dns_validated: bool,
    pub reachability_validated: bool,
    pub observed_at_unix_ms: u64,
}

impl TrafficSessionValidation {
    pub const fn passed(
        tun_validated: bool,
        routes_validated: bool,
        dns_validated: bool,
        reachability_validated: bool,
        observed_at_unix_ms: u64,
    ) -> Self {
        Self {
            tun_validated,
            routes_validated,
            dns_validated,
            reachability_validated,
            observed_at_unix_ms,
        }
    }

    pub const fn is_complete(&self) -> bool {
        self.tun_validated
            && self.routes_validated
            && self.dns_validated
            && self.reachability_validated
            && self.observed_at_unix_ms > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficSessionEventKind {
    Connecting,
    RecoveryStarted,
    MigrationStarted,
    FailureDetected,
    ProtectionEstablished,
    FailClosed,
    DirectFallback,
}

/// A compact, transport-neutral activity record. It contains stable state and
/// reason codes only; Exit identities, addresses, resolver URLs and command
/// output stay outside this projection.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficSessionEvent {
    pub kind: TrafficSessionEventKind,
    pub state: TrafficProtectionState,
    pub occurred_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<TrafficFailureKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
}

/// The single source of truth consumed by Tauri, WebUI and protocol adapters.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrafficSessionSnapshot {
    pub state: TrafficProtectionState,
    pub changed_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<TrafficFailureKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<TrafficSessionValidation>,
    pub events: Vec<TrafficSessionEvent>,
}

impl Default for TrafficSessionSnapshot {
    fn default() -> Self {
        Self {
            state: TrafficProtectionState::Idle,
            changed_at_unix_ms: 0,
            reason_code: None,
            failure: None,
            validation: None,
            events: Vec::new(),
        }
    }
}

impl TrafficSessionSnapshot {
    pub fn set_connecting(
        &mut self,
        now_unix_ms: u64,
        reason_code: impl Into<String>,
    ) -> DomainResult<()> {
        self.transition(
            TrafficProtectionState::Connecting,
            TrafficSessionEventKind::Connecting,
            now_unix_ms,
            Some(reason_code.into()),
            None,
            None,
        )
    }

    pub fn begin_recovery(
        &mut self,
        migrating: bool,
        now_unix_ms: u64,
        reason_code: impl Into<String>,
    ) -> DomainResult<()> {
        self.transition(
            if migrating {
                TrafficProtectionState::Migrating
            } else {
                TrafficProtectionState::Connecting
            },
            if migrating {
                TrafficSessionEventKind::MigrationStarted
            } else {
                TrafficSessionEventKind::RecoveryStarted
            },
            now_unix_ms,
            Some(reason_code.into()),
            None,
            None,
        )
    }

    pub fn record_failure(
        &mut self,
        failure: TrafficFailureKind,
        now_unix_ms: u64,
        reason_code: impl Into<String>,
    ) -> DomainResult<()> {
        self.transition(
            TrafficProtectionState::FailClosed,
            TrafficSessionEventKind::FailureDetected,
            now_unix_ms,
            Some(reason_code.into()),
            Some(failure),
            None,
        )
    }

    /// Apply a policy decision owned by the shared traffic-failure engine.
    pub fn apply_failure_decision(
        &mut self,
        decision: &TrafficFailureDecision,
        now_unix_ms: u64,
    ) -> DomainResult<()> {
        let (state, kind) = match decision.outcome {
            TrafficFailureOutcome::FailClosed => (
                TrafficProtectionState::FailClosed,
                TrafficSessionEventKind::FailClosed,
            ),
            TrafficFailureOutcome::DirectFallback => (
                TrafficProtectionState::ExplicitDirectFallback,
                TrafficSessionEventKind::DirectFallback,
            ),
        };
        self.transition(
            state,
            kind,
            now_unix_ms,
            Some(decision.reason.as_str().into()),
            Some(decision.failure),
            None,
        )
    }

    /// Commit a recovered route only with fresh validation for every security
    /// layer. An incomplete or future-dated observation fails closed.
    pub fn mark_protected(
        &mut self,
        validation: TrafficSessionValidation,
        now_unix_ms: u64,
    ) -> DomainResult<()> {
        if !matches!(
            self.state,
            TrafficProtectionState::Connecting | TrafficProtectionState::Migrating
        ) {
            return Err(DomainError::invalid_transition(
                "only a connecting or migrating traffic session may become protected",
            ));
        }
        if !validation.is_complete() {
            return Err(DomainError::new(
                "domain.traffic_session_validation_incomplete",
                "TUN, routes, DNS and reachability must all pass before protection is reported",
            ));
        }
        if validation.observed_at_unix_ms > now_unix_ms {
            return Err(DomainError::new(
                "domain.traffic_session_validation_future",
                "traffic-session validation cannot come from the future",
            ));
        }
        self.transition(
            TrafficProtectionState::Protected,
            TrafficSessionEventKind::ProtectionEstablished,
            now_unix_ms,
            Some("traffic.session.validation_passed".into()),
            None,
            Some(validation),
        )
    }

    pub fn enter_fail_closed(
        &mut self,
        failure: Option<TrafficFailureKind>,
        now_unix_ms: u64,
        reason_code: impl Into<String>,
    ) -> DomainResult<()> {
        self.transition(
            TrafficProtectionState::FailClosed,
            TrafficSessionEventKind::FailClosed,
            now_unix_ms,
            Some(reason_code.into()),
            failure,
            None,
        )
    }

    fn transition(
        &mut self,
        state: TrafficProtectionState,
        kind: TrafficSessionEventKind,
        now_unix_ms: u64,
        reason_code: Option<String>,
        failure: Option<TrafficFailureKind>,
        validation: Option<TrafficSessionValidation>,
    ) -> DomainResult<()> {
        if now_unix_ms == 0 {
            return Err(DomainError::invalid_value(
                "traffic-session transition time must be positive",
            ));
        }
        self.state = state;
        self.changed_at_unix_ms = now_unix_ms;
        self.reason_code = reason_code.clone();
        self.failure = failure;
        self.validation = validation;
        self.events.push(TrafficSessionEvent {
            kind,
            state,
            occurred_at_unix_ms: now_unix_ms,
            failure,
            reason_code,
        });
        if self.events.len() > TRAFFIC_SESSION_EVENT_LIMIT {
            let excess = self.events.len() - TRAFFIC_SESSION_EVENT_LIMIT;
            self.events.drain(0..excess);
        }
        Ok(())
    }
}
