use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuckipv6_common::domain::{
    ActivityEntry, AuditId, AdminRecoveryStatusView, ContentHash, CoordinatorCandidateConfig,
    CoordinatorCandidateDeclaration, CoordinatorCandidateStatus, CoordinatorEmergencyLeaderStatus,
    CoordinatorRecoveryReport, CoordinatorRecoveryStatus, CoordinatorTerm,
    CoordinatorWriteCredential, ExitHealthEvidence, ExitHealthEvidenceState, ExitHealthLayer,
    ExitHealthProtocol, ExitHealthRetest, ExitHealthRetestPhase, ExitHealthSnapshot,
    ExitHealthSource, ExitHealthTarget, InvitationCode, InvitationCreateRequest, InvitationId,
    InvitationPreview, InvitationRedeemRequest, InvitationRedemption, InvitationStatusView,
    IssuedInvitation, JoinRequest, JoinRequestId, LeakDetectionEvidence,
    LeakDetectionEvidenceState, LeakDetectionIsolationAction, LeakDetectionProtocol,
    LeakDetectionSnapshot, LeakDetectionSource, LeakDetectionTarget, MemberLifecycleAction,
    MemberLifecycleChange, MemberLifecycleChangeRequest, MemberRemovalPreview,
    MemberRemovalPreviewRequest, MembershipRole, NetworkGroupOperation, NetworkGroupReply,
    NetworkId, NetworkMemberDirectory, NodeId, RelayAuthorizationAuditSnapshot,
    RelayGovernanceAuditSnapshot, RelayHealthSnapshot, TrafficPolicy, TrafficProtectionState,
    TrafficRoutingObservation,
};
use fuckipv6_common::{
    ClientConfig, ExitNodeCapabilities, ExitNodeUnsupportedReason, JoinRequestBatchReviewItem,
    JoinRequestReviewResult, NatType, NetworkTicket,
};
use futures::future::join_all;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, sleep_until, timeout, Instant};

use super::command::{
    NodeAdminRecoveryListCommand, NodeAdminRecoveryStatusCommand,
    NodeChangeMemberLifecycleBatchCommand, NodeExecuteAdminRecoveryCommand,
    NodeMemberLifecycleBatchItem, NodeMemberLifecycleBatchOutcome, NodeMemberLifecycleBatchResult,
    NodePublishCoordinatorCandidateDeclarationCommand, NodeRevokeAdminRecoveryCommand,
    NodeSubmitAdminRecoveryCommand, NodeUpdateCoordinatorCandidatesCommand,
};
use super::coordinator_takeover::{
    active_local_emergency, decide_coordinator_takeover, CoordinatorTakeoverDecision,
    CoordinatorTakeoverPollBackoff,
};
use super::state::effective_membership_state;
use super::{
    LocalExitCapabilitySnapshot, LocalExitCapabilityStage, NodeBlacklistSnapshot,
    NodeCleanupFailureReason, NodeCleanupFailureSnapshot, NodeCleanupStepSnapshot,
    NodeCleanupStepStatus, NodeCreateNetworkCommand, NodeDiagnosticCheck, NodeDiagnosticLayer,
    NodeDiagnosticRecoveryAction, NodeDiagnosticState, NodeDiagnosticsSnapshot,
    NodeEmbeddedServiceSnapshot, NodeEmbeddedServiceStatus, NodeEventBus, NodeEventKind,
    NodeIdentitySnapshot, NodeInterfaceKind, NodeInterfaceOwnership, NodeInterfaceStatus,
    NodeJoinNetworkCommand, NodeLifecycle, NodeNetworkAllocation, NodeNetworkAllocationSnapshot,
    NodeNetworkConfigSnapshot, NodeNetworkCreationNextStep,
    NodeNatSnapshot, NodeNetworkMembershipSnapshot, NodeNetworkRole, NodeNetworkSelection,
    NodeNetworkSnapshot, NodeNetworkStatus, NodePhase, NodeProblem, NodeProblemCode, NodeResidualCleanupResult,
    NodeRoutingDefaultAction, NodeRoutingMode, NodeRoutingSummarySnapshot,
    NodeRoutingSummaryStatus, NodeRoutingTargetSnapshot, NodeRuntimePlan,
    NodeRuntimeResidueSnapshot, NodeSetNetworkRoleCommand, NodeSnapshot, NodeStateStore,
    NodeTrafficSnapshot, NodeUpdateRoutingCommand,
};
use crate::cli::commands::{self, CleanupStatus, RuntimeCleanupOutcome, RuntimeOptions};
use crate::config_manager::{
    ConfigManager, JoinedNetworkMembership, NetworkConfig, NetworkCreationError,
};
use crate::file_share::FileRuntime;
use crate::ipc::{self, MultiNetworkRegistry, NetworkSessionHandle};
use crate::network_setup::{self, NetworkSetupStage};
use crate::node::runtime_metadata;
use crate::owner_security::audit::OwnerSecurityAudit;
use crate::routing::leak_detection::{collect_leak_detection, LeakDetectionContext};
use crate::signaling::client::{
    AdminRecoveryControlError, CoordinatorCandidateControlError, InvitationControlError,
    JoinRequestControlError, JoinRequestStatusSnapshot, SignalingClient,
};
use crate::symmetric::{
    EmbeddedServiceError, EmbeddedServiceManager, EmbeddedServiceSnapshot,
    EmbeddedServiceStartRequest,
};

pub(crate) const STOP_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const START_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const RESTART_TIMEOUT: Duration = Duration::from_secs(60);
const ROUTING_UPDATE_TIMEOUT: Duration = Duration::from_secs(20);
const LOCAL_EXIT_UPDATE_TIMEOUT: Duration = Duration::from_secs(20);
const LOCAL_EXIT_DRAIN_OBSERVATION_TIMEOUT: Duration = Duration::from_secs(12);
const LOCAL_EXIT_DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(100);
const LOCAL_EXIT_SNAPSHOT_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const LOCAL_EXIT_STATUS_REFRESH_TIMEOUT: Duration = Duration::from_secs(1);
const SNAPSHOT_OBSERVATION_TIMEOUT: Duration = Duration::from_secs(2);
const DIAGNOSTICS_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuntimeTimeouts {
    stop: Duration,
    start: Duration,
    restart: Duration,
    routing_update: Duration,
    local_exit_update: Duration,
    local_exit_refresh: Duration,
    diagnostics: Duration,
}

impl Default for RuntimeTimeouts {
    fn default() -> Self {
        Self {
            stop: STOP_TIMEOUT,
            start: START_TIMEOUT,
            restart: RESTART_TIMEOUT,
            routing_update: ROUTING_UPDATE_TIMEOUT,
            local_exit_update: LOCAL_EXIT_UPDATE_TIMEOUT,
            local_exit_refresh: LOCAL_EXIT_SNAPSHOT_REFRESH_INTERVAL,
            diagnostics: DIAGNOSTICS_TIMEOUT,
        }
    }
}

type RuntimeFuture<T> = Pin<Box<dyn Future<Output = Result<T, RuntimeControlError>> + Send>>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum RuntimeRoutingRequestError {
    ControlClosed,
    TimedOut(Duration),
    ResponseClosed,
    Rejected(String),
    LocalExitRejected(RuntimeControlError),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum RuntimeControlError {
    #[error("{}", .0.message)]
    Platform(NodeProblem),
    #[error("节点运行时管理器已关闭")]
    ActorClosed,
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{message}")]
    CreationConflict {
        reason: &'static str,
        message: String,
    },
    #[error("{0}")]
    PermissionDenied(String),
    #[error("{0}")]
    Cancelled(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("[{reason_code}] {message}")]
    RelayLifecycleFailed {
        reason_code: &'static str,
        message: String,
    },
    #[error("{0}")]
    ResourceExhausted(String),
    #[error("{0}")]
    Persistence(String),
    #[error("{0}")]
    Storage(String),
    #[error("{0}")]
    Launch(String),
    #[error("{message}")]
    NetworkSetup {
        stage: NetworkSetupStage,
        message: String,
    },
    #[error("{0}")]
    Timeout(String),
    #[error("{message}")]
    JoinRequest {
        code: NodeProblemCode,
        message_key: &'static str,
        message: String,
    },
    #[error("{message}")]
    Invitation {
        code: NodeProblemCode,
        message_key: &'static str,
        message: String,
    },
    #[error("{message}")]
    CoordinatorCandidate {
        code: NodeProblemCode,
        message_key: &'static str,
        message: String,
    },
    #[error("{message}")]
    AdminRecovery {
        code: NodeProblemCode,
        message_key: &'static str,
        message: String,
    },
}

impl RuntimeControlError {
    pub(crate) fn problem_code(&self) -> NodeProblemCode {
        match self {
            Self::Platform(problem) => problem.code,
            Self::Invalid(_) => NodeProblemCode::InvalidRequest,
            Self::Conflict(_) | Self::CreationConflict { .. } => NodeProblemCode::Conflict,
            Self::PermissionDenied(_) => NodeProblemCode::PermissionDenied,
            Self::Cancelled(_) => NodeProblemCode::Cancelled,
            Self::Unsupported(_) => NodeProblemCode::Unsupported,
            Self::NotFound(_) => NodeProblemCode::NotFound,
            Self::NetworkSetup { stage, .. } => network_setup_problem_code(*stage),
            Self::RelayLifecycleFailed { reason_code, .. } => match *reason_code {
                "relay.start.platform_unsupported" => NodeProblemCode::Unsupported,
                "relay.start.permission_denied" => NodeProblemCode::PermissionDenied,
                _ => NodeProblemCode::Unavailable,
            },
            Self::ActorClosed
            | Self::Unavailable(_)
            | Self::Persistence(_)
            | Self::Storage(_)
            | Self::Launch(_) => NodeProblemCode::Unavailable,
            Self::ResourceExhausted(_) => NodeProblemCode::ResourceExhausted,
            Self::Timeout(_) => NodeProblemCode::TimedOut,
            Self::JoinRequest { code, .. } => *code,
            Self::Invitation { code, .. } => *code,
            Self::CoordinatorCandidate { code, .. } => *code,
            Self::AdminRecovery { code, .. } => *code,
        }
    }

    pub(crate) fn message_key(&self) -> &'static str {
        match self {
            Self::NetworkSetup { stage, .. } => stage.message_key(),
            Self::CreationConflict { .. } => "error.conflict",
            Self::PermissionDenied(_) => "error.permission_denied",
            Self::JoinRequest { message_key, .. } => message_key,
            Self::Invitation { message_key, .. } => message_key,
            Self::CoordinatorCandidate { message_key, .. } => message_key,
            Self::AdminRecovery { message_key, .. } => message_key,
            _ => self.problem_code().message_key(),
        }
    }

    pub(crate) fn retryable(&self) -> bool {
        if let Self::Platform(problem) = self {
            return problem.retryable;
        }
        if let Self::RelayLifecycleFailed { reason_code, .. } = self {
            return !matches!(
                *reason_code,
                "relay.start.platform_unsupported" | "relay.start.permission_denied"
            );
        }
        !matches!(
            self,
            Self::Invalid(_)
                | Self::Conflict(_)
                | Self::CreationConflict { .. }
                | Self::PermissionDenied(_)
                | Self::Cancelled(_)
                | Self::Unsupported(_)
                | Self::NotFound(_)
                | Self::NetworkSetup {
                    stage: NetworkSetupStage::PermissionDenied
                        | NetworkSetupStage::PlatformUnsupported,
                    ..
                }
                | Self::JoinRequest {
                    code: NodeProblemCode::AuthenticationRequired
                        | NodeProblemCode::InvalidRequest
                        | NodeProblemCode::NotFound
                        | NodeProblemCode::Conflict
                        | NodeProblemCode::PermissionDenied
                        | NodeProblemCode::Cancelled
                        | NodeProblemCode::Unsupported
                        | NodeProblemCode::Internal,
                    ..
                }
                | Self::Invitation {
                    code: NodeProblemCode::AuthenticationRequired
                        | NodeProblemCode::InvalidRequest
                        | NodeProblemCode::NotFound
                        | NodeProblemCode::Conflict
                        | NodeProblemCode::PermissionDenied
                        | NodeProblemCode::Cancelled
                        | NodeProblemCode::Unsupported
                        | NodeProblemCode::Internal,
                    ..
                }
                | Self::CoordinatorCandidate {
                    code: NodeProblemCode::AuthenticationRequired
                        | NodeProblemCode::InvalidRequest
                        | NodeProblemCode::NotFound
                        | NodeProblemCode::Conflict
                        | NodeProblemCode::PermissionDenied
                        | NodeProblemCode::Cancelled
                        | NodeProblemCode::Unsupported
                        | NodeProblemCode::Internal,
                    ..
                }
                | Self::AdminRecovery {
                    code: NodeProblemCode::AuthenticationRequired
                        | NodeProblemCode::InvalidRequest
                        | NodeProblemCode::NotFound
                        | NodeProblemCode::Conflict
                        | NodeProblemCode::PermissionDenied
                        | NodeProblemCode::Cancelled
                        | NodeProblemCode::Unsupported
                        | NodeProblemCode::Internal,
                    ..
                }
        )
    }

    fn platform_problem(&self) -> Option<NodeProblem> {
        match self {
            Self::Platform(problem) => Some(problem.clone()),
            _ => None,
        }
    }

    pub(crate) fn network_setup_stage(&self) -> Option<NetworkSetupStage> {
        match self {
            Self::NetworkSetup { stage, .. } => Some(*stage),
            _ => None,
        }
    }

    pub(crate) fn conflict_reason(&self) -> Option<&'static str> {
        match self {
            Self::CreationConflict { reason, .. } => Some(*reason),
            Self::RelayLifecycleFailed { reason_code, .. } => Some(*reason_code),
            _ => None,
        }
    }

    pub(crate) fn is_storage_error(&self) -> bool {
        matches!(self, Self::Storage(_))
    }
}

pub(crate) fn network_setup_problem_code(stage: NetworkSetupStage) -> NodeProblemCode {
    match stage {
        NetworkSetupStage::PermissionDenied => NodeProblemCode::PermissionDenied,
        NetworkSetupStage::PlatformUnsupported => NodeProblemCode::Unsupported,
        _ => NodeProblemCode::Unavailable,
    }
}

fn map_join_request_error(error: JoinRequestControlError) -> RuntimeControlError {
    let message = error.to_string();
    let code = match &error {
        JoinRequestControlError::Disconnected
        | JoinRequestControlError::Unavailable
        | JoinRequestControlError::Rejected(429)
        | JoinRequestControlError::Rejected(503)
        | JoinRequestControlError::RejectedWithDetail(429, _)
        | JoinRequestControlError::RejectedWithDetail(503, _) => NodeProblemCode::Unavailable,
        JoinRequestControlError::TimedOut | JoinRequestControlError::DispatchExpired => {
            NodeProblemCode::TimedOut
        }
        JoinRequestControlError::Rejected(401)
        | JoinRequestControlError::RejectedWithDetail(401, _) => {
            NodeProblemCode::AuthenticationRequired
        }
        JoinRequestControlError::Rejected(403)
        | JoinRequestControlError::RejectedWithDetail(403, _) => NodeProblemCode::PermissionDenied,
        JoinRequestControlError::Rejected(404)
        | JoinRequestControlError::RejectedWithDetail(404, _) => NodeProblemCode::NotFound,
        JoinRequestControlError::RejectedWithDetail(_, _) => NodeProblemCode::InvalidRequest,
        JoinRequestControlError::Rejected(_) | JoinRequestControlError::InvalidResponse => {
            NodeProblemCode::InvalidRequest
        }
    };
    let message_key = error.message_key();
    RuntimeControlError::JoinRequest {
        code,
        message_key,
        message,
    }
}

fn join_request_unavailable(message: impl Into<String>) -> RuntimeControlError {
    RuntimeControlError::JoinRequest {
        code: NodeProblemCode::Unavailable,
        message_key: "join_request.error.unavailable",
        message: message.into(),
    }
}

async fn execute_member_lifecycle_batch(
    signaling: &SignalingClient,
    command: NodeChangeMemberLifecycleBatchCommand,
    deadline: Instant,
) -> Result<NodeMemberLifecycleBatchResult, RuntimeControlError> {
    use NodeMemberLifecycleBatchOutcome::{Changed, Failed, Skipped};

    let directory = signaling
        .list_network_members_until(command.network_id.clone(), Some(deadline))
        .await
        .map_err(map_join_request_error)?;
    if directory.network_id != command.network_id
        || !directory.can_manage_members
        || directory.viewer_role == MembershipRole::Member
    {
        return Err(RuntimeControlError::JoinRequest {
            code: NodeProblemCode::PermissionDenied,
            message_key: "member_lifecycle.error.permission_denied",
            message: "无权管理此网络的成员".into(),
        });
    }
    let members: HashMap<_, _> = directory
        .members
        .into_iter()
        .map(|member| (member.node_id.clone(), member))
        .collect();
    let stale = || {
        Failed(Box::new(
            NodeProblem::new(NodeProblemCode::Conflict, "成员版本已变化")
                .with_message_key("member_lifecycle.error.stale_revision"),
        ))
    };
    let skipped = |reason_key: &str| Skipped {
        reason_key: reason_key.to_owned(),
    };
    let failure = |error| {
        let problem = runtime_control_problem(&map_join_request_error(error));
        if matches!(
            problem.code,
            NodeProblemCode::TimedOut | NodeProblemCode::Unavailable
        ) {
            Failed(Box::new(
                problem.with_message_key("topology.batch.result.unconfirmed"),
            ))
        } else {
            Failed(Box::new(problem))
        }
    };
    let mut items = Vec::with_capacity(command.targets.len());
    for target in command.targets {
        let target_node_id = target.target_node_id;
        let outcome = async {
            let Some(revision) = target.expected_revision else {
                return skipped("topology.batch.skip.not_confirmed");
            };
            let Some(member) = members.get(&target_node_id) else {
                return skipped("topology.batch.skip.member_missing");
            };
            if member.revision != revision {
                return stale();
            }
            if !member.available_actions.contains(&command.action) {
                return skipped("topology.batch.skip.action_unavailable");
            }
            if Instant::now() >= deadline {
                return skipped("topology.batch.skip.deadline");
            }
            if command.action == MemberLifecycleAction::Remove {
                let preview = match signaling
                    .preview_member_removal_until(
                        MemberRemovalPreviewRequest {
                            network_id: command.network_id.clone(),
                            target_node_id: target_node_id.clone(),
                        },
                        Some(deadline),
                    )
                    .await
                {
                    Ok(preview) => preview,
                    Err(JoinRequestControlError::DispatchExpired) => {
                        return skipped("topology.batch.skip.deadline");
                    }
                    Err(error) => {
                        return Failed(Box::new(runtime_control_problem(&map_join_request_error(
                            error,
                        ))));
                    }
                };
                if !preview.can_remove {
                    return skipped("topology.batch.remove_blocked");
                }
                if preview.revision != revision {
                    return stale();
                }
                if Instant::now() >= deadline {
                    return skipped("topology.batch.skip.deadline");
                }
            }
            let role = if command.action == MemberLifecycleAction::Invite {
                MembershipRole::Member
            } else {
                member.role
            };
            let request = super::runtime_handler::member_lifecycle_request(
                command.network_id.clone(),
                target_node_id.clone(),
                command.action,
                role,
                revision,
                command.reason.as_deref(),
            );
            match signaling
                .change_member_lifecycle_until(request, Some(deadline))
                .await
            {
                Ok(change) => Changed(Box::new(change)),
                Err(JoinRequestControlError::DispatchExpired) => {
                    skipped("topology.batch.skip.deadline")
                }
                Err(error) => failure(error),
            }
        }
        .await;
        items.push(NodeMemberLifecycleBatchItem {
            target_node_id,
            outcome,
        });
    }
    Ok(NodeMemberLifecycleBatchResult {
        network_id: command.network_id,
        action: command.action,
        items,
    })
}

fn map_invitation_error(error: InvitationControlError) -> RuntimeControlError {
    let message = error.to_string();
    let code = match error {
        InvitationControlError::Disconnected
        | InvitationControlError::Unavailable
        | InvitationControlError::NetworkUnavailable
        | InvitationControlError::Rejected(429 | 503) => NodeProblemCode::Unavailable,
        InvitationControlError::TimedOut => NodeProblemCode::TimedOut,
        InvitationControlError::Rejected(401) => NodeProblemCode::AuthenticationRequired,
        InvitationControlError::Rejected(403) => NodeProblemCode::PermissionDenied,
        InvitationControlError::Rejected(404) => NodeProblemCode::NotFound,
        InvitationControlError::Rejected(409 | 412) => NodeProblemCode::Conflict,
        InvitationControlError::Rejected(_) | InvitationControlError::InvalidResponse => {
            NodeProblemCode::InvalidRequest
        }
    };
    RuntimeControlError::Invitation {
        code,
        message_key: error.message_key(),
        message,
    }
}

fn invitation_unavailable(message: impl Into<String>) -> RuntimeControlError {
    RuntimeControlError::Invitation {
        code: NodeProblemCode::Unavailable,
        message_key: "invitation.error.unavailable",
        message: message.into(),
    }
}

fn map_coordinator_candidate_error(error: CoordinatorCandidateControlError) -> RuntimeControlError {
    let message = error.to_string();
    let code = match error {
        CoordinatorCandidateControlError::Disconnected
        | CoordinatorCandidateControlError::Unavailable
        | CoordinatorCandidateControlError::Rejected(429 | 503) => NodeProblemCode::Unavailable,
        CoordinatorCandidateControlError::TimedOut => NodeProblemCode::TimedOut,
        CoordinatorCandidateControlError::Rejected(401) => NodeProblemCode::AuthenticationRequired,
        CoordinatorCandidateControlError::Rejected(403) => NodeProblemCode::PermissionDenied,
        CoordinatorCandidateControlError::Rejected(404) => NodeProblemCode::NotFound,
        CoordinatorCandidateControlError::Rejected(409 | 412) => NodeProblemCode::Conflict,
        CoordinatorCandidateControlError::Rejected(_) => NodeProblemCode::InvalidRequest,
    };
    RuntimeControlError::CoordinatorCandidate {
        code,
        message_key: error.message_key(),
        message,
    }
}

fn coordinator_candidate_unavailable(message: impl Into<String>) -> RuntimeControlError {
    RuntimeControlError::CoordinatorCandidate {
        code: NodeProblemCode::Unavailable,
        message_key: "coordinator_candidate.error.unavailable",
        message: message.into(),
    }
}

fn coordinator_candidate_invalid(message: impl Into<String>) -> RuntimeControlError {
    RuntimeControlError::CoordinatorCandidate {
        code: NodeProblemCode::InvalidRequest,
        message_key: "coordinator_candidate.error.invalid",
        message: message.into(),
    }
}

fn map_admin_recovery_error(error: AdminRecoveryControlError) -> RuntimeControlError {
    let message = error.to_string();
    let message_key = error.message_key();
    let code = match error {
        AdminRecoveryControlError::Disconnected
        | AdminRecoveryControlError::Unavailable
        | AdminRecoveryControlError::Rejected {
            code: 429 | 503, ..
        } => NodeProblemCode::Unavailable,
        AdminRecoveryControlError::TimedOut => NodeProblemCode::TimedOut,
        AdminRecoveryControlError::Rejected { code: 401, .. } => {
            NodeProblemCode::AuthenticationRequired
        }
        AdminRecoveryControlError::Rejected { code: 403, .. } => NodeProblemCode::PermissionDenied,
        AdminRecoveryControlError::Rejected { code: 404, .. } => NodeProblemCode::NotFound,
        AdminRecoveryControlError::Rejected {
            code: 409 | 412, ..
        } => NodeProblemCode::Conflict,
        AdminRecoveryControlError::Rejected { .. } | AdminRecoveryControlError::InvalidResponse => {
            NodeProblemCode::InvalidRequest
        }
    };
    RuntimeControlError::AdminRecovery {
        code,
        message_key,
        message,
    }
}

fn admin_recovery_unavailable(message: impl Into<String>) -> RuntimeControlError {
    RuntimeControlError::AdminRecovery {
        code: NodeProblemCode::Unavailable,
        message_key: "admin_recovery.error.unavailable",
        message: message.into(),
    }
}

fn admin_recovery_invalid(message: impl Into<String>) -> RuntimeControlError {
    RuntimeControlError::AdminRecovery {
        code: NodeProblemCode::InvalidRequest,
        message_key: "admin_recovery.error.invalid_request",
        message: message.into(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StartFailure {
    pub network_name: String,
    pub message: String,
    pub stage: Option<NetworkSetupStage>,
    pub problem: Option<NodeProblem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct StartSummary {
    pub requested: usize,
    pub started: Vec<String>,
    pub already_running: Vec<String>,
    pub failed: Vec<StartFailure>,
}

impl StartSummary {
    pub fn message(&self, action: &str) -> String {
        let mut parts = vec![format!("{action}: 已启动 {} 个网络", self.started.len())];
        if !self.already_running.is_empty() {
            parts.push(format!(
                "{} 个网络已在运行 ({})",
                self.already_running.len(),
                self.already_running.join(", ")
            ));
        }
        if !self.failed.is_empty() {
            let failures = self
                .failed
                .iter()
                .map(|failure| format!("{}: {}", failure.network_name, failure.message))
                .collect::<Vec<_>>()
                .join("; ");
            parts.push(format!("{} 个网络启动失败 ({failures})", self.failed.len()));
        }
        parts.join("；")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StopFailure {
    pub network_name: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct StopSummary {
    pub stopped: Vec<String>,
    pub failed: Vec<StopFailure>,
    pub cleanup: RuntimeCleanupReport,
}

impl StopSummary {
    pub fn is_success(&self) -> bool {
        self.failed.is_empty() && self.cleanup.is_clean_for_stop()
    }

    pub fn message(&self) -> String {
        let mut parts = vec![format!("已停止网络: {}", self.stopped.len())];
        if !self.stopped.is_empty() {
            parts.push(self.stopped.join(", "));
        }
        if !self.failed.is_empty() {
            let failures = self
                .failed
                .iter()
                .map(|failure| format!("{}: {}", failure.network_name, failure.message))
                .collect::<Vec<_>>()
                .join("; ");
            parts.push(format!("{} 个网络停止失败 ({failures})", self.failed.len()));
        }
        let cleanup_issues = self.cleanup.stop_issues();
        if !cleanup_issues.is_empty() {
            parts.push(format!("资源清理未完成 ({})", cleanup_issues.join("; ")));
        }
        parts.join("；")
    }

    pub(crate) fn to_public_cleanup_result(&self) -> NodeResidualCleanupResult {
        NodeResidualCleanupResult {
            cleaned_networks: self.stopped.clone(),
            failed_networks: self
                .failed
                .iter()
                .map(|failure| NodeCleanupFailureSnapshot {
                    network_name: failure.network_name.clone(),
                    reason: cleanup_failure_reason(&failure.message),
                })
                .collect(),
            residue: self.cleanup.to_public(),
        }
    }
}

fn cleanup_failure_reason(message: &str) -> NodeCleanupFailureReason {
    if message.contains("运行会话尚未退出") {
        NodeCleanupFailureReason::StillRunning
    } else if message.contains("运行时资源所有者已丢失") {
        NodeCleanupFailureReason::OwnerUnavailable
    } else if message.contains("cleanup/timeout") {
        NodeCleanupFailureReason::TimedOut
    } else if message.contains("资源清理重试未完成") {
        NodeCleanupFailureReason::Incomplete
    } else {
        NodeCleanupFailureReason::Unknown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestartPhase {
    PersistLoad,
    Stop,
    Cleanup,
    Start,
}

impl RestartPhase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::PersistLoad => "persist_load",
            Self::Stop => "stop",
            Self::Cleanup => "cleanup",
            Self::Start => "start",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestartFailure {
    pub network_name: String,
    pub phase: RestartPhase,
    pub message: String,
    pub stage: Option<NetworkSetupStage>,
    pub problem: Option<NodeProblem>,
}

/// Registry/state/service checks performed after an explicit stop. These counts
/// do not claim that kernel TUN, route, policy-route or DNS state was audited.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RuntimeCleanupReport {
    pub sessions_remaining: usize,
    pub listeners_remaining: usize,
    pub peers_remaining: usize,
    pub embedded_services_remaining: usize,
    pub configuration_retained: bool,
    /// Per-network runtime cleanup results returned by the owner of the TUN,
    /// routes, DNS, relay and P2P resources.
    pub runtime_outcomes: BTreeMap<String, RuntimeCleanupOutcome>,
    /// Networks with a session, listener or peer residue. Embedded services
    /// are intentionally retained across a network restart and never appear
    /// here.
    pub residual_networks: Vec<String>,
}

impl RuntimeCleanupReport {
    fn is_clean_for_stop(&self) -> bool {
        self.sessions_remaining == 0
            && self.listeners_remaining == 0
            && self.peers_remaining == 0
            && self.embedded_services_remaining == 0
            && self.residual_networks.is_empty()
            && self.resource_failures().is_empty()
    }

    fn stop_issues(&self) -> Vec<String> {
        let mut issues = Vec::new();
        if !self.residual_networks.is_empty() {
            issues.push(format!("残留网络: {}", self.residual_networks.join(", ")));
        }
        if self.sessions_remaining > 0 {
            issues.push(format!("运行时任务残留 {} 个", self.sessions_remaining));
        }
        if self.listeners_remaining > 0 {
            issues.push(format!("监听器残留 {} 个", self.listeners_remaining));
        }
        if self.peers_remaining > 0 {
            issues.push(format!("Peer 记录残留 {} 个", self.peers_remaining));
        }
        if self.embedded_services_remaining > 0 {
            issues.push(format!(
                "内嵌服务残留 {} 个",
                self.embedded_services_remaining
            ));
        }
        issues.extend(self.resource_failures());
        issues
    }

    fn blocks_restart(&self, network_name: &str) -> bool {
        self.residual_networks
            .iter()
            .any(|name| name == network_name)
            || self
                .runtime_outcomes
                .get(network_name)
                .is_some_and(|outcome| !outcome.is_clean())
    }

    fn resource_failures(&self) -> Vec<String> {
        self.runtime_outcomes
            .iter()
            .filter_map(|(network, outcome)| {
                let issues = outcome.issues();
                (!issues.is_empty()).then(|| format!("{network}: {}", issues.join("; ")))
            })
            .collect()
    }

    fn to_public(&self) -> NodeRuntimeResidueSnapshot {
        let cleanup_steps = self
            .runtime_outcomes
            .iter()
            .flat_map(|(network_name, outcome)| {
                if outcome.steps.is_empty() {
                    return vec![NodeCleanupStepSnapshot {
                        network_name: network_name.clone(),
                        resource: "运行时清理".into(),
                        status: NodeCleanupStepStatus::Unknown,
                        detail: Some("运行时未返回清理结果".into()),
                    }];
                }
                outcome
                    .steps
                    .iter()
                    .map(|step| {
                        let (status, detail) = match &step.status {
                            CleanupStatus::Removed => (NodeCleanupStepStatus::Removed, None),
                            CleanupStatus::NotOwned => (NodeCleanupStepStatus::NotOwned, None),
                            CleanupStatus::Deferred(_) => {
                                (NodeCleanupStepStatus::Deferred, Some("清理已延迟".into()))
                            }
                            CleanupStatus::Failed(_) => {
                                (NodeCleanupStepStatus::Failed, Some("资源清理失败".into()))
                            }
                            CleanupStatus::Unknown(_) => {
                                (NodeCleanupStepStatus::Unknown, Some("清理状态未知".into()))
                            }
                        };
                        NodeCleanupStepSnapshot {
                            network_name: network_name.clone(),
                            resource: step.resource.into(),
                            status,
                            detail,
                        }
                    })
                    .collect()
            })
            .collect::<Vec<_>>();

        let mut issues = Vec::new();
        if !self.residual_networks.is_empty() {
            issues.push(format!("残留网络: {}", self.residual_networks.join(", ")));
        }
        if self.sessions_remaining > 0 {
            issues.push(format!("运行时任务残留 {} 个", self.sessions_remaining));
        }
        if self.listeners_remaining > 0 {
            issues.push(format!("监听器残留 {} 个", self.listeners_remaining));
        }
        if self.peers_remaining > 0 {
            issues.push(format!("Peer 记录残留 {} 个", self.peers_remaining));
        }
        if self.embedded_services_remaining > 0 {
            issues.push(format!(
                "内嵌服务残留 {} 个",
                self.embedded_services_remaining
            ));
        }
        for step in &cleanup_steps {
            let issue = match step.status {
                NodeCleanupStepStatus::Removed | NodeCleanupStepStatus::NotOwned => continue,
                NodeCleanupStepStatus::Deferred => "清理已延迟",
                NodeCleanupStepStatus::Failed => "资源清理失败",
                NodeCleanupStepStatus::Unknown => "清理状态未知",
            };
            issues.push(format!("{}: {} {issue}", step.network_name, step.resource));
        }
        issues.sort();
        issues.dedup();

        NodeRuntimeResidueSnapshot {
            sessions_remaining: self.sessions_remaining,
            listeners_remaining: self.listeners_remaining,
            peers_remaining: self.peers_remaining,
            embedded_services_remaining: self.embedded_services_remaining,
            configuration_retained: self.configuration_retained,
            residual_networks: self.residual_networks.clone(),
            cleanup_steps,
            issues,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RestartSummary {
    pub requested: usize,
    pub restarted: Vec<String>,
    pub failed: Vec<RestartFailure>,
    pub cleanup: RuntimeCleanupReport,
}

impl RestartSummary {
    pub fn message(&self) -> String {
        let mut parts = vec![format!(
            "重启网络: 已重启 {} / {} 个网络",
            self.restarted.len(),
            self.requested
        )];
        if !self.failed.is_empty() {
            let failures = self
                .failed
                .iter()
                .map(|failure| {
                    format!(
                        "{} [{}]: {}",
                        failure.network_name,
                        failure.phase.as_str(),
                        failure.message
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            parts.push(format!("{} 个网络重启失败 ({failures})", self.failed.len()));
        }
        let residue = if self.cleanup.residual_networks.is_empty()
            && self.cleanup.resource_failures().is_empty()
        {
            "none".to_string()
        } else {
            let mut residue = self.cleanup.residual_networks.clone();
            residue.extend(self.cleanup.resource_failures());
            residue.join(", ")
        };
        parts.push(format!(
            "清理检查: sessions={}, listeners={}, peers={}, embedded_services={}, residual_networks=[{}]; 持久化配置{}",
            self.cleanup.sessions_remaining,
            self.cleanup.listeners_remaining,
            self.cleanup.peers_remaining,
            self.cleanup.embedded_services_remaining,
            residue,
            if self.cleanup.configuration_retained {
                "已保留"
            } else {
                "未完整保留"
            }
        ));
        parts.join("；")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreateResult {
    pub network_name: String,
    pub network_id: String,
    pub public_key: String,
    pub owner_role: MembershipRole,
    pub next_steps: Vec<NodeNetworkCreationNextStep>,
    pub config_saved: bool,
    pub started: bool,
    pub ticket: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JoinResult {
    pub network_name: String,
    pub coordinator_url: String,
    pub config_saved: bool,
    pub started: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeaveResult {
    pub network_name: String,
    pub config_removed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoleUpdateResult {
    pub network_name: String,
    pub role: NodeNetworkRole,
    pub enabled: bool,
    pub roles: Vec<NodeNetworkRole>,
}

#[derive(Debug, Clone)]
struct NetworkLaunchRequest {
    network_name: String,
    network_id: Option<NetworkId>,
    config_path: String,
    config: ClientConfig,
    local_exit_enabled: bool,
}

struct StartedNetworkRuntime {
    network_id: Option<String>,
    signaling: Option<Arc<SignalingClient>>,
    tun_name: String,
    assigned_ipv6: std::net::Ipv6Addr,
    assigned_ipv4: Option<std::net::Ipv4Addr>,
    p2p_listen_addr: std::net::SocketAddr,
    identity: NodeIdentitySnapshot,
    nat: NodeNatSnapshot,
    p2p_endpoints: Vec<std::net::SocketAddr>,
    routing_control: mpsc::UnboundedSender<ipc::RuntimeCommand>,
    shutdown: watch::Sender<bool>,
    handle: JoinHandle<NetworkRuntimeExit>,
}

/// Result returned by a network task after its event loop has exited.
///
/// A failed cleanup must not destroy the only object capable of retrying the
/// rollback. The task transfers that owner back to the actor, which keeps it
/// alive until a later cleanup attempt succeeds.
struct NetworkRuntimeExit {
    cleanup: RuntimeCleanupOutcome,
    retained_owner: Option<Box<dyn ResidualRuntimeOwner>>,
}

trait ResidualRuntimeOwner: Send + Sync {
    fn shutdown(&mut self) -> Pin<Box<dyn Future<Output = RuntimeCleanupOutcome> + Send + '_>>;
}

struct LiveResidualRuntimeOwner {
    runtime: commands::ClientRuntime,
    registry: MultiNetworkRegistry,
    network_name: String,
}

impl ResidualRuntimeOwner for LiveResidualRuntimeOwner {
    fn shutdown(&mut self) -> Pin<Box<dyn Future<Output = RuntimeCleanupOutcome> + Send + '_>> {
        Box::pin(async move {
            let outcome = self.runtime.shutdown().await;
            if outcome.is_clean() {
                self.registry.unregister(&self.network_name).await;
            }
            outcome
        })
    }
}

trait NetworkRuntimeLauncher: Send + Sync + 'static {
    fn launch(&self, request: NetworkLaunchRequest) -> RuntimeFuture<StartedNetworkRuntime>;
    fn is_embedded(&self) -> bool {
        false
    }
}

struct LiveNetworkRuntimeLauncher {
    state: NodeStateStore,
    events: NodeEventBus,
    registry: MultiNetworkRegistry,
    file_runtime: FileRuntime,
    failover_audit: Option<Arc<OwnerSecurityAudit>>,
    coordinator_takeover_wakeup: mpsc::UnboundedSender<()>,
    embedded: Option<crate::embedded::EmbeddedContext>,
}

impl NetworkRuntimeLauncher for LiveNetworkRuntimeLauncher {
    fn is_embedded(&self) -> bool {
        self.embedded.is_some()
    }
    fn launch(&self, request: NetworkLaunchRequest) -> RuntimeFuture<StartedNetworkRuntime> {
        let state = self.state.clone();
        let events = self.events.clone();
        let registry = self.registry.clone();
        let file_runtime = self.file_runtime.clone();
        let failover_audit = self.failover_audit.clone();
        let coordinator_takeover_wakeup = self.coordinator_takeover_wakeup.clone();
        let embedded = self.embedded.clone();

        Box::pin(async move {
            let prepare = commands::prepare_client_runtime_ext(
                &request.config_path,
                request.config,
                request.network_id.clone(),
                Some(&request.network_name),
                request.local_exit_enabled,
                false,
                commands::RuntimeExtensions {
                    packet_device: None,
                    embedded: embedded.clone(),
                    file_runtime: Some(file_runtime),
                    observability: commands::RuntimeObservability {
                        state: Some(state.clone()),
                        failover_audit,
                    },
                },
            );
            let mut runtime = tokio::select! {
                result = prepare => result,
                _ = async {
                    match &embedded {
                        Some(context) => context.cancelled().await,
                        None => std::future::pending().await,
                    }
                } => return Err(RuntimeControlError::Cancelled("Embedded startup cancelled".into())),
            }.map_err(|error| {
                if let Some(error) = error.downcast_ref::<crate::embedded::PlatformError>() {
                    RuntimeControlError::Platform(error.0.clone())
                } else if let Some(stage) = network_setup::stage_from_error(&error) {
                    tracing::warn!(
                        network = %request.network_name,
                        ?stage,
                        error = %format!("{error:#}"),
                        "网络初始化因主机网络配置失败"
                    );
                    RuntimeControlError::NetworkSetup {
                        stage,
                        message: stage.fallback_message().into(),
                    }
                } else {
                    RuntimeControlError::Launch(format!(
                        "网络 [{}] 初始化失败: {error:#}",
                        request.network_name
                    ))
                }
            })?;
            runtime.set_coordinator_takeover_wakeup(coordinator_takeover_wakeup);

            let tun_name = runtime.tun_name().to_string();
            let assigned_ipv6 = runtime.assigned_ip;
            let assigned_ipv4 = runtime.assigned_ips.ipv4;
            let p2p_listen_addr = runtime.p2p.local_addr();
            let identity = runtime_metadata::identity_snapshot(&runtime.identity, None, None, None);
            let nat = NodeNatSnapshot::from_report(runtime.nat_report());
            let p2p_endpoints = runtime.p2p_candidates().to_vec();
            let signaling = Some(runtime.signaling.clone());
            let p2p = runtime.p2p.clone();
            let stats = runtime.stats.clone();
            let network_id = request.network_id.as_ref().map(ToString::to_string);

            // Multi-network nodes disable each runtime's private IPC listener.
            // Replace its unused control receiver with the actor-owned channel so
            // routing changes are applied by the existing live event loop.
            let (routing_control, routing_control_rx) = mpsc::unbounded_channel();
            runtime.control_rx = routing_control_rx;

            registry
                .register(NetworkSessionHandle {
                    network_name: request.network_name.clone(),
                    network_id,
                    tun_name: tun_name.clone(),
                    assigned_ip: assigned_ipv6,
                    assigned_ipv4,
                    p2p,
                    stats,
                    control_tx: Some(routing_control.clone()),
                    relay_state: Some(runtime.outbound.relay_state()),
                })
                .await;
            runtime.attach_node_state(state.clone()).await;

            let (shutdown, mut shutdown_rx) = watch::channel(false);
            let network_name = request.network_name.clone();
            let handle = tokio::spawn(async move {
                tracing::info!("网络 [{network_name}] 正在启动事件循环");
                let (disconnect_reply, event_error) = match async {
                    tokio::select! {
                        result = runtime.run_with_shutdown(&mut shutdown_rx) => result,
                        _ = async {
                            match &embedded {
                                Some(context) => context.cancelled().await,
                                None => std::future::pending().await,
                            }
                        } => Ok(None),
                    }
                }
                .await
                {
                    Ok(reply) => (reply, None),
                    Err(error) => {
                        tracing::error!("网络 [{network_name}] 事件循环异常退出: {error:#}");
                        (None, Some(format!("{error:#}")))
                    }
                };
                tracing::info!("网络 [{network_name}] 正在清理资源");
                let cleanup = runtime.shutdown().await;
                let cleanup_clean = cleanup.is_clean();
                let retained_owner = if cleanup_clean {
                    drop(runtime);
                    None
                } else {
                    Some(Box::new(LiveResidualRuntimeOwner {
                        runtime,
                        registry: registry.clone(),
                        network_name: network_name.clone(),
                    }) as Box<dyn ResidualRuntimeOwner>)
                };
                let cleanup_issues = cleanup.issues();
                let status = if cleanup_clean && event_error.is_none() {
                    NodeNetworkStatus::Offline
                } else {
                    NodeNetworkStatus::Failed
                };
                let failure_message = event_error
                    .iter()
                    .chain(cleanup_issues.iter())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ");

                if cleanup_clean {
                    registry.unregister(&network_name).await;
                    state
                        .update(|snapshot| {
                            if let Some(network) = snapshot
                                .networks
                                .iter_mut()
                                .find(|network| network.name == network_name)
                            {
                                network.status = status;
                                network.assigned_ipv6 = None;
                                network.assigned_ipv4 = None;
                                network.p2p_listen_addr = None;
                                network.uptime_secs = 0;
                                network.peer_count = 0;
                                network.nat = None;
                            }
                            snapshot
                                .peers
                                .retain(|peer| peer.network_name != network_name);
                            if !failure_message.is_empty() {
                                snapshot.last_error = Some(
                                    NodeProblem::new(
                                        NodeProblemCode::Unavailable,
                                        failure_message.clone(),
                                    )
                                    .for_network(&network_name)
                                    .retryable(true),
                                );
                            }
                        })
                        .await;
                } else {
                    state
                        .update(|snapshot| {
                            if let Some(network) = snapshot
                                .networks
                                .iter_mut()
                                .find(|network| network.name == network_name)
                            {
                                network.status = NodeNetworkStatus::Failed;
                            }
                            snapshot.last_error = Some(
                                NodeProblem::new(
                                    NodeProblemCode::Unavailable,
                                    format!(
                                        "网络 [{network_name}] 资源清理未完成: {}",
                                        cleanup.summary()
                                    ),
                                )
                                .for_network(&network_name)
                                .retryable(true),
                            );
                        })
                        .await;
                }
                events.publish(NodeEventKind::NetworkChanged {
                    network_name: network_name.clone(),
                    status,
                });
                if let Some(reply) = disconnect_reply {
                    let result = if cleanup_clean {
                        Ok(())
                    } else {
                        Err(cleanup.summary())
                    };
                    let _ = reply.send(result);
                }
                if cleanup_clean {
                    tracing::info!("网络 [{network_name}] 已安全下线");
                } else {
                    tracing::error!(
                        "网络 [{network_name}] 清理未完成，保留残留状态: {}",
                        cleanup.summary()
                    );
                }
                NetworkRuntimeExit {
                    cleanup,
                    retained_owner,
                }
            });

            Ok(StartedNetworkRuntime {
                network_id: request.network_id.map(|network_id| network_id.to_string()),
                signaling,
                tun_name,
                assigned_ipv6,
                assigned_ipv4,
                p2p_listen_addr,
                identity,
                nat,
                p2p_endpoints,
                routing_control,
                shutdown,
                handle,
            })
        })
    }
}

#[derive(Debug, Clone, Default)]
struct CoordinatorContinuityMetrics {
    unavailable_since: Option<Instant>,
    control_plane_interruptions: u64,
    consecutive_failures: u64,
    recoveries: u64,
    last_recovery_duration: Option<Duration>,
    last_failure_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoordinatorTakeoverRefreshOutcome {
    Idle,
    Healthy,
    Failed,
}

impl CoordinatorContinuityMetrics {
    fn record_failure(&mut self, now: Instant, reason: String) -> (Duration, u64, u64) {
        if self.unavailable_since.is_none() {
            self.unavailable_since = Some(now);
            self.control_plane_interruptions += 1;
        }
        self.consecutive_failures += 1;
        self.last_failure_reason = Some(reason);
        (
            now.saturating_duration_since(
                self.unavailable_since
                    .expect("an interruption start is recorded before measuring it"),
            ),
            self.consecutive_failures,
            self.control_plane_interruptions,
        )
    }

    fn record_success(&mut self, now: Instant) -> Option<(Duration, u64, u64)> {
        let started_at = self.unavailable_since.take()?;
        let duration = now.saturating_duration_since(started_at);
        self.consecutive_failures = 0;
        self.recoveries += 1;
        self.last_recovery_duration = Some(duration);
        self.last_failure_reason = None;
        Some((duration, self.recoveries, self.control_plane_interruptions))
    }
}

struct NetworkRuntimeSession {
    network_id: Option<String>,
    signaling: Option<Arc<SignalingClient>>,
    coordinator_recovery: Option<CoordinatorRecoveryStatus>,
    coordinator_emergency: Option<CoordinatorEmergencyLeaderStatus>,
    coordinator_continuity: CoordinatorContinuityMetrics,
    tun_name: String,
    routing_control: mpsc::UnboundedSender<ipc::RuntimeCommand>,
    shutdown: watch::Sender<bool>,
    handle: JoinHandle<NetworkRuntimeExit>,
}

async fn wait_for_cancellation(mut cancel: watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    loop {
        if cancel.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *cancel.borrow() {
            return;
        }
    }
}

async fn run_diagnostic_collection<T>(
    budget: Duration,
    cancel: watch::Receiver<bool>,
    collection: impl Future<Output = Result<T, RuntimeControlError>>,
) -> Result<T, RuntimeControlError> {
    let collection = timeout(budget, collection);
    tokio::pin!(collection);
    tokio::select! {
        result = &mut collection => match result {
            Ok(result) => result,
            Err(_) => Err(RuntimeControlError::Timeout(
                "分层诊断超过硬超时，已停止采集并释放临时状态".into(),
            )),
        },
        _ = wait_for_cancellation(cancel) => Err(RuntimeControlError::Cancelled(
            "诊断已取消，临时状态已释放".into(),
        )),
    }
}

/// Per-tick cap for the network-wide activity replay fetched from the
/// Coordinator. The activity view keeps a short window, so a wider replay only
/// costs bandwidth without adding visible rows.
const NETWORK_ACTIVITY_LIMIT: u32 = 60;
/// One activity round must not delay the local exit refresh tick.
const NETWORK_ACTIVITY_TIMEOUT: Duration = Duration::from_secs(4);
/// A Coordinator that predates the activity message never answers, so every
/// request burns the timeout. After this many fully failing rounds the actor
/// stops asking for a while and says so once.
const NETWORK_ACTIVITY_FAILURE_THRESHOLD: u32 = 2;
const NETWORK_ACTIVITY_RETRY_AFTER_MS: u64 = 10 * 60 * 1000;

/// Per-tick cap for the entries one node mirrors to a Coordinator. Both sides
/// de-duplicate by audit id, so a small window only delays delivery instead of
/// dropping anything.
const NETWORK_ACTIVITY_PUBLISH_LIMIT: usize = 40;
/// Upper bound of the per-network "already mirrored" ledger. The Coordinator
/// de-dupes by audit id, so evicting the oldest ids is harmless.
const NETWORK_ACTIVITY_PUBLISHED_LEDGER_LIMIT: usize = 1024;

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn next_diagnostic_id(started_at_unix_ms: u64) -> String {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let sequence = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    format!("diag-{started_at_unix_ms}-{sequence:08x}")
}

#[derive(Debug, Clone, Copy)]
struct DiagnosticResult {
    state: NodeDiagnosticState,
    error_code: Option<&'static str>,
    message_key: &'static str,
    suggestion_key: Option<&'static str>,
}

impl DiagnosticResult {
    const fn new(state: NodeDiagnosticState, message_key: &'static str) -> Self {
        Self {
            state,
            error_code: None,
            message_key,
            suggestion_key: None,
        }
    }

    const fn failed(error_code: &'static str, suggestion_key: &'static str) -> Self {
        Self {
            state: NodeDiagnosticState::Failed,
            error_code: Some(error_code),
            message_key: "diagnostic.state.failed",
            suggestion_key: Some(suggestion_key),
        }
    }

    const fn unsupported(error_code: &'static str, suggestion_key: &'static str) -> Self {
        Self {
            state: NodeDiagnosticState::Unsupported,
            error_code: Some(error_code),
            message_key: "diagnostic.state.unsupported",
            suggestion_key: Some(suggestion_key),
        }
    }

    const fn no_permission(error_code: &'static str, suggestion_key: &'static str) -> Self {
        Self {
            state: NodeDiagnosticState::NoPermission,
            error_code: Some(error_code),
            message_key: "diagnostic.state.no_permission",
            suggestion_key: Some(suggestion_key),
        }
    }
}

fn build_diagnostic_checks(
    snapshot: &NodeSnapshot,
    residue: &NodeRuntimeResidueSnapshot,
    report_started_at_unix_ms: u64,
) -> Vec<NodeDiagnosticCheck> {
    NodeDiagnosticLayer::ALL
        .into_iter()
        .map(|layer| {
            let started_at_unix_ms = unix_time_ms().max(report_started_at_unix_ms);
            let timer = Instant::now();
            let result = diagnostic_result(layer, snapshot, residue);
            NodeDiagnosticCheck {
                layer,
                state: result.state,
                started_at_unix_ms,
                duration_ms: timer.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
                error_code: result.error_code.map(str::to_owned),
                message_key: result.message_key.to_owned(),
                suggestion_key: result.suggestion_key.map(str::to_owned),
            }
        })
        .collect()
}

fn diagnostic_result(
    layer: NodeDiagnosticLayer,
    snapshot: &NodeSnapshot,
    residue: &NodeRuntimeResidueSnapshot,
) -> DiagnosticResult {
    match layer {
        NodeDiagnosticLayer::Network => network_diagnostic(snapshot),
        NodeDiagnosticLayer::Dns => {
            DiagnosticResult::new(NodeDiagnosticState::NotTested, "diagnostic.dns.not_tested")
        }
        NodeDiagnosticLayer::Tun => tun_diagnostic(snapshot, residue),
        NodeDiagnosticLayer::Coordinator => service_diagnostic(snapshot, layer),
        NodeDiagnosticLayer::Relay => service_diagnostic(snapshot, layer),
        NodeDiagnosticLayer::Exit => exit_diagnostic(snapshot),
    }
}

fn network_diagnostic(snapshot: &NodeSnapshot) -> DiagnosticResult {
    if snapshot.lifecycle.phase == NodePhase::Failed
        || !snapshot.lifecycle.failed_networks.is_empty()
    {
        return DiagnosticResult::failed(
            "diagnostic.network.lifecycle_failed",
            "diagnostic.suggestion.restart_node",
        );
    }
    if snapshot.lifecycle.phase == NodePhase::Running && snapshot.lifecycle.active_networks > 0 {
        return DiagnosticResult::new(NodeDiagnosticState::Passed, "diagnostic.network.passed");
    }
    DiagnosticResult::new(
        NodeDiagnosticState::NotTested,
        "diagnostic.network.not_running",
    )
}

fn tun_diagnostic(
    snapshot: &NodeSnapshot,
    residue: &NodeRuntimeResidueSnapshot,
) -> DiagnosticResult {
    use crate::tun::TunCapabilityReason;

    if !snapshot.tun_capabilities.supported {
        return DiagnosticResult::unsupported(
            "diagnostic.tun.platform_unsupported",
            "diagnostic.suggestion.use_supported_platform",
        );
    }
    if snapshot
        .tun_capabilities
        .reasons
        .contains(&TunCapabilityReason::PermissionDenied)
    {
        return DiagnosticResult::no_permission(
            "diagnostic.tun.permission_denied",
            "diagnostic.suggestion.grant_network_privileges",
        );
    }

    let online_networks = snapshot
        .networks
        .iter()
        .filter(|network| {
            matches!(
                network.status,
                NodeNetworkStatus::Online | NodeNetworkStatus::Degraded
            )
        })
        .collect::<Vec<_>>();
    if online_networks.is_empty() {
        return DiagnosticResult::new(NodeDiagnosticState::NotTested, "diagnostic.tun.not_running");
    }

    let runtime_is_healthy = residue.sessions_remaining > 0 || residue.configuration_retained;
    let tun_mapping_is_healthy = online_networks.iter().all(|network| {
        network.status == NodeNetworkStatus::Online
            && snapshot.interfaces.iter().any(|interface| {
                interface.name == network.tun_name
                    && interface.kind == NodeInterfaceKind::Tun
                    && interface.ownership == NodeInterfaceOwnership::Product
                    && interface.status == NodeInterfaceStatus::Up
            })
    });
    if tun_mapping_is_healthy && runtime_is_healthy {
        DiagnosticResult::new(NodeDiagnosticState::Passed, "diagnostic.tun.passed")
    } else {
        DiagnosticResult::failed(
            "diagnostic.tun.runtime_mapping_invalid",
            "diagnostic.suggestion.rebuild_tun",
        )
    }
}

fn service_diagnostic(snapshot: &NodeSnapshot, layer: NodeDiagnosticLayer) -> DiagnosticResult {
    let services = snapshot.embedded_services.iter().collect::<Vec<_>>();
    if services.is_empty() {
        return DiagnosticResult::new(
            NodeDiagnosticState::NotTested,
            if layer == NodeDiagnosticLayer::Coordinator {
                "diagnostic.coordinator.not_running"
            } else {
                "diagnostic.relay.not_running"
            },
        );
    }
    if services
        .iter()
        .any(|service| service.status == NodeEmbeddedServiceStatus::Failed)
    {
        return DiagnosticResult::failed(
            if layer == NodeDiagnosticLayer::Coordinator {
                "diagnostic.coordinator.service_failed"
            } else {
                "diagnostic.relay.service_failed"
            },
            "diagnostic.suggestion.restart_node",
        );
    }
    let running_address_present = services.iter().any(|service| {
        service.status == NodeEmbeddedServiceStatus::Running
            && match layer {
                NodeDiagnosticLayer::Coordinator => service.signaling_addr.is_some(),
                NodeDiagnosticLayer::Relay => service.relay_addr.is_some(),
                _ => false,
            }
    });
    if running_address_present {
        return DiagnosticResult::new(
            NodeDiagnosticState::Passed,
            if layer == NodeDiagnosticLayer::Coordinator {
                "diagnostic.coordinator.passed"
            } else {
                "diagnostic.relay.passed"
            },
        );
    }
    if services.iter().any(|service| {
        matches!(
            service.status,
            NodeEmbeddedServiceStatus::Starting | NodeEmbeddedServiceStatus::Stopping
        )
    }) {
        return DiagnosticResult::new(
            NodeDiagnosticState::NotTested,
            if layer == NodeDiagnosticLayer::Coordinator {
                "diagnostic.coordinator.transitioning"
            } else {
                "diagnostic.relay.transitioning"
            },
        );
    }
    DiagnosticResult::failed(
        if layer == NodeDiagnosticLayer::Coordinator {
            "diagnostic.coordinator.address_missing"
        } else {
            "diagnostic.relay.address_missing"
        },
        "diagnostic.suggestion.restart_node",
    )
}

fn exit_diagnostic(snapshot: &NodeSnapshot) -> DiagnosticResult {
    use fuckipv6_common::ExitNodeUnsupportedReason;

    let local_exit_networks = snapshot
        .networks
        .iter()
        .filter(|network| network.roles.contains(&NodeNetworkRole::ExitNode))
        .collect::<Vec<_>>();
    if !local_exit_networks.is_empty() {
        if !snapshot.exit_node_capabilities.supported {
            if snapshot
                .exit_node_capabilities
                .unsupported_reasons
                .contains(&ExitNodeUnsupportedReason::PrivilegesRequired)
            {
                return DiagnosticResult::no_permission(
                    "diagnostic.exit.permission_denied",
                    "diagnostic.suggestion.grant_network_privileges",
                );
            }
            return DiagnosticResult::unsupported(
                "diagnostic.exit.platform_unsupported",
                "diagnostic.suggestion.use_supported_platform",
            );
        }
        if local_exit_networks
            .iter()
            .any(|network| network.status == NodeNetworkStatus::Failed)
        {
            return DiagnosticResult::failed(
                "diagnostic.exit.runtime_failed",
                "diagnostic.suggestion.restart_node",
            );
        }
        if local_exit_networks.iter().any(|network| {
            matches!(
                network.status,
                NodeNetworkStatus::Online | NodeNetworkStatus::Degraded
            )
        }) {
            return DiagnosticResult::new(NodeDiagnosticState::Passed, "diagnostic.exit.passed");
        }
    }

    let exit_routes = snapshot
        .routing_summaries
        .iter()
        .filter(|summary| matches!(summary.default_action, NodeRoutingDefaultAction::Exit(_)))
        .collect::<Vec<_>>();
    if exit_routes.is_empty() {
        return DiagnosticResult::new(
            NodeDiagnosticState::NotTested,
            "diagnostic.exit.not_configured",
        );
    }
    if exit_routes.iter().any(|summary| {
        summary.status == NodeRoutingSummaryStatus::Invalid
            || summary.status == NodeRoutingSummaryStatus::ApplyFailed
            || (summary.status == NodeRoutingSummaryStatus::Current
                && !matches!(
                    summary.effective_target.as_ref(),
                    Some(NodeRoutingTargetSnapshot::Exit { .. })
                ))
    }) {
        return DiagnosticResult::failed(
            "diagnostic.exit.route_apply_failed",
            "diagnostic.suggestion.review_exit_route",
        );
    }
    if exit_routes.iter().any(|summary| {
        summary.status == NodeRoutingSummaryStatus::Current
            && matches!(
                summary.effective_target.as_ref(),
                Some(NodeRoutingTargetSnapshot::Exit { .. })
            )
    }) {
        return DiagnosticResult::new(NodeDiagnosticState::Passed, "diagnostic.exit.passed");
    }
    DiagnosticResult::new(NodeDiagnosticState::NotTested, "diagnostic.exit.stale")
}

fn diagnostic_recovery_actions(
    checks: &[NodeDiagnosticCheck],
    residue: &NodeRuntimeResidueSnapshot,
) -> Vec<NodeDiagnosticRecoveryAction> {
    let mut actions = Vec::new();
    let needs_restart = checks.iter().any(|check| {
        check.state == NodeDiagnosticState::Failed
            && matches!(
                check.layer,
                NodeDiagnosticLayer::Network
                    | NodeDiagnosticLayer::Coordinator
                    | NodeDiagnosticLayer::Relay
                    | NodeDiagnosticLayer::Exit
            )
    });
    if needs_restart {
        actions.push(NodeDiagnosticRecoveryAction {
            action_id: "restart_node".into(),
            impact_key: "diagnostic.recovery.restart_node.impact".into(),
            confirmation_required: true,
        });
    }
    let needs_tun_rebuild = checks.iter().any(|check| {
        check.layer == NodeDiagnosticLayer::Tun
            && matches!(
                check.state,
                NodeDiagnosticState::Failed | NodeDiagnosticState::NoPermission
            )
    });
    if needs_tun_rebuild {
        actions.push(NodeDiagnosticRecoveryAction {
            action_id: "rebuild_tun".into(),
            impact_key: "diagnostic.recovery.rebuild_tun.impact".into(),
            confirmation_required: true,
        });
    }
    if !residue.is_clean() {
        actions.push(NodeDiagnosticRecoveryAction {
            action_id: "cleanup_residuals".into(),
            impact_key: "diagnostic.recovery.cleanup_residuals.impact".into(),
            confirmation_required: true,
        });
    }
    actions
}

fn build_exit_health_snapshot(
    snapshot: &NodeSnapshot,
    leak_detection: &LeakDetectionSnapshot,
    started_at_unix_ms: u64,
    completed_at_unix_ms: u64,
) -> ExitHealthSnapshot {
    let local_exit_networks = snapshot
        .networks
        .iter()
        .filter(|network| network.roles.contains(&NodeNetworkRole::ExitNode))
        .collect::<Vec<_>>();

    let mut evidence = Vec::new();
    if !local_exit_networks.is_empty() {
        let process_state = if snapshot.local_exit.problem.is_some()
            || snapshot.local_exit.stage == LocalExitCapabilityStage::Failed
        {
            ExitHealthEvidenceState::Failed
        } else if matches!(
            snapshot.local_exit.stage,
            LocalExitCapabilityStage::Listening
                | LocalExitCapabilityStage::HealthChecking
                | LocalExitCapabilityStage::Enabled
                | LocalExitCapabilityStage::Draining
                | LocalExitCapabilityStage::Cleaning
        ) {
            ExitHealthEvidenceState::Passed
        } else {
            ExitHealthEvidenceState::NotTested
        };
        evidence.push(ExitHealthEvidence {
            layer: ExitHealthLayer::Process,
            state: process_state,
            source: ExitHealthSource::LocalProcess,
            observed_at_unix_ms: completed_at_unix_ms.max(1),
            duration_ms: 0,
            target: None,
            protocol: None,
            error_code: snapshot
                .local_exit
                .problem
                .as_ref()
                .map(|_| "exit.health.process_unhealthy".into()),
        });

        let listening_state = if matches!(
            snapshot.local_exit.stage,
            LocalExitCapabilityStage::Listening | LocalExitCapabilityStage::Enabled
        ) {
            ExitHealthEvidenceState::Passed
        } else if snapshot.local_exit.stage == LocalExitCapabilityStage::Failed {
            ExitHealthEvidenceState::Failed
        } else {
            ExitHealthEvidenceState::NotTested
        };
        evidence.push(ExitHealthEvidence {
            layer: ExitHealthLayer::Listening,
            state: listening_state,
            source: ExitHealthSource::LocalSocket,
            observed_at_unix_ms: completed_at_unix_ms.max(1),
            duration_ms: 0,
            target: None,
            protocol: None,
            error_code: None,
        });

        let network_state = if local_exit_networks
            .iter()
            .any(|network| network.status == NodeNetworkStatus::Offline)
        {
            ExitHealthEvidenceState::Failed
        } else if local_exit_networks.iter().any(|network| {
            matches!(
                network.status,
                NodeNetworkStatus::Online | NodeNetworkStatus::Degraded
            )
        }) {
            ExitHealthEvidenceState::Passed
        } else {
            ExitHealthEvidenceState::NotTested
        };
        evidence.push(ExitHealthEvidence {
            layer: ExitHealthLayer::Network,
            state: network_state,
            source: ExitHealthSource::LocalNetwork,
            observed_at_unix_ms: completed_at_unix_ms.max(1),
            duration_ms: 0,
            target: None,
            protocol: None,
            error_code: None,
        });
    }

    // Exit DNS and reachability are projected from leak evidence rather than
    // inferred from a healthy process/listener. Keep one deterministic evidence
    // item per protocol: the worst state wins, then the newest observation, and
    // finally the stable target key. This keeps a passing host route from hiding
    // an escaping route, an unexecuted probe or an isolated unavailable family.
    evidence.extend(
        aggregate_leak_evidence_for_exit_health(leak_detection)
            .into_iter()
            .map(leak_evidence_to_exit_health),
    );

    let retest = ExitHealthRetest {
        phase: ExitHealthRetestPhase::Completed,
        requested_at_unix_ms: started_at_unix_ms.max(1),
        started_at_unix_ms: Some(started_at_unix_ms.max(1)),
        finished_at_unix_ms: Some(completed_at_unix_ms.max(1)),
    };
    ExitHealthSnapshot {
        evidence,
        retest,
        ..ExitHealthSnapshot::default()
    }
}

fn aggregate_leak_evidence_for_exit_health(
    leak_detection: &LeakDetectionSnapshot,
) -> Vec<&LeakDetectionEvidence> {
    let mut by_protocol = BTreeMap::<LeakDetectionProtocol, &LeakDetectionEvidence>::new();
    for candidate in &leak_detection.evidence {
        let protocol = candidate.target.protocol();
        match by_protocol.get(&protocol) {
            Some(current) if !leak_evidence_is_worse(candidate, current) => {}
            _ => {
                by_protocol.insert(protocol, candidate);
            }
        }
    }
    by_protocol.into_values().collect()
}

fn leak_evidence_is_worse(
    candidate: &LeakDetectionEvidence,
    current: &LeakDetectionEvidence,
) -> bool {
    leak_evidence_severity(candidate.state)
        .cmp(&leak_evidence_severity(current.state))
        .then_with(|| {
            candidate
                .observed_at_unix_ms
                .cmp(&current.observed_at_unix_ms)
        })
        .then_with(|| current.target.key().cmp(candidate.target.key()))
        .is_gt()
}

fn leak_evidence_severity(state: LeakDetectionEvidenceState) -> u8 {
    match state {
        LeakDetectionEvidenceState::Passed => 0,
        LeakDetectionEvidenceState::Unsupported => 1,
        LeakDetectionEvidenceState::NotTested => 2,
        LeakDetectionEvidenceState::Failed => 3,
    }
}

fn leak_evidence_to_exit_health(evidence: &LeakDetectionEvidence) -> ExitHealthEvidence {
    ExitHealthEvidence {
        layer: match evidence.target.protocol() {
            LeakDetectionProtocol::Dns => ExitHealthLayer::Dns,
            LeakDetectionProtocol::Ipv4 | LeakDetectionProtocol::Ipv6 => {
                ExitHealthLayer::InternetReachability
            }
        },
        state: match evidence.state {
            LeakDetectionEvidenceState::Passed => ExitHealthEvidenceState::Passed,
            LeakDetectionEvidenceState::Failed => ExitHealthEvidenceState::Failed,
            LeakDetectionEvidenceState::Unsupported => ExitHealthEvidenceState::Unsupported,
            LeakDetectionEvidenceState::NotTested => ExitHealthEvidenceState::NotTested,
        },
        source: match evidence.source {
            LeakDetectionSource::SystemResolver | LeakDetectionSource::ManagedDoh => {
                ExitHealthSource::LocalDns
            }
            LeakDetectionSource::LocalRoutingTable | LeakDetectionSource::LinkCapability => {
                ExitHealthSource::LocalNetwork
            }
            LeakDetectionSource::ControlledProbe
            | LeakDetectionSource::ExternalReachabilityProbe
            | LeakDetectionSource::ApplicationBehaviorProbe => ExitHealthSource::ControlledProbe,
        },
        observed_at_unix_ms: evidence.observed_at_unix_ms,
        duration_ms: evidence.duration_ms,
        target: Some(leak_target_to_exit_target(evidence.target)),
        protocol: Some(match evidence.target.protocol() {
            LeakDetectionProtocol::Dns => ExitHealthProtocol::Dns,
            LeakDetectionProtocol::Ipv4 => ExitHealthProtocol::Ipv4,
            LeakDetectionProtocol::Ipv6 => ExitHealthProtocol::Ipv6,
        }),
        error_code: evidence.error_code.clone(),
    }
}

fn leak_target_to_exit_target(target: LeakDetectionTarget) -> ExitHealthTarget {
    match target {
        LeakDetectionTarget::DnsResolver => ExitHealthTarget::DnsResolver,
        LeakDetectionTarget::Ipv4ExternalTarget => ExitHealthTarget::Ipv4Internet,
        LeakDetectionTarget::Ipv6ExternalTarget => ExitHealthTarget::Ipv6Internet,
        LeakDetectionTarget::BrowserApplicationDns
        | LeakDetectionTarget::Ipv4Carrier
        | LeakDetectionTarget::Ipv4SourceAddress
        | LeakDetectionTarget::Ipv4DefaultRoute
        | LeakDetectionTarget::Ipv4ControlledLeakService
        | LeakDetectionTarget::Ipv6Carrier
        | LeakDetectionTarget::Ipv6SourceAddress
        | LeakDetectionTarget::Ipv6DefaultRoute
        | LeakDetectionTarget::Ipv6ControlledLeakService => {
            ExitHealthTarget::Controlled(target.key().into())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_sanitized_diagnostic_report(
    diagnostic_id: &str,
    started_at_unix_ms: u64,
    completed_at_unix_ms: u64,
    timed_out: bool,
    checks: &[NodeDiagnosticCheck],
    exit_health: &ExitHealthSnapshot,
    leak_detection: &LeakDetectionSnapshot,
    recovery_actions: &[NodeDiagnosticRecoveryAction],
    residue: &NodeRuntimeResidueSnapshot,
) -> String {
    let mut report = format!(
        "FuckIPv6 diagnostics\nid: {diagnostic_id}\nstarted_at_unix_ms: {started_at_unix_ms}\ncompleted_at_unix_ms: {completed_at_unix_ms}\ntimed_out: {timed_out}\nchecks:\n"
    );
    for check in checks {
        report.push_str(&format!(
            "- {}: {} duration_ms={} error_code={} message_key={} suggestion_key={}\n",
            check.layer.key(),
            check.state.key(),
            check.duration_ms,
            check.error_code.as_deref().unwrap_or("none"),
            check.message_key,
            check.suggestion_key.as_deref().unwrap_or("none"),
        ));
    }
    let exit_health_assessment = exit_health.assess(completed_at_unix_ms);
    report.push_str(&format!(
        "exit_health: state={} default_candidate={} reason={} affected_layers={} affected_targets={} affected_protocols={}\n",
        match exit_health_assessment.state {
            fuckipv6_common::domain::ExitHealthState::Unknown => "unknown",
            fuckipv6_common::domain::ExitHealthState::Available => "available",
            fuckipv6_common::domain::ExitHealthState::Degraded => "degraded",
            fuckipv6_common::domain::ExitHealthState::Unavailable => "unavailable",
        },
        exit_health_assessment.default_candidate,
        exit_health_assessment.reason_code,
        exit_health_assessment
            .affected_layers
            .iter()
            .map(|layer| layer.key())
            .collect::<Vec<_>>()
            .join(","),
        exit_health_assessment
            .affected_targets
            .iter()
            .map(ExitHealthTarget::key)
            .collect::<Vec<_>>()
            .join(","),
        exit_health_assessment
            .affected_protocols
            .iter()
            .map(|protocol| match protocol {
                ExitHealthProtocol::Dns => "dns",
                ExitHealthProtocol::Tcp => "tcp",
                ExitHealthProtocol::Udp => "udp",
                ExitHealthProtocol::Quic => "quic",
                ExitHealthProtocol::Ipv4 => "ipv4",
                ExitHealthProtocol::Ipv6 => "ipv6",
            })
            .collect::<Vec<_>>()
            .join(","),
    ));
    let leak_assessment = leak_detection.assess(completed_at_unix_ms);
    report.push_str(&format!(
        "leak_detection: state={} reason={} fail_closed_required={} affected_protocols={} affected_targets={}\n",
        leak_assessment.state.key(),
        leak_assessment.reason_code,
        leak_assessment.fail_closed_required,
        leak_assessment
            .affected_protocols
            .iter()
            .map(|protocol| protocol.key())
            .collect::<Vec<_>>()
            .join(","),
        leak_assessment
            .affected_targets
            .iter()
            .map(|target| target.key())
            .collect::<Vec<_>>()
            .join(","),
    ));
    report.push_str("leak_detection_evidence:\n");
    for evidence in &leak_detection.evidence {
        report.push_str(&format!(
            "- {}: state={} source={} observed_at_unix_ms={} duration_ms={} error_code={} isolation_action={}\n",
            evidence.target.key(),
            leak_evidence_state_key(evidence.state),
            leak_source_key(evidence.source),
            evidence.observed_at_unix_ms,
            evidence.duration_ms,
            stable_report_token(evidence.error_code.as_deref()),
            evidence
                .isolation_action
                .map(leak_isolation_action_key)
                .unwrap_or("none"),
        ));
    }
    report.push_str(&format!(
        "residue: sessions={} listeners={} peers={} services={} residual_networks={}\n",
        residue.sessions_remaining,
        residue.listeners_remaining,
        residue.peers_remaining,
        residue.embedded_services_remaining,
        residue.residual_networks.len(),
    ));
    report.push_str("recovery_actions:\n");
    for action in recovery_actions {
        report.push_str(&format!(
            "- {}: impact_key={} confirmation_required={}\n",
            action.action_id, action.impact_key, action.confirmation_required,
        ));
    }
    report
}

fn leak_evidence_state_key(state: LeakDetectionEvidenceState) -> &'static str {
    match state {
        LeakDetectionEvidenceState::Passed => "passed",
        LeakDetectionEvidenceState::Failed => "failed",
        LeakDetectionEvidenceState::Unsupported => "unsupported",
        LeakDetectionEvidenceState::NotTested => "not_tested",
    }
}

fn leak_source_key(source: LeakDetectionSource) -> &'static str {
    match source {
        LeakDetectionSource::SystemResolver => "system_resolver",
        LeakDetectionSource::ManagedDoh => "managed_doh",
        LeakDetectionSource::LocalRoutingTable => "local_routing_table",
        LeakDetectionSource::LinkCapability => "link_capability",
        LeakDetectionSource::ControlledProbe => "controlled_probe",
        LeakDetectionSource::ExternalReachabilityProbe => "external_reachability_probe",
        LeakDetectionSource::ApplicationBehaviorProbe => "application_behavior_probe",
    }
}

fn leak_isolation_action_key(action: LeakDetectionIsolationAction) -> &'static str {
    match action {
        LeakDetectionIsolationAction::BlockedUnavailableIpv4 => "blocked_unavailable_ipv4",
        LeakDetectionIsolationAction::BlockedUnavailableIpv6 => "blocked_unavailable_ipv6",
        LeakDetectionIsolationAction::FailClosedAffectedTraffic => "fail_closed_affected_traffic",
        LeakDetectionIsolationAction::RetainedProtectedRoute => "retained_protected_route",
    }
}

fn stable_report_token(value: Option<&str>) -> &str {
    value
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        })
        .unwrap_or("none")
}

/// A manager-wide single-flight gate for lifecycle operations. The permit is
/// moved into the actor command, so cancellation of the caller cannot release
/// it while the actor is still changing runtime state.
struct OperationGate {
    busy: AtomicBool,
}

struct OperationGuard {
    gate: Arc<OperationGate>,
}

impl OperationGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            busy: AtomicBool::new(false),
        })
    }

    fn try_acquire(self: &Arc<Self>) -> Result<OperationGuard, RuntimeControlError> {
        self.busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| OperationGuard { gate: self.clone() })
            .map_err(|_| {
                RuntimeControlError::Conflict(
                    "已有网络启动、创建、加入、停止或重启操作正在进行".into(),
                )
            })
    }
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        self.gate.busy.store(false, Ordering::Release);
    }
}

enum RuntimeControlCommand {
    NetworkPathChanged {
        reply: oneshot::Sender<()>,
    },
    Diagnostics {
        cancel: watch::Receiver<bool>,
        reply: oneshot::Sender<Result<NodeDiagnosticsSnapshot, RuntimeControlError>>,
    },
    LiveTunNames {
        reply: oneshot::Sender<Result<BTreeMap<String, String>, RuntimeControlError>>,
    },
    StartPlan {
        plan: NodeRuntimePlan,
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<StartSummary, RuntimeControlError>>,
    },
    StartSelection {
        selection: NodeNetworkSelection,
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<StartSummary, RuntimeControlError>>,
    },
    Create {
        command: NodeCreateNetworkCommand,
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<CreateResult, RuntimeControlError>>,
    },
    Join {
        command: Box<NodeJoinNetworkCommand>,
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<JoinResult, RuntimeControlError>>,
    },
    Leave {
        network_name: String,
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<LeaveResult, RuntimeControlError>>,
    },
    UpdateRouting {
        command: NodeUpdateRoutingCommand,
        reply: oneshot::Sender<Result<ipc::RoutingUpdateResult, RuntimeControlError>>,
    },
    ApplyTrafficPolicy {
        policy: Box<TrafficPolicy>,
        reply: oneshot::Sender<Result<(), RuntimeControlError>>,
    },
    VerifyTrafficPolicy {
        expected_revision: u64,
        expected_content_hash: ContentHash,
        reply: oneshot::Sender<Result<(), RuntimeControlError>>,
    },
    TrafficPolicyObservation {
        reply: oneshot::Sender<TrafficRoutingObservation>,
    },
    SetNetworkRole {
        command: NodeSetNetworkRoleCommand,
        reply: oneshot::Sender<Result<RoleUpdateResult, RuntimeControlError>>,
    },
    SetLocalExitCapability {
        enabled: bool,
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<LocalExitCapabilitySnapshot, RuntimeControlError>>,
    },
    JoinRequest {
        command: JoinRequestRuntimeCommand,
        reply: oneshot::Sender<Result<JoinRequestExecutionResult, RuntimeControlError>>,
    },
    Invitation {
        command: InvitationRuntimeCommand,
        reply: oneshot::Sender<Result<InvitationExecutionResult, RuntimeControlError>>,
    },
    CoordinatorCandidates {
        command: CoordinatorCandidateRuntimeCommand,
        reply: oneshot::Sender<Result<CoordinatorCandidateStatus, RuntimeControlError>>,
    },
    AdminRecovery {
        command: AdminRecoveryRuntimeCommand,
        reply: oneshot::Sender<Result<AdminRecoveryExecutionResult, RuntimeControlError>>,
    },
    Stop {
        networks: Vec<String>,
        all: bool,
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<StopSummary, RuntimeControlError>>,
    },
    Restart {
        networks: Vec<String>,
        all: bool,
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<RestartSummary, RuntimeControlError>>,
    },
    RebuildTun {
        network_name: String,
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<RestartSummary, RuntimeControlError>>,
    },
    StartNode {
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<StartSummary, RuntimeControlError>>,
    },
    StopNode {
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<StopSummary, RuntimeControlError>>,
    },
    RestartNode {
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<RestartSummary, RuntimeControlError>>,
    },
    CleanupResiduals {
        networks: Vec<String>,
        all: bool,
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<StopSummary, RuntimeControlError>>,
    },
    Shutdown {
        _operation: OperationGuard,
        reply: oneshot::Sender<Result<StopSummary, RuntimeControlError>>,
    },
}

enum JoinRequestRuntimeCommand {
    Submit {
        request: Box<JoinRequest>,
        coordinator_url: Option<String>,
    },
    List {
        network_id: NetworkId,
        coordinator_url: Option<String>,
    },
    ListMembers {
        network_id: NetworkId,
        coordinator_url: Option<String>,
    },
    NetworkGroups {
        network_id: NetworkId,
        actor: String,
        coordinator_url: Option<String>,
        operation: NetworkGroupOperation,
    },
    AdminGetAllocation {
        network_name: String,
    },
    AdminUpdateAllocation {
        network_name: String,
        allocation: NodeNetworkAllocation,
    },
    AdminGetBlacklist {
        network_name: String,
    },
    AdminBanClient {
        network_name: String,
        client_id: String,
    },
    AdminUnbanClient {
        network_name: String,
        client_id: String,
    },
    PreviewRemoval {
        request: MemberRemovalPreviewRequest,
        coordinator_url: Option<String>,
    },
    LifecycleChange {
        request: MemberLifecycleChangeRequest,
        coordinator_url: Option<String>,
    },
    LifecycleBatch {
        command: NodeChangeMemberLifecycleBatchCommand,
        coordinator_url: Option<String>,
        deadline: Instant,
    },
    Review {
        network_id: NetworkId,
        reviews: Vec<JoinRequestBatchReviewItem>,
    },
    Withdraw {
        network_id: NetworkId,
        request_id: JoinRequestId,
        coordinator_url: Option<String>,
    },
    Resubmit {
        network_id: NetworkId,
        request_id: JoinRequestId,
        expected_revision: u64,
        reason: String,
        coordinator_url: Option<String>,
    },
}

enum JoinRequestExecutionResult {
    Status(JoinRequestStatusSnapshot),
    List(Vec<JoinRequest>),
    Members(NetworkMemberDirectory),
    Groups(NetworkGroupReply),
    RemovalPreview(MemberRemovalPreview),
    LifecycleChanged(MemberLifecycleChange),
    LifecycleBatch(NodeMemberLifecycleBatchResult),
    Review(Vec<JoinRequestReviewResult>),
    AdminAllocation(NodeNetworkAllocationSnapshot),
    AdminBlacklist(NodeBlacklistSnapshot),
}

enum InvitationRuntimeCommand {
    Create(InvitationCreateRequest),
    List {
        network_id: NetworkId,
    },
    Status {
        network_id: NetworkId,
        invitation_id: InvitationId,
    },
    Revoke {
        network_id: NetworkId,
        invitation_id: InvitationId,
        expected_revision: u64,
    },
    Preview {
        network_id: NetworkId,
        coordinator_url: String,
        code: InvitationCode,
    },
    Redeem {
        coordinator_url: String,
        request: InvitationRedeemRequest,
    },
}

enum InvitationExecutionResult {
    Created(IssuedInvitation),
    List(Vec<InvitationStatusView>),
    Status(InvitationStatusView),
    Revoked(InvitationStatusView),
    Preview(InvitationPreview),
    Redeemed(InvitationRedemption),
}

enum CoordinatorCandidateRuntimeCommand {
    Status {
        network_name: String,
    },
    UpdateConfig(NodeUpdateCoordinatorCandidatesCommand),
    PublishDeclaration(NodePublishCoordinatorCandidateDeclarationCommand),
    // W14-03 wires these actor-owned election entry points once a verified
    // majority proof exists. Keeping them here now makes the authorization
    // boundary testable without exposing an unsafe user command.
    #[allow(dead_code)]
    InstallTerm {
        network_name: String,
        term: CoordinatorTerm,
    },
    #[allow(dead_code)]
    RenewTermLease {
        network_name: String,
        credential: CoordinatorWriteCredential,
        new_expires_at_unix_ms: u64,
    },
}

// Internal IPC envelopes: cloned once per command and dropped at the end of the
// call, so an extra allocation per command would cost more than the stack slot.
#[allow(clippy::large_enum_variant)]
enum AdminRecoveryRuntimeCommand {
    Submit(NodeSubmitAdminRecoveryCommand),
    Status(NodeAdminRecoveryStatusCommand),
    List(NodeAdminRecoveryListCommand),
    Revoke(NodeRevokeAdminRecoveryCommand),
    Execute(NodeExecuteAdminRecoveryCommand),
}

#[allow(clippy::large_enum_variant)]
enum AdminRecoveryExecutionResult {
    Status(AdminRecoveryStatusView),
    List(Vec<AdminRecoveryStatusView>),
}

fn routing_summary_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn network_membership_snapshot(
    joined: &JoinedNetworkMembership,
    runtime: Option<NodeNetworkStatus>,
) -> NodeNetworkMembershipSnapshot {
    let membership = &joined.membership;
    NodeNetworkMembershipSnapshot {
        network_name: joined.network_name.clone(),
        network_id: membership.network_id.to_string(),
        node_id: membership.node_id.to_string(),
        // Filled from the cached member roster by NodeSnapshot::annotate_member_names.
        display_name: None,
        state: effective_membership_state(membership.state, runtime),
        role: membership.role,
        local_policy_revision: membership.local_policy_revision,
        network_policy_revision: membership
            .terms
            .as_ref()
            .map(|terms| terms.network_policy_revision),
        privacy_policy_revision: membership
            .terms
            .as_ref()
            .map(|terms| terms.privacy_policy_revision),
        member_limit: membership
            .terms
            .as_ref()
            .and_then(|terms| terms.member_limit),
        exit_contribution: membership
            .terms
            .as_ref()
            .map(|terms| terms.exit_contribution),
        exit_contribution_scope: membership
            .terms
            .as_ref()
            .map(|terms| terms.exit_contribution_scope),
        exit_contribution_mode: membership
            .terms
            .as_ref()
            .map(|terms| terms.exit_contribution_mode),
        terms_hash: membership
            .terms_ack
            .as_ref()
            .map(|ack| ack.terms_hash.as_str().to_owned()),
        current_terms: membership.current_terms.clone(),
        current_terms_hash: membership
            .current_terms
            .as_ref()
            .and_then(|terms| terms.content_hash().ok())
            .map(|hash| hash.as_str().to_owned()),
        policy_confirmation_required: membership.policy_confirmation_required(),
        acknowledged_at_unix_ms: membership
            .terms_ack
            .as_ref()
            .map(|ack| ack.acknowledged_at_unix_ms),
        created_at_unix_ms: membership.created_at_unix_ms,
        updated_at_unix_ms: membership.updated_at_unix_ms,
        suspension_reason: membership.suspension_reason.clone(),
    }
}

fn routing_problem(
    network_name: &str,
    product_key: &'static str,
    code: NodeProblemCode,
    message: impl Into<String>,
) -> NodeProblem {
    NodeProblem::new(code, message)
        .for_network(network_name)
        .with_message_key(product_key)
}

fn routing_default_action(
    config: &NodeNetworkConfigSnapshot,
) -> (NodeRoutingDefaultAction, Option<NodeRoutingTargetSnapshot>) {
    match config.routing_mode {
        NodeRoutingMode::MeshOnly => (NodeRoutingDefaultAction::Direct, None),
        NodeRoutingMode::BypassMainland | NodeRoutingMode::GlobalProxy => {
            match config
                .exit_node
                .as_deref()
                .filter(|node| !node.trim().is_empty())
            {
                Some(node_id) => (
                    NodeRoutingDefaultAction::Exit(node_id.to_string()),
                    Some(NodeRoutingTargetSnapshot::Exit {
                        node_id: node_id.to_string(),
                    }),
                ),
                None => (
                    NodeRoutingDefaultAction::Network,
                    Some(NodeRoutingTargetSnapshot::Network {
                        network_name: config.network_name.clone(),
                    }),
                ),
            }
        }
    }
}

fn routing_rule_count(config: &NodeNetworkConfigSnapshot) -> usize {
    config
        .direct_cidrs
        .len()
        .saturating_add(config.proxy_cidrs.len())
}

fn routing_summary_with_status(
    snapshot: &NodeSnapshot,
    config: &NodeNetworkConfigSnapshot,
    status: NodeRoutingSummaryStatus,
    problem: Option<NodeProblem>,
) -> NodeRoutingSummarySnapshot {
    let previous = snapshot
        .routing_summaries
        .iter()
        .find(|summary| summary.network_name == config.network_name);
    if status != NodeRoutingSummaryStatus::Current {
        if let Some(previous) = previous {
            let mut summary = (*previous).clone();
            summary.status = status;
            summary.problem = problem;
            return summary;
        }
    }
    let (last_applied_revision, last_applied_at_unix_ms) =
        if status == NodeRoutingSummaryStatus::Current {
            (
                Some(
                    previous
                        .and_then(|summary| summary.last_applied_revision)
                        .unwrap_or(0)
                        .saturating_add(1),
                ),
                Some(routing_summary_timestamp()),
            )
        } else {
            (None, None)
        };
    let (default_action, effective_target) = routing_default_action(config);
    NodeRoutingSummarySnapshot {
        network_name: config.network_name.clone(),
        default_action,
        effective_target,
        enabled_rule_count: routing_rule_count(config),
        last_applied_revision,
        last_applied_at_unix_ms,
        status,
        problem,
    }
}

fn replace_routing_summary(snapshot: &mut NodeSnapshot, summary: NodeRoutingSummarySnapshot) {
    if let Some(existing) = snapshot
        .routing_summaries
        .iter_mut()
        .find(|existing| existing.network_name == summary.network_name)
    {
        *existing = summary;
    } else {
        snapshot.routing_summaries.push(summary);
    }
    snapshot
        .routing_summaries
        .sort_by(|left, right| left.network_name.cmp(&right.network_name));
}

/// Cloneable control handle for the actor that owns live network runtimes.
#[derive(Clone)]
pub(crate) struct NetworkRuntimeManager {
    sender: mpsc::Sender<RuntimeControlCommand>,
    operation_gate: Arc<OperationGate>,
    task: Arc<tokio::sync::Mutex<Option<JoinHandle<()>>>>,
    /// 最近一次由 actor 同步的「网络名 → TUN 名」映射，供状态刷新直接读取，
    /// 避免在 actor 正忙于启动/停止网络时因排队而超时。
    live_tun_names: Arc<std::sync::RwLock<BTreeMap<String, String>>>,
}

impl NetworkRuntimeManager {
    // Kept as the documented failover-audit entry point for W13/W14 data plane
    // drills; no production caller spawns it yet.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) fn spawn_with_failover_audit(
        configs: ConfigManager,
        options: RuntimeOptions,
        state: NodeStateStore,
        events: NodeEventBus,
        lifecycle: NodeLifecycle,
        registry: MultiNetworkRegistry,
        services: EmbeddedServiceManager,
        file_runtime: FileRuntime,
        failover_audit: Option<Arc<OwnerSecurityAudit>>,
    ) -> Self {
        Self::spawn_with_platform(
            configs,
            options,
            state,
            events,
            lifecycle,
            registry,
            services,
            file_runtime,
            failover_audit,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_with_platform(
        configs: ConfigManager,
        options: RuntimeOptions,
        state: NodeStateStore,
        events: NodeEventBus,
        lifecycle: NodeLifecycle,
        registry: MultiNetworkRegistry,
        services: EmbeddedServiceManager,
        file_runtime: FileRuntime,
        failover_audit: Option<Arc<OwnerSecurityAudit>>,
        embedded: Option<crate::embedded::EmbeddedContext>,
    ) -> Self {
        let (coordinator_takeover_wakeup, coordinator_takeover_wakeups) = mpsc::unbounded_channel();
        let launcher = Arc::new(LiveNetworkRuntimeLauncher {
            state: state.clone(),
            events: events.clone(),
            registry: registry.clone(),
            file_runtime,
            failover_audit,
            coordinator_takeover_wakeup,
            embedded,
        });
        Self::spawn_with_launcher_and_timeouts_inner(
            configs,
            options,
            state,
            events,
            lifecycle,
            registry,
            services,
            launcher,
            RuntimeTimeouts::default(),
            Some(coordinator_takeover_wakeups),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_with_launcher_and_timeouts_inner(
        configs: ConfigManager,
        options: RuntimeOptions,
        state: NodeStateStore,
        events: NodeEventBus,
        lifecycle: NodeLifecycle,
        registry: MultiNetworkRegistry,
        services: EmbeddedServiceManager,
        launcher: Arc<dyn NetworkRuntimeLauncher>,
        timeouts: RuntimeTimeouts,
        coordinator_takeover_wakeups: Option<mpsc::UnboundedReceiver<()>>,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(16);
        let live_tun_names = Arc::new(std::sync::RwLock::new(BTreeMap::new()));
        let task = tokio::spawn(run_actor(
            receiver,
            NetworkRuntimeActor {
                configs,
                options,
                state,
                events,
                lifecycle,
                registry,
                services,
                launcher,
                sessions: HashMap::new(),
                network_activity_failures: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                network_activity_paused_until_ms: Arc::new(AtomicU64::new(0)),
                published_activity_ids: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
                network_activity_task: None,
                retained_owners: HashMap::new(),
                cleanup_failures: BTreeMap::new(),
                completed_cleanup: BTreeMap::new(),
                timeouts,
                coordinator_takeover_wakeups,
                active_traffic_policy: None,
                live_tun_names: Arc::clone(&live_tun_names),
            },
        ));
        Self {
            sender,
            operation_gate: OperationGate::new(),
            task: Arc::new(tokio::sync::Mutex::new(Some(task))),
            live_tun_names,
        }
    }

    pub(crate) async fn join_actor(&self) -> Result<(), RuntimeControlError> {
        let mut task = self.task.lock().await;
        if let Some(handle) = task.as_mut() {
            let result = handle.await;
            task.take();
            result.map_err(|error| {
                RuntimeControlError::Unavailable(format!("Runtime actor failed: {error}"))
            })?;
        }
        Ok(())
    }

    pub(crate) async fn network_path_changed(&self) -> Result<(), RuntimeControlError> {
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::NetworkPathChanged { reply })
            .await?;
        response.await.map_err(|_| RuntimeControlError::ActorClosed)
    }

    pub async fn start_plan(
        &self,
        plan: NodeRuntimePlan,
    ) -> Result<StartSummary, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::StartPlan {
            plan,
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn start_selection(
        &self,
        selection: NodeNetworkSelection,
    ) -> Result<StartSummary, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::StartSelection {
            selection,
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn create(
        &self,
        command: NodeCreateNetworkCommand,
    ) -> Result<CreateResult, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::Create {
            command,
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn join(
        &self,
        command: NodeJoinNetworkCommand,
    ) -> Result<JoinResult, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::Join {
            command: Box::new(command),
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn leave(&self, network_name: String) -> Result<LeaveResult, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::Leave {
            network_name,
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn update_routing(
        &self,
        command: NodeUpdateRoutingCommand,
    ) -> Result<ipc::RoutingUpdateResult, RuntimeControlError> {
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::UpdateRouting { command, reply })
            .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn set_network_role(
        &self,
        command: NodeSetNetworkRoleCommand,
    ) -> Result<RoleUpdateResult, RuntimeControlError> {
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::SetNetworkRole { command, reply })
            .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub(crate) async fn set_local_exit_capability(
        &self,
        enabled: bool,
    ) -> Result<LocalExitCapabilitySnapshot, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::SetLocalExitCapability {
            enabled,
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn submit_join_request(
        &self,
        request: JoinRequest,
        coordinator_url: Option<String>,
    ) -> Result<JoinRequestStatusSnapshot, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::Submit {
                request: Box::new(request),
                coordinator_url,
            })
            .await?
        {
            JoinRequestExecutionResult::Status(status) => Ok(status),
            _ => Err(RuntimeControlError::JoinRequest {
                code: NodeProblemCode::Internal,
                message_key: "join_request.error.unavailable",
                message: "审批控制返回了不匹配的提交响应".into(),
            }),
        }
    }

    pub async fn list_join_requests(
        &self,
        network_id: NetworkId,
        coordinator_url: Option<String>,
    ) -> Result<Vec<JoinRequest>, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::List {
                network_id,
                coordinator_url,
            })
            .await?
        {
            JoinRequestExecutionResult::List(requests) => Ok(requests),
            _ => Err(RuntimeControlError::JoinRequest {
                code: NodeProblemCode::Internal,
                message_key: "join_request.error.unavailable",
                message: "审批控制返回了不匹配的列表响应".into(),
            }),
        }
    }

    pub async fn list_network_members(
        &self,
        network_id: NetworkId,
        coordinator_url: Option<String>,
    ) -> Result<NetworkMemberDirectory, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::ListMembers {
                network_id,
                coordinator_url,
            })
            .await?
        {
            JoinRequestExecutionResult::Members(directory) => Ok(directory),
            _ => Err(RuntimeControlError::JoinRequest {
                code: NodeProblemCode::Internal,
                message_key: "join_request.error.unavailable",
                message: "审批控制返回了不匹配的成员目录响应".into(),
            }),
        }
    }

    pub(crate) async fn network_groups(
        &self,
        network_id: NetworkId,
        actor: String,
        coordinator_url: Option<String>,
        operation: NetworkGroupOperation,
    ) -> Result<NetworkGroupReply, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::NetworkGroups {
                network_id,
                actor,
                coordinator_url,
                operation,
            })
            .await?
        {
            JoinRequestExecutionResult::Groups(reply) => Ok(reply),
            _ => Err(join_request_unavailable(
                "unexpected group operation response",
            )),
        }
    }

    pub(crate) async fn admin_get_network_allocation(
        &self,
        network_name: String,
    ) -> Result<NodeNetworkAllocationSnapshot, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::AdminGetAllocation { network_name })
            .await?
        {
            JoinRequestExecutionResult::AdminAllocation(snapshot) => Ok(snapshot),
            _ => Err(join_request_unavailable("地址池远程查询返回了不匹配的响应")),
        }
    }

    pub(crate) async fn admin_update_network_allocation(
        &self,
        network_name: String,
        allocation: NodeNetworkAllocation,
    ) -> Result<NodeNetworkAllocationSnapshot, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::AdminUpdateAllocation {
                network_name,
                allocation,
            })
            .await?
        {
            JoinRequestExecutionResult::AdminAllocation(snapshot) => Ok(snapshot),
            _ => Err(join_request_unavailable("地址池远程更新返回了不匹配的响应")),
        }
    }

    pub(crate) async fn admin_get_blacklist(
        &self,
        network_name: String,
    ) -> Result<NodeBlacklistSnapshot, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::AdminGetBlacklist { network_name })
            .await?
        {
            JoinRequestExecutionResult::AdminBlacklist(snapshot) => Ok(snapshot),
            _ => Err(join_request_unavailable("黑名单远程查询返回了不匹配的响应")),
        }
    }

    pub(crate) async fn admin_ban_client(
        &self,
        network_name: String,
        client_id: String,
    ) -> Result<NodeBlacklistSnapshot, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::AdminBanClient {
                network_name,
                client_id,
            })
            .await?
        {
            JoinRequestExecutionResult::AdminBlacklist(snapshot) => Ok(snapshot),
            _ => Err(join_request_unavailable("黑名单远程封禁返回了不匹配的响应")),
        }
    }

    pub(crate) async fn admin_unban_client(
        &self,
        network_name: String,
        client_id: String,
    ) -> Result<NodeBlacklistSnapshot, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::AdminUnbanClient {
                network_name,
                client_id,
            })
            .await?
        {
            JoinRequestExecutionResult::AdminBlacklist(snapshot) => Ok(snapshot),
            _ => Err(join_request_unavailable("黑名单远程解封返回了不匹配的响应")),
        }
    }

    pub async fn preview_member_removal(
        &self,
        request: MemberRemovalPreviewRequest,
        coordinator_url: Option<String>,
    ) -> Result<MemberRemovalPreview, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::PreviewRemoval {
                request,
                coordinator_url,
            })
            .await?
        {
            JoinRequestExecutionResult::RemovalPreview(preview) => Ok(preview),
            _ => Err(RuntimeControlError::JoinRequest {
                code: NodeProblemCode::Internal,
                message_key: "join_request.error.unavailable",
                message: "审批控制返回了不匹配的移除预览响应".into(),
            }),
        }
    }

    pub async fn change_member_lifecycle(
        &self,
        request: MemberLifecycleChangeRequest,
        coordinator_url: Option<String>,
    ) -> Result<MemberLifecycleChange, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::LifecycleChange {
                request,
                coordinator_url,
            })
            .await?
        {
            JoinRequestExecutionResult::LifecycleChanged(change) => Ok(change),
            _ => Err(RuntimeControlError::JoinRequest {
                code: NodeProblemCode::Internal,
                message_key: "join_request.error.unavailable",
                message: "审批控制返回了不匹配的生命周期变更响应".into(),
            }),
        }
    }

    pub(crate) async fn change_member_lifecycle_batch(
        &self,
        command: NodeChangeMemberLifecycleBatchCommand,
        coordinator_url: Option<String>,
    ) -> Result<NodeMemberLifecycleBatchResult, RuntimeControlError> {
        // The actor checks the same deadline before starting, even if this
        // caller times out while the command is still queued.
        let deadline = Instant::now() + Duration::from_secs(75);
        let result = timeout(
            Duration::from_secs(105),
            self.execute_join_request(JoinRequestRuntimeCommand::LifecycleBatch {
                command,
                coordinator_url,
                deadline,
            }),
        )
        .await
        .map_err(|_| RuntimeControlError::Timeout("成员治理批量回执超时".into()))??;
        match result {
            JoinRequestExecutionResult::LifecycleBatch(batch) => Ok(batch),
            _ => Err(join_request_unavailable("成员治理批量响应类型错误")),
        }
    }

    pub async fn review_join_requests(
        &self,
        network_id: NetworkId,
        reviews: Vec<JoinRequestBatchReviewItem>,
    ) -> Result<Vec<JoinRequestReviewResult>, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::Review {
                network_id,
                reviews,
            })
            .await?
        {
            JoinRequestExecutionResult::Review(reviews) => Ok(reviews),
            _ => Err(RuntimeControlError::JoinRequest {
                code: NodeProblemCode::Internal,
                message_key: "join_request.error.unavailable",
                message: "审批控制返回了不匹配的审批响应".into(),
            }),
        }
    }

    pub async fn withdraw_join_request(
        &self,
        network_id: NetworkId,
        request_id: JoinRequestId,
        coordinator_url: Option<String>,
    ) -> Result<JoinRequestStatusSnapshot, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::Withdraw {
                network_id,
                request_id,
                coordinator_url,
            })
            .await?
        {
            JoinRequestExecutionResult::Status(status) => Ok(status),
            _ => Err(RuntimeControlError::JoinRequest {
                code: NodeProblemCode::Internal,
                message_key: "join_request.error.unavailable",
                message: "审批控制返回了不匹配的撤回响应".into(),
            }),
        }
    }

    pub async fn resubmit_join_request(
        &self,
        network_id: NetworkId,
        request_id: JoinRequestId,
        expected_revision: u64,
        reason: String,
        coordinator_url: Option<String>,
    ) -> Result<JoinRequestStatusSnapshot, RuntimeControlError> {
        match self
            .execute_join_request(JoinRequestRuntimeCommand::Resubmit {
                network_id,
                request_id,
                expected_revision,
                reason,
                coordinator_url,
            })
            .await?
        {
            JoinRequestExecutionResult::Status(status) => Ok(status),
            _ => Err(RuntimeControlError::JoinRequest {
                code: NodeProblemCode::Internal,
                message_key: "join_request.error.unavailable",
                message: "审批控制返回了不匹配的重申响应".into(),
            }),
        }
    }

    async fn execute_join_request(
        &self,
        command: JoinRequestRuntimeCommand,
    ) -> Result<JoinRequestExecutionResult, RuntimeControlError> {
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::JoinRequest { command, reply })
            .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn create_invitation(
        &self,
        request: InvitationCreateRequest,
    ) -> Result<IssuedInvitation, RuntimeControlError> {
        match self
            .execute_invitation(InvitationRuntimeCommand::Create(request))
            .await?
        {
            InvitationExecutionResult::Created(issued) => Ok(issued),
            _ => Err(invitation_unavailable("邀请控制返回了不匹配的创建响应")),
        }
    }

    pub async fn list_invitations(
        &self,
        network_id: NetworkId,
    ) -> Result<Vec<InvitationStatusView>, RuntimeControlError> {
        match self
            .execute_invitation(InvitationRuntimeCommand::List { network_id })
            .await?
        {
            InvitationExecutionResult::List(invitations) => Ok(invitations),
            _ => Err(invitation_unavailable("邀请控制返回了不匹配的列表响应")),
        }
    }

    pub async fn get_invitation_status(
        &self,
        network_id: NetworkId,
        invitation_id: InvitationId,
    ) -> Result<InvitationStatusView, RuntimeControlError> {
        match self
            .execute_invitation(InvitationRuntimeCommand::Status {
                network_id,
                invitation_id,
            })
            .await?
        {
            InvitationExecutionResult::Status(invitation) => Ok(invitation),
            _ => Err(invitation_unavailable("邀请控制返回了不匹配的状态响应")),
        }
    }

    pub async fn revoke_invitation(
        &self,
        network_id: NetworkId,
        invitation_id: InvitationId,
        expected_revision: u64,
    ) -> Result<InvitationStatusView, RuntimeControlError> {
        match self
            .execute_invitation(InvitationRuntimeCommand::Revoke {
                network_id,
                invitation_id,
                expected_revision,
            })
            .await?
        {
            InvitationExecutionResult::Revoked(invitation) => Ok(invitation),
            _ => Err(invitation_unavailable("邀请控制返回了不匹配的撤销响应")),
        }
    }

    pub async fn preview_invitation(
        &self,
        network_id: NetworkId,
        coordinator_url: String,
        code: InvitationCode,
    ) -> Result<InvitationPreview, RuntimeControlError> {
        match self
            .execute_invitation(InvitationRuntimeCommand::Preview {
                network_id,
                coordinator_url,
                code,
            })
            .await?
        {
            InvitationExecutionResult::Preview(preview) => Ok(preview),
            _ => Err(invitation_unavailable("邀请控制返回了不匹配的预览响应")),
        }
    }

    pub async fn redeem_invitation(
        &self,
        coordinator_url: String,
        request: InvitationRedeemRequest,
    ) -> Result<InvitationRedemption, RuntimeControlError> {
        match self
            .execute_invitation(InvitationRuntimeCommand::Redeem {
                coordinator_url,
                request,
            })
            .await?
        {
            InvitationExecutionResult::Redeemed(redemption) => Ok(redemption),
            _ => Err(invitation_unavailable("邀请控制返回了不匹配的兑换响应")),
        }
    }

    async fn execute_invitation(
        &self,
        command: InvitationRuntimeCommand,
    ) -> Result<InvitationExecutionResult, RuntimeControlError> {
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::Invitation { command, reply })
            .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn get_coordinator_candidates(
        &self,
        network_name: String,
    ) -> Result<CoordinatorCandidateStatus, RuntimeControlError> {
        self.execute_coordinator_candidates(CoordinatorCandidateRuntimeCommand::Status {
            network_name,
        })
        .await
    }

    pub async fn update_coordinator_candidates(
        &self,
        command: NodeUpdateCoordinatorCandidatesCommand,
    ) -> Result<CoordinatorCandidateStatus, RuntimeControlError> {
        self.execute_coordinator_candidates(CoordinatorCandidateRuntimeCommand::UpdateConfig(
            command,
        ))
        .await
    }

    pub async fn publish_coordinator_candidate_declaration(
        &self,
        command: NodePublishCoordinatorCandidateDeclarationCommand,
    ) -> Result<CoordinatorCandidateStatus, RuntimeControlError> {
        self.execute_coordinator_candidates(CoordinatorCandidateRuntimeCommand::PublishDeclaration(
            command,
        ))
        .await
    }

    /// Internal election/handoff entry point. This is intentionally not a
    /// user-facing NodeCommand: W14-03 must supply an authenticated majority
    /// proof before invoking it.
    #[allow(dead_code)]
    pub async fn install_coordinator_term(
        &self,
        network_name: String,
        term: CoordinatorTerm,
    ) -> Result<CoordinatorCandidateStatus, RuntimeControlError> {
        self.execute_coordinator_candidates(CoordinatorCandidateRuntimeCommand::InstallTerm {
            network_name,
            term,
        })
        .await
    }

    /// Renew the current Leader lease without changing term or fencing token.
    #[allow(dead_code)]
    pub async fn renew_coordinator_term_lease(
        &self,
        network_name: String,
        credential: CoordinatorWriteCredential,
        new_expires_at_unix_ms: u64,
    ) -> Result<CoordinatorCandidateStatus, RuntimeControlError> {
        self.execute_coordinator_candidates(CoordinatorCandidateRuntimeCommand::RenewTermLease {
            network_name,
            credential,
            new_expires_at_unix_ms,
        })
        .await
    }

    async fn execute_coordinator_candidates(
        &self,
        command: CoordinatorCandidateRuntimeCommand,
    ) -> Result<CoordinatorCandidateStatus, RuntimeControlError> {
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::CoordinatorCandidates { command, reply })
            .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn submit_admin_recovery(
        &self,
        command: NodeSubmitAdminRecoveryCommand,
    ) -> Result<AdminRecoveryStatusView, RuntimeControlError> {
        match self
            .send_admin_recovery(AdminRecoveryRuntimeCommand::Submit(command))
            .await?
        {
            AdminRecoveryExecutionResult::Status(status) => Ok(status),
            AdminRecoveryExecutionResult::List(_) => Err(admin_recovery_unavailable(
                "管理员恢复提交返回了不匹配的列表响应",
            )),
        }
    }

    pub async fn get_admin_recovery_status(
        &self,
        command: NodeAdminRecoveryStatusCommand,
    ) -> Result<AdminRecoveryStatusView, RuntimeControlError> {
        match self
            .send_admin_recovery(AdminRecoveryRuntimeCommand::Status(command))
            .await?
        {
            AdminRecoveryExecutionResult::Status(status) => Ok(status),
            AdminRecoveryExecutionResult::List(_) => Err(admin_recovery_unavailable(
                "管理员恢复状态查询返回了不匹配的列表响应",
            )),
        }
    }

    pub async fn list_admin_recoveries(
        &self,
        command: NodeAdminRecoveryListCommand,
    ) -> Result<Vec<AdminRecoveryStatusView>, RuntimeControlError> {
        match self
            .send_admin_recovery(AdminRecoveryRuntimeCommand::List(command))
            .await?
        {
            AdminRecoveryExecutionResult::List(statuses) => Ok(statuses),
            AdminRecoveryExecutionResult::Status(_) => Err(admin_recovery_unavailable(
                "管理员恢复列表返回了不匹配的单项响应",
            )),
        }
    }

    pub async fn revoke_admin_recovery(
        &self,
        command: NodeRevokeAdminRecoveryCommand,
    ) -> Result<AdminRecoveryStatusView, RuntimeControlError> {
        match self
            .send_admin_recovery(AdminRecoveryRuntimeCommand::Revoke(command))
            .await?
        {
            AdminRecoveryExecutionResult::Status(status) => Ok(status),
            AdminRecoveryExecutionResult::List(_) => Err(admin_recovery_unavailable(
                "管理员恢复撤销返回了不匹配的列表响应",
            )),
        }
    }

    pub async fn execute_admin_recovery(
        &self,
        command: NodeExecuteAdminRecoveryCommand,
    ) -> Result<AdminRecoveryStatusView, RuntimeControlError> {
        match self
            .send_admin_recovery(AdminRecoveryRuntimeCommand::Execute(command))
            .await?
        {
            AdminRecoveryExecutionResult::Status(status) => Ok(status),
            AdminRecoveryExecutionResult::List(_) => Err(admin_recovery_unavailable(
                "管理员恢复执行返回了不匹配的列表响应",
            )),
        }
    }

    async fn send_admin_recovery(
        &self,
        command: AdminRecoveryRuntimeCommand,
    ) -> Result<AdminRecoveryExecutionResult, RuntimeControlError> {
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::AdminRecovery { command, reply })
            .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn stop(
        &self,
        networks: Vec<String>,
        all: bool,
    ) -> Result<StopSummary, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::Stop {
            networks,
            all,
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn restart(
        &self,
        networks: Vec<String>,
        all: bool,
    ) -> Result<RestartSummary, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::Restart {
            networks,
            all,
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn rebuild_tun(
        &self,
        network_name: String,
    ) -> Result<RestartSummary, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::RebuildTun {
            network_name,
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    /// Restore every persisted network while retaining the node IPC process.
    pub async fn start_node(&self) -> Result<StartSummary, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::StartNode {
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    /// Stop every data-plane session and owned embedded service while retaining
    /// the node IPC process so a later start can restore persisted networks.
    pub async fn stop_node(&self) -> Result<StopSummary, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::StopNode {
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    /// Replace the complete data plane from persisted configuration under one
    /// operation permit and one restart deadline.
    pub async fn restart_node(&self) -> Result<RestartSummary, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::RestartNode {
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn cleanup_residuals(
        &self,
        networks: Vec<String>,
        all: bool,
    ) -> Result<StopSummary, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::CleanupResiduals {
            networks,
            all,
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    /// Return the exact network-to-TUN mapping owned by live runtime sessions.
    /// This is authoritative for classifying product interfaces.
    pub async fn live_tun_names(&self) -> Result<BTreeMap<String, String>, RuntimeControlError> {
        self.live_tun_names
            .read()
            .map(|names| names.clone())
            .map_err(|_| RuntimeControlError::Unavailable("读取运行时 TUN 信息失败".into()))
    }

    pub(crate) async fn apply_traffic_policy(
        &self,
        policy: TrafficPolicy,
    ) -> Result<(), RuntimeControlError> {
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::ApplyTrafficPolicy {
            policy: Box::new(policy),
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub(crate) async fn verify_traffic_policy(
        &self,
        expected_revision: u64,
        expected_content_hash: ContentHash,
    ) -> Result<(), RuntimeControlError> {
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::VerifyTrafficPolicy {
            expected_revision,
            expected_content_hash,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub(crate) async fn traffic_policy_observation(&self) -> TrafficRoutingObservation {
        let observation = timeout(SNAPSHOT_OBSERVATION_TIMEOUT, async {
            let (reply, response) = oneshot::channel();
            self.send(RuntimeControlCommand::TrafficPolicyObservation { reply })
                .await
                .ok()?;
            response.await.ok()
        })
        .await;
        observation.ok().flatten().unwrap_or_else(|| {
            TrafficRoutingObservation::unavailable(
                crate::traffic_policy_runtime::OBSERVATION_UNAVAILABLE_REASON,
            )
        })
    }

    pub async fn diagnostics(&self) -> Result<NodeDiagnosticsSnapshot, RuntimeControlError> {
        let (_cancel_sender, cancel) = watch::channel(false);
        self.diagnostics_cancellable(cancel).await
    }

    pub async fn diagnostics_cancellable(
        &self,
        cancel: watch::Receiver<bool>,
    ) -> Result<NodeDiagnosticsSnapshot, RuntimeControlError> {
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::Diagnostics { cancel, reply })
            .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    pub async fn shutdown(&self) -> Result<StopSummary, RuntimeControlError> {
        let operation = self.operation_gate.try_acquire()?;
        let (reply, response) = oneshot::channel();
        self.send(RuntimeControlCommand::Shutdown {
            _operation: operation,
            reply,
        })
        .await?;
        response
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)?
    }

    async fn send(&self, command: RuntimeControlCommand) -> Result<(), RuntimeControlError> {
        self.sender
            .send(command)
            .await
            .map_err(|_| RuntimeControlError::ActorClosed)
    }
}

async fn run_actor(
    mut receiver: mpsc::Receiver<RuntimeControlCommand>,
    mut actor: NetworkRuntimeActor,
) {
    actor.refresh_local_exit_capability_state().await;
    let mut refresh = tokio::time::interval(actor.timeouts.local_exit_refresh);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    refresh.tick().await;

    let coordinator_takeover_seed = actor
        .configs
        .load_node_identity()
        .map(|identity| {
            let digest = blake3::hash(&identity.public_key());
            u64::from_le_bytes(
                digest.as_bytes()[..8]
                    .try_into()
                    .expect("blake3 digest contains at least eight bytes"),
            )
        })
        .unwrap_or(0x5741_3443_4F4F_5244);
    let mut takeover_backoff = CoordinatorTakeoverPollBackoff::new(coordinator_takeover_seed);
    let mut takeover_deadline = Instant::now() + takeover_backoff.delay();
    let mut coordinator_takeover_wakeups = actor.coordinator_takeover_wakeups.take();
    loop {
        tokio::select! {
            command = receiver.recv() => {
                let Some(command) = command else {
                    break;
                };
                match command {
                    RuntimeControlCommand::NetworkPathChanged { reply } => {
                        actor.reconcile_finished_sessions().await;
                        for signaling in actor.sessions.values().filter_map(|session| session.signaling.as_ref()) {
                            signaling.request_reconnect();
                        }
                        let _ = reply.send(());
                    }
                    RuntimeControlCommand::Diagnostics { cancel, reply } => {
                        let result = actor.diagnostics_cancellable(cancel).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::LiveTunNames { reply } => {
                        if reply.is_closed() { continue; }
                        let result = actor.live_tun_names().await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::ApplyTrafficPolicy { policy, reply } => {
                        let result = actor.apply_traffic_policy(*policy).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::VerifyTrafficPolicy {
                        expected_revision,
                        expected_content_hash,
                        reply,
                    } => {
                        let result = actor
                            .verify_traffic_policy(expected_revision, expected_content_hash)
                            .await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::TrafficPolicyObservation { reply } => {
                        if reply.is_closed() { continue; }
                        let observation = actor.traffic_policy_observation().await;
                        let _ = reply.send(observation);
                    }
                    RuntimeControlCommand::StartPlan {
                        plan,
                        _operation,
                        reply,
                    } => {
                        let result = actor.start_plan(plan).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::StartSelection {
                        selection,
                        _operation,
                        reply,
                    } => {
                        let result = actor.start_selection(selection).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::Create {
                        command,
                        _operation,
                        reply,
                    } => {
                        let result = actor.create(command).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::Join {
                        command,
                        _operation,
                        reply,
                    } => {
                        let result = actor.join(command).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::Leave {
                        network_name,
                        _operation,
                        reply,
                    } => {
                        let result = actor.leave(network_name).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::UpdateRouting { command, reply } => {
                        let result = actor.update_routing(command).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::SetNetworkRole { command, reply } => {
                        let result = actor.set_network_role(command).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::SetLocalExitCapability {
                        enabled,
                        _operation,
                        reply,
                    } => {
                        let result = actor.set_local_exit_capability(enabled).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::JoinRequest { command, reply } => {
                        let result = actor.execute_join_request_command(command).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::Invitation { command, reply } => {
                        let result = actor.execute_invitation_command(command).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::Stop {
                        networks,
                        all,
                        _operation,
                        reply,
                    } => {
                        let result = actor.stop(networks, all).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::Restart {
                        networks,
                        all,
                        _operation,
                        reply,
                    } => {
                        let result = actor.restart(networks, all).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::RebuildTun {
                        network_name,
                        _operation,
                        reply,
                    } => {
                        let result = actor.rebuild_tun(network_name).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::StartNode { _operation, reply } => {
                        let result = actor.start_node().await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::StopNode { _operation, reply } => {
                        let result = actor.stop_node().await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::RestartNode { _operation, reply } => {
                        let result = actor.restart_node().await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::CleanupResiduals {
                        networks,
                        all,
                        _operation,
                        reply,
                    } => {
                        let result = actor.cleanup_residuals(networks, all).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::CoordinatorCandidates { command, reply } => {
                        let result = actor.execute_coordinator_candidate_command(command).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::AdminRecovery { command, reply } => {
                        let result = actor.execute_admin_recovery_command(command).await;
                        let _ = reply.send(result);
                    }
                    RuntimeControlCommand::Shutdown { _operation, reply } => {
                        let result = actor.shutdown().await;
                        let clean = result.as_ref().is_ok_and(StopSummary::is_success);
                        let _ = reply.send(result);
                        if clean || !actor.launcher.is_embedded() { break; }
                    }
                }
            }
            _ = refresh.tick() => {
                actor.refresh_local_exit_client_counts().await;
                actor.spawn_network_activity_refresh();
            }
            _ = sleep_until(takeover_deadline) => {
                if matches!(
                    actor.refresh_coordinator_takeover().await,
                    CoordinatorTakeoverRefreshOutcome::Failed
                ) {
                    takeover_backoff.record_failure();
                } else {
                    takeover_backoff.record_success();
                }
                takeover_deadline = Instant::now() + takeover_backoff.delay();
            }
            received = async {
                match coordinator_takeover_wakeups.as_mut() {
                    Some(wakeups) => wakeups.recv().await.is_some(),
                    None => std::future::pending::<bool>().await,
                }
            }, if coordinator_takeover_wakeups.is_some() => {
                if received {
                    takeover_backoff.record_success();
                    if matches!(
                        actor.refresh_coordinator_takeover().await,
                        CoordinatorTakeoverRefreshOutcome::Failed
                    ) {
                        takeover_backoff.record_failure();
                    }
                    takeover_deadline = Instant::now() + takeover_backoff.delay();
                } else {
                    coordinator_takeover_wakeups = None;
                }
            }
        }
    }
}

struct NetworkRuntimeActor {
    configs: ConfigManager,
    options: RuntimeOptions,
    state: NodeStateStore,
    events: NodeEventBus,
    lifecycle: NodeLifecycle,
    registry: MultiNetworkRegistry,
    services: EmbeddedServiceManager,
    launcher: Arc<dyn NetworkRuntimeLauncher>,
    sessions: HashMap<String, NetworkRuntimeSession>,
    /// Consecutive activity rounds where every reachable Coordinator failed.
    network_activity_failures: Arc<std::sync::atomic::AtomicU32>,
    /// Epoch milliseconds until which network activity fetching stays paused.
    network_activity_paused_until_ms: Arc<AtomicU64>,
    /// Audit ids of this node's own entries already mirrored to each network
    /// Coordinator, so a refresh round never re-publishes the same action.
    published_activity_ids: Arc<std::sync::Mutex<BTreeMap<NetworkId, BTreeSet<AuditId>>>>,
    /// 后台网络活动刷新任务；避免拉取活动（每网络最多 4 秒超时）阻塞 actor
    /// 对启动/停止/状态查询等命令的响应。
    network_activity_task: Option<tokio::task::JoinHandle<()>>,
    retained_owners: HashMap<String, Box<dyn ResidualRuntimeOwner>>,
    cleanup_failures: BTreeMap<String, RuntimeCleanupOutcome>,
    completed_cleanup: BTreeMap<String, RuntimeCleanupOutcome>,
    timeouts: RuntimeTimeouts,
    coordinator_takeover_wakeups: Option<mpsc::UnboundedReceiver<()>>,
    active_traffic_policy: Option<TrafficPolicy>,
    live_tun_names: Arc<std::sync::RwLock<BTreeMap<String, String>>>,
}

impl NetworkRuntimeActor {
    async fn apply_traffic_policy(
        &mut self,
        policy: TrafficPolicy,
    ) -> Result<(), RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        if let Err(error) = policy.validate() {
            return Err(RuntimeControlError::Invalid(format!(
                "流量策略无效: {error}"
            )));
        }

        if self.sessions.is_empty() {
            self.active_traffic_policy = Some(policy);
            return Ok(());
        }

        let wait = self.timeouts.routing_update;
        let requests = self
            .sessions
            .iter()
            .map(|(network_name, session)| {
                let network_name = network_name.clone();
                let routing_control = session.routing_control.clone();
                let policy = policy.clone();
                async move {
                    let result =
                        request_runtime_apply_traffic_policy(&routing_control, policy, wait).await;
                    (network_name, result)
                }
            })
            .collect::<Vec<_>>();

        for (network_name, result) in join_all(requests).await {
            if let Err(error) = result {
                return Err(RuntimeControlError::Unavailable(format!(
                    "网络 [{network_name}] 安装流量策略失败: {}",
                    describe_routing_request_failure(&error)
                )));
            }
        }

        self.active_traffic_policy = Some(policy);
        Ok(())
    }

    async fn verify_traffic_policy(
        &mut self,
        expected_revision: u64,
        expected_content_hash: ContentHash,
    ) -> Result<(), RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        let active = self.active_traffic_policy.as_ref().ok_or_else(|| {
            RuntimeControlError::Unavailable("运行时管理器尚未持有已安装的流量策略".into())
        })?;
        let active_hash = active.content_hash().map_err(|error| {
            RuntimeControlError::Invalid(format!("计算已安装流量策略哈希失败: {error}"))
        })?;
        if active.revision != expected_revision || active_hash != expected_content_hash {
            return Err(RuntimeControlError::Unavailable(format!(
                "运行时管理器流量策略校验不匹配: 期望 revision={expected_revision}，实际 revision={}",
                active.revision
            )));
        }

        if self.sessions.is_empty() {
            return Ok(());
        }

        let wait = self.timeouts.routing_update;
        let requests = self
            .sessions
            .iter()
            .map(|(network_name, session)| {
                let network_name = network_name.clone();
                let routing_control = session.routing_control.clone();
                let expected_content_hash = expected_content_hash.clone();
                async move {
                    let result = request_runtime_verify_traffic_policy(
                        &routing_control,
                        expected_revision,
                        expected_content_hash,
                        wait,
                    )
                    .await;
                    (network_name, result)
                }
            })
            .collect::<Vec<_>>();

        for (network_name, result) in join_all(requests).await {
            match result {
                Ok(true) => {}
                Ok(false) => {
                    return Err(RuntimeControlError::Unavailable(format!(
                        "网络 [{network_name}] 活动会话未确认目标流量策略 revision {expected_revision}"
                    )));
                }
                Err(error) => {
                    return Err(RuntimeControlError::Unavailable(format!(
                        "校验网络 [{network_name}] 流量策略状态失败: {}",
                        describe_routing_request_failure(&error)
                    )));
                }
            }
        }

        Ok(())
    }

    async fn traffic_policy_observation(&mut self) -> TrafficRoutingObservation {
        self.reconcile_finished_sessions().await;
        if self.sessions.is_empty() {
            return TrafficRoutingObservation::unavailable(
                crate::traffic_policy_runtime::OBSERVATION_UNAVAILABLE_REASON,
            );
        }

        let wait = LOCAL_EXIT_STATUS_REFRESH_TIMEOUT;
        let requests =
            self.sessions
                .values()
                .map(|session| {
                    let routing_control = session.routing_control.clone();
                    async move {
                        request_runtime_traffic_policy_observation(&routing_control, wait).await
                    }
                })
                .collect::<Vec<_>>();

        let observations = join_all(requests).await.into_iter().flatten();
        crate::traffic_policy_runtime::merge_observations(observations)
    }

    async fn local_exit_owner_intent(&self) -> Result<bool, RuntimeControlError> {
        self.configs.node_local_exit_enabled().map_err(|error| {
            RuntimeControlError::Persistence(format!("读取本机 Exit owner intent 失败: {error:#}"))
        })
    }

    async fn publish_local_exit_capability(
        &self,
        capability: LocalExitCapabilitySnapshot,
    ) -> LocalExitCapabilitySnapshot {
        let capability = LocalExitCapabilitySnapshot {
            last_transition_at_unix_ms: unix_time_ms(),
            ..capability
        };
        self.state
            .update(|snapshot| snapshot.local_exit = capability.clone())
            .await;
        capability
    }

    async fn set_local_exit_transition(&self, stage: LocalExitCapabilityStage) {
        self.state
            .update(|snapshot| {
                snapshot.local_exit.stage = stage;
                snapshot.local_exit.healthy = false;
                snapshot.local_exit.problem = None;
                snapshot.local_exit.last_transition_at_unix_ms = unix_time_ms();
            })
            .await;
    }

    async fn set_local_exit_post_request_transition(
        &self,
        stage: LocalExitCapabilityStage,
        owner_exit_enabled: bool,
        statuses: &[ipc::LocalExitRuntimeStatus],
    ) {
        let network_allowed = statuses.iter().any(|status| status.network_allowed);
        let active_clients = statuses.iter().fold(0u32, |total, status| {
            total.saturating_add(status.active_clients)
        });
        let total_clients = statuses.iter().fold(0u64, |total, status| {
            total.saturating_add(status.total_clients)
        });
        self.publish_local_exit_capability(LocalExitCapabilitySnapshot {
            owner_exit_enabled,
            stage,
            healthy: false,
            network_allowed,
            active_clients,
            total_clients,
            problem: None,
            last_transition_at_unix_ms: 0,
        })
        .await;
    }

    async fn request_all_local_exit_capabilities(
        &self,
        enabled: bool,
    ) -> Vec<(
        String,
        Result<ipc::LocalExitRuntimeStatus, RuntimeRoutingRequestError>,
    )> {
        self.request_all_local_exit_capabilities_with_wait(enabled, self.timeouts.local_exit_update)
            .await
    }

    async fn request_all_local_exit_capabilities_with_wait(
        &self,
        enabled: bool,
        wait: Duration,
    ) -> Vec<(
        String,
        Result<ipc::LocalExitRuntimeStatus, RuntimeRoutingRequestError>,
    )> {
        let requests = self
            .sessions
            .iter()
            .map(|(network_name, session)| {
                let network_name = network_name.clone();
                let routing_control = session.routing_control.clone();
                async move {
                    let result = request_runtime_local_exit(&routing_control, enabled, wait).await;
                    (network_name, result)
                }
            })
            .collect::<Vec<_>>();
        join_all(requests).await
    }

    async fn request_all_local_exit_statuses(
        &self,
    ) -> Vec<(
        String,
        Result<ipc::LocalExitRuntimeStatus, RuntimeRoutingRequestError>,
    )> {
        self.request_all_local_exit_statuses_with_wait(self.timeouts.local_exit_update)
            .await
    }

    async fn request_all_local_exit_statuses_with_wait(
        &self,
        wait: Duration,
    ) -> Vec<(
        String,
        Result<ipc::LocalExitRuntimeStatus, RuntimeRoutingRequestError>,
    )> {
        let requests = self
            .sessions
            .iter()
            .map(|(network_name, session)| {
                let network_name = network_name.clone();
                let routing_control = session.routing_control.clone();
                async move {
                    let result = request_runtime_local_exit_status(&routing_control, wait).await;
                    (network_name, result)
                }
            })
            .collect::<Vec<_>>();
        join_all(requests).await
    }

    /// Client authorization happens inside a network runtime after its first
    /// Exit packet. Refresh only the observed counters here; lifecycle and
    /// owner intent remain owned by the command path and must not be inferred
    /// from a periodic observation.
    /// Mirror this node's own recorded actions to every reachable Coordinator.
    ///
    /// The Coordinator can only replay what it observed itself, so member-side
    /// operations (file-share grants, local routing or owner settings changes)
    /// would otherwise never reach the network feed. Only entries whose actor is
    /// this node are published, which stops a member from replaying somebody
    /// else's feed back into the network, and the local display name is attached
    /// here because no other node knows it. Already mirrored entries are tracked
    /// per network by audit id so a refresh round never sends the same action
    /// twice.
    fn spawn_network_activity_refresh(&mut self) {
        if self
            .network_activity_task
            .as_ref()
            .is_some_and(|task| !task.is_finished())
        {
            return;
        }
        let sessions: Vec<(NetworkId, Arc<SignalingClient>)> = self
            .sessions
            .values()
            .filter_map(|session| {
                let signaling = session.signaling.as_ref()?;
                let network_id = session.network_id.as_deref()?;
                Some((NetworkId::parse(network_id).ok()?, Arc::clone(signaling)))
            })
            .collect();
        if sessions.is_empty() {
            return;
        }
        if self
            .network_activity_paused_until_ms
            .load(Ordering::Relaxed)
            > unix_time_ms()
        {
            return;
        }
        let state = self.state.clone();
        let published_activity_ids = Arc::clone(&self.published_activity_ids);
        let network_activity_failures = Arc::clone(&self.network_activity_failures);
        let network_activity_paused_until_ms =
            Arc::clone(&self.network_activity_paused_until_ms);
        self.network_activity_task = Some(tokio::spawn(async move {
            Self::refresh_network_activity_task(
                sessions,
                state,
                published_activity_ids,
                network_activity_failures,
                network_activity_paused_until_ms,
            )
            .await;
        }));
    }

    /// operations (file-share grants, local routing or owner settings changes)
    /// would otherwise never reach the network feed. Only entries whose actor is
    /// this node are published, which stops a member from replaying somebody
    /// else's feed back into the network, and the local display name is attached
    /// here because no other node knows it. Already mirrored entries are tracked
    /// per network by audit id so a refresh round never sends the same action
    /// twice.
    async fn publish_local_network_activity_task(
        state: &NodeStateStore,
        published_activity_ids: &std::sync::Mutex<BTreeMap<NetworkId, BTreeSet<AuditId>>>,
        sessions: &[(NetworkId, Arc<SignalingClient>)],
    ) {
        if sessions.is_empty() {
            return;
        }
        let snapshot = state.snapshot().await;
        let Some(identity) = snapshot.identity.as_ref() else {
            return;
        };
        let local_name = identity.display_name.clone();
        let mut published = published_activity_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (network_id, signaling) in sessions {
            let seen = published.entry(network_id.clone()).or_default();
            let mut batch: Vec<ActivityEntry> = Vec::new();
            let mut batch_ids: Vec<AuditId> = Vec::new();
            for entry in &snapshot.recent_activity {
                if entry.network_id.as_ref() != Some(network_id) {
                    continue;
                }
                if entry.actor.as_str() != identity.node_id.as_str() {
                    continue;
                }
                if seen.contains(&entry.audit_id) {
                    continue;
                }
                let mut entry = entry.clone();
                if entry.actor_display_name.is_none() {
                    entry.actor_display_name = local_name.clone();
                }
                batch_ids.push(entry.audit_id.clone());
                batch.push(entry);
                if batch.len() >= NETWORK_ACTIVITY_PUBLISH_LIMIT {
                    break;
                }
            }
            if batch.is_empty() {
                continue;
            }
            match signaling.publish_network_activity(network_id.clone(), batch) {
                Ok(()) => {
                    for audit_id in batch_ids {
                        seen.insert(audit_id);
                    }
                    while seen.len() > NETWORK_ACTIVITY_PUBLISHED_LEDGER_LIMIT {
                        let Some(oldest) = seen.iter().next().cloned() else {
                            break;
                        };
                        seen.remove(&oldest);
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, %network_id, "上报本机网络活动失败");
                }
            }
        }
    }

    /// Merge the Coordinator-side audit replay of every reachable network into
    /// the canonical activity feed, so the activity view shows what other nodes
    /// did in the network instead of only this node's own operations.
    async fn refresh_network_activity_task(
        sessions: Vec<(NetworkId, Arc<SignalingClient>)>,
        state: NodeStateStore,
        published_activity_ids: Arc<std::sync::Mutex<BTreeMap<NetworkId, BTreeSet<AuditId>>>>,
        network_activity_failures: Arc<std::sync::atomic::AtomicU32>,
        network_activity_paused_until_ms: Arc<AtomicU64>,
    ) {
        if sessions.is_empty() {
            return;
        }
        if network_activity_paused_until_ms.load(Ordering::Relaxed) > unix_time_ms() {
            return;
        }
        // Push first: the local entries still sit in the short activity window,
        // and the replay fetched below would immediately crowd them out.
        Self::publish_local_network_activity_task(
            &state,
            &published_activity_ids,
            &sessions,
        )
        .await;

        let mut entries = Vec::new();
        let mut failures = 0usize;
        for (network_id, signaling) in &sessions {
            let request = signaling.list_network_activity(network_id.clone(), NETWORK_ACTIVITY_LIMIT);
            match timeout(NETWORK_ACTIVITY_TIMEOUT, request).await {
                Ok(Ok(batch)) => entries.extend(batch.into_iter().map(|entry| entry.project_activity())),
                Ok(Err(error)) => {
                    failures += 1;
                    tracing::debug!(%error, network_id = %network_id, "拉取网络活动失败");
                }
                Err(_) => {
                    failures += 1;
                    tracing::debug!(network_id = %network_id, "拉取网络活动超时");
                }
            }
        }

        if !entries.is_empty() {
            state.merge_recent_activity(entries).await;
        }
        if failures == 0 {
            network_activity_failures.store(0, Ordering::Relaxed);
            return;
        }
        if failures < sessions.len() {
            return;
        }
        let streak = network_activity_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if streak < NETWORK_ACTIVITY_FAILURE_THRESHOLD {
            return;
        }
        network_activity_failures.store(0, Ordering::Relaxed);
        network_activity_paused_until_ms
            .store(unix_time_ms() + NETWORK_ACTIVITY_RETRY_AFTER_MS, Ordering::Relaxed);
        tracing::info!(
            diagnostic_id = "network.activity.unsupported",
            "协调者未返回网络活动，已暂停拉取十分钟（升级协调者后自动恢复）"
        );
    }

    async fn refresh_local_exit_client_counts(&self) {
        if self.sessions.is_empty() {
            return;
        }

        let results = self
            .request_all_local_exit_statuses_with_wait(LOCAL_EXIT_STATUS_REFRESH_TIMEOUT)
            .await;
        if let Some((network_name, error)) = results.iter().find_map(|(network_name, result)| {
            result
                .as_ref()
                .err()
                .map(|error| (network_name, describe_routing_request_failure(error)))
        }) {
            tracing::warn!(
                network_name,
                error,
                "刷新本机 Exit 客户端计数失败，保留上一次已确认快照"
            );
            return;
        }

        let active_clients = results.iter().fold(0u32, |total, (_, result)| {
            result
                .as_ref()
                .map_or(total, |status| total.saturating_add(status.active_clients))
        });
        let total_clients = results.iter().fold(0u64, |total, (_, result)| {
            result
                .as_ref()
                .map_or(total, |status| total.saturating_add(status.total_clients))
        });
        self.state
            .update_if_changed(|snapshot| {
                if snapshot.local_exit.owner_exit_enabled {
                    snapshot.local_exit.active_clients = active_clients;
                    snapshot.local_exit.total_clients = total_clients;
                }
            })
            .await;
    }

    async fn wait_for_local_exit_cleanup(
        &self,
        mut results: Vec<(
            String,
            Result<ipc::LocalExitRuntimeStatus, RuntimeRoutingRequestError>,
        )>,
    ) -> Vec<(
        String,
        Result<ipc::LocalExitRuntimeStatus, RuntimeRoutingRequestError>,
    )> {
        let deadline = Instant::now() + LOCAL_EXIT_DRAIN_OBSERVATION_TIMEOUT;
        loop {
            if !local_exit_results_are_draining(&results) || Instant::now() >= deadline {
                return results;
            }
            sleep(LOCAL_EXIT_DRAIN_POLL_INTERVAL).await;
            results = self.request_all_local_exit_statuses().await;
        }
    }

    async fn refresh_local_exit_capability_state(&self) {
        self.refresh_local_exit_capability_state_with_wait(self.timeouts.local_exit_update)
            .await;
    }

    async fn refresh_local_exit_capability_state_with_deadline(&self, deadline: Instant) {
        let wait = deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            return;
        }
        self.refresh_local_exit_capability_state_with_wait(wait)
            .await;
    }

    async fn refresh_local_exit_capability_state_with_wait(&self, wait: Duration) {
        if wait.is_zero() {
            return;
        }
        let owner_exit_enabled = match self.local_exit_owner_intent().await {
            Ok(enabled) => enabled,
            Err(error) => {
                let problem = runtime_control_problem(&error);
                let current = self.state.snapshot().await.local_exit;
                self.publish_local_exit_capability(LocalExitCapabilitySnapshot {
                    owner_exit_enabled: current.owner_exit_enabled,
                    stage: LocalExitCapabilityStage::Failed,
                    problem: Some(problem),
                    ..LocalExitCapabilitySnapshot::default()
                })
                .await;
                return;
            }
        };

        let capabilities = self.state.snapshot().await.exit_node_capabilities;
        let unsupported_problem = owner_exit_enabled
            .then(|| local_exit_unsupported_error(&capabilities))
            .flatten()
            .map(|error| runtime_control_problem(&error));
        let results = self
            .request_all_local_exit_capabilities_with_wait(owner_exit_enabled, wait)
            .await;
        let (statuses, request_problem) = local_exit_request_results(results);
        let problem = unsupported_problem.or(request_problem);
        self.publish_local_exit_capability(local_exit_capability_from_statuses(
            owner_exit_enabled,
            &statuses,
            problem,
        ))
        .await;
    }

    async fn set_local_exit_capability(
        &mut self,
        enabled: bool,
    ) -> Result<LocalExitCapabilitySnapshot, RuntimeControlError> {
        self.reconcile_finished_sessions().await;

        let previous = self.local_exit_owner_intent().await?;
        if enabled {
            let capabilities = self.state.snapshot().await.exit_node_capabilities;
            if let Some(error) = local_exit_unsupported_error(&capabilities) {
                let problem = runtime_control_problem(&error);
                self.publish_local_exit_capability(local_exit_capability_from_statuses(
                    previous,
                    &[],
                    Some(problem),
                ))
                .await;
                return Err(error);
            }
        }

        self.set_local_exit_transition(if enabled {
            LocalExitCapabilityStage::Listening
        } else {
            LocalExitCapabilityStage::Draining
        })
        .await;

        let results = self.request_all_local_exit_capabilities(enabled).await;
        let failed = results.iter().find_map(|(network_name, result)| {
            result
                .as_ref()
                .err()
                .map(|error| local_exit_request_error(network_name, error))
        });

        if let Some(error) = failed {
            let rollback_results = self.request_all_local_exit_capabilities(previous).await;
            let (statuses, rollback_problem) = local_exit_request_results(rollback_results);
            let mut problem = runtime_control_problem(&error);
            if let Some(rollback_problem) = rollback_problem {
                problem.message.push_str(&format!(
                    "；部分网络的 owner intent 回滚未能确认: {}",
                    rollback_problem.message
                ));
                problem.retryable = true;
            }
            self.publish_local_exit_capability(local_exit_capability_from_statuses(
                previous,
                &statuses,
                Some(problem),
            ))
            .await;
            return Err(error);
        }

        let requested_statuses = results
            .iter()
            .filter_map(|(_, result)| result.as_ref().ok().cloned())
            .collect::<Vec<_>>();
        if enabled
            && requested_statuses
                .iter()
                .any(|status| status.network_allowed)
        {
            self.set_local_exit_post_request_transition(
                LocalExitCapabilityStage::HealthChecking,
                enabled,
                &requested_statuses,
            )
            .await;
        } else if !enabled {
            self.set_local_exit_post_request_transition(
                LocalExitCapabilityStage::Cleaning,
                enabled,
                &requested_statuses,
            )
            .await;
        }

        if let Err(error) = self.configs.set_node_local_exit_enabled(enabled) {
            let rollback_results = self.request_all_local_exit_capabilities(previous).await;
            let (statuses, rollback_problem) = local_exit_request_results(rollback_results);
            let persistence_error = RuntimeControlError::Persistence(format!(
                "保存本机 Exit owner intent 失败: {error:#}"
            ));
            let mut problem = runtime_control_problem(&persistence_error);
            if let Some(rollback_problem) = rollback_problem {
                problem.message.push_str(&format!(
                    "；运行时 owner intent 回滚未能确认: {}",
                    rollback_problem.message
                ));
            }
            self.publish_local_exit_capability(local_exit_capability_from_statuses(
                previous,
                &statuses,
                Some(problem),
            ))
            .await;
            return Err(persistence_error);
        }

        let results = if !enabled && local_exit_results_are_draining(&results) {
            self.wait_for_local_exit_cleanup(results).await
        } else {
            results
        };
        let (statuses, cleanup_problem) = local_exit_request_results(results);
        Ok(self
            .publish_local_exit_capability(local_exit_capability_from_statuses(
                enabled,
                &statuses,
                cleanup_problem,
            ))
            .await)
    }

    async fn live_tun_names(&mut self) -> Result<BTreeMap<String, String>, RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        let names = self
            .sessions
            .iter()
            .map(|(network_name, session)| (network_name.clone(), session.tun_name.clone()))
            .collect();
        self.sync_live_tun_names();
        Ok(names)
    }

    fn sync_live_tun_names(&self) {
        if let Ok(mut guard) = self.live_tun_names.write() {
            guard.clear();
            guard.extend(
                self.sessions
                    .iter()
                    .map(|(network_name, session)| {
                        (network_name.clone(), session.tun_name.clone())
                    }),
            );
        }
    }

    async fn execute_join_request_command(
        &mut self,
        command: JoinRequestRuntimeCommand,
    ) -> Result<JoinRequestExecutionResult, RuntimeControlError> {
        match command {
            JoinRequestRuntimeCommand::Submit {
                request,
                coordinator_url,
            } => {
                let network_id = request.network_id.clone();
                let (signaling, ephemeral) = self
                    .join_request_signaling(&network_id, coordinator_url.as_deref(), true)
                    .await?;
                let result = signaling.submit_join_request(*request).await;
                self.close_ephemeral_join_request_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(JoinRequestExecutionResult::Status)
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::List {
                network_id,
                coordinator_url,
            } => {
                let (signaling, ephemeral) = self
                    .join_request_signaling(&network_id, coordinator_url.as_deref(), true)
                    .await?;
                let result = signaling.list_join_requests(network_id).await;
                self.close_ephemeral_join_request_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(JoinRequestExecutionResult::List)
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::ListMembers {
                network_id,
                coordinator_url,
            } => {
                let (signaling, ephemeral) = self
                    .join_request_signaling(&network_id, coordinator_url.as_deref(), true)
                    .await?;
                let result = signaling.list_network_members(network_id).await;
                self.close_ephemeral_join_request_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(JoinRequestExecutionResult::Members)
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::NetworkGroups {
                network_id,
                actor,
                coordinator_url,
                operation,
            } => {
                let (signaling, ephemeral) = self
                    .join_request_signaling(&network_id, coordinator_url.as_deref(), true)
                    .await?;
                if signaling.registered_node_id().as_str() != actor {
                    self.close_ephemeral_join_request_signaling(&signaling, ephemeral)
                        .await;
                    return Ok(JoinRequestExecutionResult::Groups(
                        NetworkGroupReply::Rejected(
                            fuckipv6_common::domain::NetworkGroupError::Forbidden,
                        ),
                    ));
                }
                let result = signaling.network_groups(network_id, operation).await;
                self.close_ephemeral_join_request_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(JoinRequestExecutionResult::Groups)
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::AdminGetAllocation { network_name } => {
                let (network_id, signaling, ephemeral) =
                    self.coordinator_candidate_signaling(&network_name).await?;
                let result = signaling.admin_get_allocation(network_id).await;
                self.close_ephemeral_coordinator_candidate_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(|allocation| {
                        JoinRequestExecutionResult::AdminAllocation(
                            NodeNetworkAllocationSnapshot {
                                network_name,
                                allocation: NodeNetworkAllocation::from_network_allocation(
                                    allocation,
                                ),
                                config_saved: false,
                            },
                        )
                    })
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::AdminUpdateAllocation {
                network_name,
                allocation,
            } => {
                let (network_id, signaling, ephemeral) =
                    self.coordinator_candidate_signaling(&network_name).await?;
                let result = signaling
                    .admin_update_allocation(network_id, allocation.to_network_allocation())
                    .await;
                self.close_ephemeral_coordinator_candidate_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(|allocation| {
                        JoinRequestExecutionResult::AdminAllocation(
                            NodeNetworkAllocationSnapshot {
                                network_name,
                                allocation: NodeNetworkAllocation::from_network_allocation(
                                    allocation,
                                ),
                                config_saved: true,
                            },
                        )
                    })
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::AdminGetBlacklist { network_name } => {
                let (network_id, signaling, ephemeral) =
                    self.coordinator_candidate_signaling(&network_name).await?;
                let result = signaling.admin_get_blacklist(network_id).await;
                self.close_ephemeral_coordinator_candidate_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(|(clients, changed)| {
                        JoinRequestExecutionResult::AdminBlacklist(NodeBlacklistSnapshot {
                            network_name,
                            clients,
                            changed,
                        })
                    })
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::AdminBanClient {
                network_name,
                client_id,
            } => {
                let (network_id, signaling, ephemeral) =
                    self.coordinator_candidate_signaling(&network_name).await?;
                let result = signaling.admin_ban_client(network_id, client_id).await;
                self.close_ephemeral_coordinator_candidate_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(|(clients, changed)| {
                        JoinRequestExecutionResult::AdminBlacklist(NodeBlacklistSnapshot {
                            network_name,
                            clients,
                            changed,
                        })
                    })
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::AdminUnbanClient {
                network_name,
                client_id,
            } => {
                let (network_id, signaling, ephemeral) =
                    self.coordinator_candidate_signaling(&network_name).await?;
                let result = signaling.admin_unban_client(network_id, client_id).await;
                self.close_ephemeral_coordinator_candidate_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(|(clients, changed)| {
                        JoinRequestExecutionResult::AdminBlacklist(NodeBlacklistSnapshot {
                            network_name,
                            clients,
                            changed,
                        })
                    })
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::PreviewRemoval {
                request,
                coordinator_url,
            } => {
                let network_id = request.network_id.clone();
                let (signaling, ephemeral) = self
                    .join_request_signaling(&network_id, coordinator_url.as_deref(), true)
                    .await?;
                let result = signaling.preview_member_removal(request).await;
                self.close_ephemeral_join_request_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(JoinRequestExecutionResult::RemovalPreview)
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::LifecycleChange {
                request,
                coordinator_url,
            } => {
                let network_id = request.network_id.clone();
                let (signaling, ephemeral) = self
                    .join_request_signaling(&network_id, coordinator_url.as_deref(), true)
                    .await?;
                let result = signaling.change_member_lifecycle(request).await;
                self.close_ephemeral_join_request_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(JoinRequestExecutionResult::LifecycleChanged)
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::LifecycleBatch {
                command,
                coordinator_url,
                deadline,
            } => {
                if Instant::now() >= deadline {
                    return Err(RuntimeControlError::Timeout(
                        "成员治理批量请求排队超时".into(),
                    ));
                }
                let (signaling, ephemeral) = self
                    .join_request_signaling(&command.network_id, coordinator_url.as_deref(), true)
                    .await?;
                let result = execute_member_lifecycle_batch(&signaling, command, deadline).await;
                self.close_ephemeral_join_request_signaling(&signaling, ephemeral)
                    .await;
                result.map(JoinRequestExecutionResult::LifecycleBatch)
            }
            JoinRequestRuntimeCommand::Review {
                network_id,
                reviews,
            } => {
                let (signaling, ephemeral) = self
                    .join_request_signaling(&network_id, None, false)
                    .await?;
                debug_assert!(!ephemeral);
                signaling
                    .review_join_requests(network_id, reviews)
                    .await
                    .map(JoinRequestExecutionResult::Review)
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::Withdraw {
                network_id,
                request_id,
                coordinator_url,
            } => {
                let (signaling, ephemeral) = self
                    .join_request_signaling(&network_id, coordinator_url.as_deref(), true)
                    .await?;
                let result = signaling
                    .withdraw_join_request(network_id, request_id)
                    .await;
                self.close_ephemeral_join_request_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(JoinRequestExecutionResult::Status)
                    .map_err(map_join_request_error)
            }
            JoinRequestRuntimeCommand::Resubmit {
                network_id,
                request_id,
                expected_revision,
                reason,
                coordinator_url,
            } => {
                let (signaling, ephemeral) = self
                    .join_request_signaling(&network_id, coordinator_url.as_deref(), true)
                    .await?;
                let result = signaling
                    .resubmit_join_request(network_id, request_id, expected_revision, reason)
                    .await;
                self.close_ephemeral_join_request_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(JoinRequestExecutionResult::Status)
                    .map_err(map_join_request_error)
            }
        }
    }

    async fn execute_invitation_command(
        &mut self,
        command: InvitationRuntimeCommand,
    ) -> Result<InvitationExecutionResult, RuntimeControlError> {
        match command {
            InvitationRuntimeCommand::Create(request) => {
                let network_id = request.network_id.clone();
                let (signaling, ephemeral) = self.invitation_signaling(&network_id, None).await?;
                let result = signaling.create_invitation(request).await;
                self.close_ephemeral_invitation_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(InvitationExecutionResult::Created)
                    .map_err(map_invitation_error)
            }
            InvitationRuntimeCommand::List { network_id } => {
                let (signaling, ephemeral) = self.invitation_signaling(&network_id, None).await?;
                let result = signaling.list_invitations(network_id).await;
                self.close_ephemeral_invitation_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(InvitationExecutionResult::List)
                    .map_err(map_invitation_error)
            }
            InvitationRuntimeCommand::Status {
                network_id,
                invitation_id,
            } => {
                let (signaling, ephemeral) = self.invitation_signaling(&network_id, None).await?;
                let result = signaling
                    .get_invitation_status(network_id, invitation_id)
                    .await;
                self.close_ephemeral_invitation_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(InvitationExecutionResult::Status)
                    .map_err(map_invitation_error)
            }
            InvitationRuntimeCommand::Revoke {
                network_id,
                invitation_id,
                expected_revision,
            } => {
                let (signaling, ephemeral) = self.invitation_signaling(&network_id, None).await?;
                let result = signaling
                    .revoke_invitation(network_id, invitation_id, expected_revision)
                    .await;
                self.close_ephemeral_invitation_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(InvitationExecutionResult::Revoked)
                    .map_err(map_invitation_error)
            }
            InvitationRuntimeCommand::Preview {
                network_id,
                coordinator_url,
                code,
            } => {
                let (signaling, ephemeral) = self
                    .invitation_signaling(&network_id, Some(&coordinator_url))
                    .await?;
                let result = signaling.preview_invitation(network_id, code).await;
                self.close_ephemeral_invitation_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(InvitationExecutionResult::Preview)
                    .map_err(map_invitation_error)
            }
            InvitationRuntimeCommand::Redeem {
                coordinator_url,
                request,
            } => {
                let network_id = request.network_id.clone();
                let (signaling, ephemeral) = self
                    .invitation_signaling(&network_id, Some(&coordinator_url))
                    .await?;
                let result = signaling.redeem_invitation(request).await;
                self.close_ephemeral_invitation_signaling(&signaling, ephemeral)
                    .await;
                result
                    .map(InvitationExecutionResult::Redeemed)
                    .map_err(map_invitation_error)
            }
        }
    }

    async fn execute_coordinator_candidate_command(
        &mut self,
        command: CoordinatorCandidateRuntimeCommand,
    ) -> Result<CoordinatorCandidateStatus, RuntimeControlError> {
        match command {
            CoordinatorCandidateRuntimeCommand::Status { network_name } => {
                let (network_id, signaling, ephemeral) =
                    self.coordinator_candidate_signaling(&network_name).await?;
                let result = signaling
                    .coordinator_candidate_status(network_id)
                    .await
                    .map_err(map_coordinator_candidate_error);
                self.close_ephemeral_coordinator_candidate_signaling(&signaling, ephemeral)
                    .await;
                result
            }
            CoordinatorCandidateRuntimeCommand::UpdateConfig(command) => {
                let NodeUpdateCoordinatorCandidatesCommand {
                    network_name,
                    expected_revision,
                    candidates,
                    effective_from_unix_ms,
                    expires_at_unix_ms,
                    credential,
                } = command;
                let (network_id, signaling, ephemeral) =
                    self.coordinator_candidate_signaling(&network_name).await?;
                let identity = self.configs.load_node_identity().map_err(|error| {
                    coordinator_candidate_unavailable(format!(
                        "加载 Coordinator 候选配置签名身份失败: {error:#}"
                    ))
                });
                let result = match identity {
                    Ok(identity) => {
                        let revision = expected_revision.checked_add(1).ok_or_else(|| {
                            coordinator_candidate_invalid(
                                "Coordinator 候选配置 revision 溢出".to_owned(),
                            )
                        });
                        match revision {
                            Ok(revision) => {
                                let effective_from_unix_ms =
                                    effective_from_unix_ms.unwrap_or_else(unix_time_ms);
                                match CoordinatorCandidateConfig::signed(
                                    network_id.clone(),
                                    revision,
                                    candidates,
                                    effective_from_unix_ms,
                                    expires_at_unix_ms,
                                    &identity,
                                ) {
                                    Ok(config) => match credential {
                                        Some(credential) if credential.network_id != network_id => {
                                            Err(coordinator_candidate_invalid(
                                                "Coordinator 治理写入凭据属于其他网络".to_owned(),
                                            ))
                                        }
                                        Some(credential) => signaling
                                            .update_coordinator_candidates_authorized(
                                                config,
                                                expected_revision,
                                                credential,
                                            )
                                            .await
                                            .map_err(map_coordinator_candidate_error),
                                        None => signaling
                                            .update_coordinator_candidates(
                                                config,
                                                expected_revision,
                                            )
                                            .await
                                            .map_err(map_coordinator_candidate_error),
                                    },
                                    Err(error) => Err(coordinator_candidate_invalid(format!(
                                        "构造 Coordinator 候选配置失败: {error}"
                                    ))),
                                }
                            }
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => Err(error),
                };
                self.close_ephemeral_coordinator_candidate_signaling(&signaling, ephemeral)
                    .await;
                result
            }
            CoordinatorCandidateRuntimeCommand::InstallTerm { network_name, term } => {
                let (network_id, signaling, ephemeral) =
                    self.coordinator_candidate_signaling(&network_name).await?;
                let result = if term.network_id != network_id {
                    Err(coordinator_candidate_invalid(
                        "Coordinator 任期属于其他网络".to_owned(),
                    ))
                } else {
                    signaling
                        .install_coordinator_term(term)
                        .await
                        .map_err(map_coordinator_candidate_error)
                };
                self.close_ephemeral_coordinator_candidate_signaling(&signaling, ephemeral)
                    .await;
                result
            }
            CoordinatorCandidateRuntimeCommand::RenewTermLease {
                network_name,
                credential,
                new_expires_at_unix_ms,
            } => {
                let (network_id, signaling, ephemeral) =
                    self.coordinator_candidate_signaling(&network_name).await?;
                let result = if credential.network_id != network_id {
                    Err(coordinator_candidate_invalid(
                        "Coordinator 租约凭据属于其他网络".to_owned(),
                    ))
                } else {
                    signaling
                        .renew_coordinator_term_lease(credential, new_expires_at_unix_ms)
                        .await
                        .map_err(map_coordinator_candidate_error)
                };
                self.close_ephemeral_coordinator_candidate_signaling(&signaling, ephemeral)
                    .await;
                result
            }
            CoordinatorCandidateRuntimeCommand::PublishDeclaration(command) => {
                let network_name = command.network_name.clone();
                let (network_id, signaling, ephemeral) =
                    self.coordinator_candidate_signaling(&network_name).await?;
                let identity = self.configs.load_node_identity().map_err(|error| {
                    coordinator_candidate_unavailable(format!(
                        "加载 Coordinator 候选声明签名身份失败: {error:#}"
                    ))
                });
                let result = match identity {
                    Ok(identity) => {
                        match signaling
                            .coordinator_candidate_status(network_id.clone())
                            .await
                            .map_err(map_coordinator_candidate_error)
                        {
                            Ok(status) => match status.config {
                                None => Err(coordinator_candidate_unavailable(
                                    "Coordinator 候选配置尚未生效，无法发布声明",
                                )),
                                Some(config) => {
                                    let observed_at_unix_ms = unix_time_ms();
                                    let expires_at_unix_ms = observed_at_unix_ms
                                        .checked_add(command.validity_ms)
                                        .ok_or_else(|| {
                                            coordinator_candidate_invalid(
                                                "Coordinator 候选声明有效期溢出".to_owned(),
                                            )
                                        });
                                    match expires_at_unix_ms {
                                        Ok(expires_at_unix_ms) => {
                                            match CoordinatorCandidateDeclaration::signed(
                                                network_id,
                                                config.revision,
                                                command.public_reachability,
                                                command.resources,
                                                command.willingness,
                                                observed_at_unix_ms,
                                                expires_at_unix_ms,
                                                &identity,
                                            ) {
                                                Ok(declaration) => signaling
                                                    .publish_coordinator_candidate_declaration(
                                                        declaration,
                                                    )
                                                    .await
                                                    .map_err(map_coordinator_candidate_error),
                                                Err(error) => {
                                                    Err(coordinator_candidate_invalid(format!(
                                                        "构造 Coordinator 候选声明失败: {error}"
                                                    )))
                                                }
                                            }
                                        }
                                        Err(error) => Err(error),
                                    }
                                }
                            },
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => Err(error),
                };
                self.close_ephemeral_coordinator_candidate_signaling(&signaling, ephemeral)
                    .await;
                result
            }
        }
    }

    async fn execute_admin_recovery_command(
        &mut self,
        command: AdminRecoveryRuntimeCommand,
    ) -> Result<AdminRecoveryExecutionResult, RuntimeControlError> {
        match command {
            AdminRecoveryRuntimeCommand::Submit(command) => {
                let NodeSubmitAdminRecoveryCommand {
                    network_name,
                    request,
                } = command;
                let (network_id, signaling) = self.admin_recovery_signaling(&network_name).await?;
                if request.proposal.network_id != network_id {
                    return Err(admin_recovery_invalid(
                        "管理员恢复请求属于其他网络，拒绝提交",
                    ));
                }
                signaling
                    .submit_admin_recovery(request)
                    .await
                    .map(AdminRecoveryExecutionResult::Status)
                    .map_err(map_admin_recovery_error)
            }
            AdminRecoveryRuntimeCommand::Status(command) => {
                let NodeAdminRecoveryStatusCommand {
                    network_name,
                    request_id,
                } = command;
                let (network_id, signaling) = self.admin_recovery_signaling(&network_name).await?;
                signaling
                    .get_admin_recovery_status(network_id, request_id)
                    .await
                    .map(AdminRecoveryExecutionResult::Status)
                    .map_err(map_admin_recovery_error)
            }
            AdminRecoveryRuntimeCommand::List(command) => {
                let (network_id, signaling) =
                    self.admin_recovery_signaling(&command.network_name).await?;
                signaling
                    .list_admin_recoveries(network_id)
                    .await
                    .map(AdminRecoveryExecutionResult::List)
                    .map_err(map_admin_recovery_error)
            }
            AdminRecoveryRuntimeCommand::Revoke(command) => {
                let NodeRevokeAdminRecoveryCommand {
                    network_name,
                    request_id,
                    reason,
                } = command;
                let (network_id, signaling) = self.admin_recovery_signaling(&network_name).await?;
                signaling
                    .revoke_admin_recovery(network_id, request_id, reason)
                    .await
                    .map(AdminRecoveryExecutionResult::Status)
                    .map_err(map_admin_recovery_error)
            }
            AdminRecoveryRuntimeCommand::Execute(command) => {
                let NodeExecuteAdminRecoveryCommand {
                    network_name,
                    request_id,
                } = command;
                let (network_id, signaling) = self.admin_recovery_signaling(&network_name).await?;
                signaling
                    .execute_admin_recovery(network_id, request_id)
                    .await
                    .map(AdminRecoveryExecutionResult::Status)
                    .map_err(map_admin_recovery_error)
            }
        }
    }

    /// Break-glass recovery is deliberately bound to an already authenticated
    /// live data-plane connection. Falling back to a fresh unqualified
    /// connection would weaken the transport identity and could make an Ack
    /// loss indistinguishable from an unauthenticated execution attempt.
    async fn admin_recovery_signaling(
        &mut self,
        network_name: &str,
    ) -> Result<(NetworkId, Arc<SignalingClient>), RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        let network = self
            .configs
            .list_networks()
            .map_err(|error| {
                RuntimeControlError::Persistence(format!("加载管理员恢复网络配置失败: {error:#}"))
            })?
            .into_iter()
            .find(|network| network.name == network_name)
            .ok_or_else(|| {
                RuntimeControlError::NotFound(format!("网络 [{network_name}] 不存在"))
            })?;
        let network_id = network
            .network_id
            .as_deref()
            .ok_or_else(|| {
                admin_recovery_unavailable(format!(
                    "网络 [{network_name}] 缺少稳定网络 ID，拒绝管理员恢复"
                ))
            })
            .and_then(|network_id| {
                NetworkId::parse(network_id.to_owned()).map_err(|error| {
                    admin_recovery_invalid(format!(
                        "网络 [{network_name}] 的稳定网络 ID 无效: {error:#}"
                    ))
                })
            })?;
        let session = self.sessions.get(network_name).ok_or_else(|| {
            admin_recovery_unavailable(format!(
                "网络 [{network_name}] 没有活动的数据面运行会话，管理员恢复必须使用已认证连接"
            ))
        })?;
        if session.network_id.as_deref() != Some(network_id.as_str()) {
            return Err(admin_recovery_unavailable(format!(
                "网络 [{network_name}] 的活动运行会话尚未绑定权威网络 ID"
            )));
        }
        let signaling = session.signaling.clone().ok_or_else(|| {
            admin_recovery_unavailable(format!(
                "网络 [{network_name}] 的活动运行会话没有已认证的 Coordinator 信令连接"
            ))
        })?;
        Ok((network_id, signaling))
    }

    fn record_coordinator_control_failure(&mut self, network_name: &str, reason: String) {
        let Some(session) = self.sessions.get_mut(network_name) else {
            return;
        };
        session.coordinator_emergency = None;
        let (unavailable_for, consecutive_failures, interruptions) = session
            .coordinator_continuity
            .record_failure(Instant::now(), reason.clone());
        tracing::warn!(
            network = %network_name,
            reason = %reason,
            unavailable_ms = unavailable_for.as_millis() as u64,
            consecutive_failures,
            interruptions,
            "Coordinator 控制面暂不可用，数据面保持现有会话"
        );
    }

    fn record_coordinator_control_recovered(&mut self, network_name: &str) {
        let Some(session) = self.sessions.get_mut(network_name) else {
            return;
        };
        if let Some((recovery_time, recoveries, interruptions)) = session
            .coordinator_continuity
            .record_success(Instant::now())
        {
            tracing::info!(
                network = %network_name,
                recovery_ms = recovery_time.as_millis() as u64,
                recoveries,
                interruptions,
                "Coordinator 控制面已恢复，数据面会话未重建"
            );
        }
    }

    /// Poll only live data-plane registrations. Candidate events are hints;
    /// every round fetches authoritative status before signing a proposal or
    /// vote. A missed acknowledgement is therefore repaired by the next poll
    /// instead of being inferred from a replayed event.
    async fn refresh_coordinator_takeover(&mut self) -> CoordinatorTakeoverRefreshOutcome {
        if self
            .sessions
            .values()
            .any(|session| session.handle.is_finished())
        {
            self.reconcile_finished_sessions().await;
        }
        let sessions = self
            .sessions
            .iter()
            .filter_map(|(network_name, session)| {
                session.signaling.clone().map(|signaling| {
                    (
                        network_name.clone(),
                        signaling,
                        session.network_id.clone(),
                        session
                            .coordinator_recovery
                            .as_ref()
                            .map(|recovery| recovery.authoritative_audit_sequence)
                            .unwrap_or(0),
                    )
                })
            })
            .collect::<Vec<_>>();
        if sessions.is_empty() {
            return CoordinatorTakeoverRefreshOutcome::Idle;
        }
        let identity = match self.configs.load_node_identity() {
            Ok(identity) => identity,
            Err(error) => {
                tracing::debug!(%error, "Coordinator 接管轮次无法加载本机身份");
                return CoordinatorTakeoverRefreshOutcome::Failed;
            }
        };
        let local_node = NodeId::from_public_key(&identity.public_key());
        let mut saw_authority = false;
        let mut saw_failure = false;

        for (network_name, signaling, network_id, recovery_cursor) in sessions {
            let Some(network_id) = network_id.as_deref() else {
                tracing::warn!(network = %network_name, "Coordinator 接管轮次缺少网络 ID");
                saw_failure = true;
                continue;
            };
            let network_id = match NetworkId::parse(network_id.to_owned()) {
                Ok(network_id) => network_id,
                Err(error) => {
                    tracing::warn!(
                        network = %network_name,
                        %error,
                        "Coordinator 接管轮次跳过无效网络 ID"
                    );
                    saw_failure = true;
                    continue;
                }
            };
            let status = match signaling
                .coordinator_candidate_status(network_id.clone())
                .await
            {
                Ok(status) => status,
                Err(error) => {
                    self.record_coordinator_control_failure(
                        &network_name,
                        format!("无法刷新权威候选状态: {error}"),
                    );
                    saw_failure = true;
                    continue;
                }
            };
            let recovery = match signaling
                .recover_coordinator(CoordinatorRecoveryReport::from_status(
                    &status,
                    recovery_cursor,
                ))
                .await
            {
                Ok(recovery) => recovery,
                Err(error) => {
                    self.record_coordinator_control_failure(
                        &network_name,
                        format!("无法验证恢复快照，治理保持只读: {error}"),
                    );
                    saw_failure = true;
                    continue;
                }
            };
            if recovery.recovery.governance_writable
                || !recovery.recovery.health_checks_allowed
                || !recovery.recovery.data_plane_allowed
            {
                self.record_coordinator_control_failure(
                    &network_name,
                    format!(
                        "恢复响应包含不安全的能力声明: stage={:?}, governance_writable={}, health_checks_allowed={}, data_plane_allowed={}",
                        recovery.recovery.stage,
                        recovery.recovery.governance_writable,
                        recovery.recovery.health_checks_allowed,
                        recovery.recovery.data_plane_allowed,
                    ),
                );
                saw_failure = true;
                continue;
            }
            let status = recovery.status;
            saw_authority = true;
            let now_unix_ms = unix_time_ms();
            let emergency = match active_local_emergency(&status, &local_node, now_unix_ms) {
                Ok(emergency) => emergency,
                Err(error) => {
                    self.record_coordinator_control_failure(
                        &network_name,
                        format!("拒绝不可信的紧急租约: {error}"),
                    );
                    saw_failure = true;
                    continue;
                }
            };
            if let Some(session) = self.sessions.get_mut(&network_name) {
                session.coordinator_recovery = Some(recovery.recovery.clone());
                session.coordinator_emergency = emergency;
            }
            let decision = match decide_coordinator_takeover(&status, &identity, now_unix_ms) {
                Ok(decision) => decision,
                Err(error) => {
                    self.record_coordinator_control_failure(
                        &network_name,
                        format!("拒绝不可信的候选状态: {error}"),
                    );
                    saw_failure = true;
                    continue;
                }
            };
            self.record_coordinator_control_recovered(&network_name);
            let (action, result) = match decision {
                CoordinatorTakeoverDecision::Wait => continue,
                CoordinatorTakeoverDecision::Propose(proposal) => (
                    "propose",
                    signaling.propose_coordinator_election(proposal).await,
                ),
                CoordinatorTakeoverDecision::Vote { proposal_id, vote } => (
                    "vote",
                    signaling.vote_coordinator_election(proposal_id, vote).await,
                ),
                CoordinatorTakeoverDecision::Timeout {
                    network_id,
                    proposal_id,
                } => (
                    "timeout",
                    signaling
                        .timeout_coordinator_election(network_id, proposal_id)
                        .await,
                ),
                CoordinatorTakeoverDecision::IssueEmergency { network_id } => (
                    "issue_emergency",
                    signaling
                        .issue_emergency_leader(network_id)
                        .await
                        .map(|response| response.status),
                ),
                CoordinatorTakeoverDecision::RenewEmergency {
                    network_id,
                    credential,
                } => (
                    "renew_emergency",
                    signaling
                        .renew_emergency_leader(network_id, credential)
                        .await
                        .map(|response| response.status),
                ),
            };
            match result {
                Ok(status) => {
                    let emergency =
                        match active_local_emergency(&status, &local_node, unix_time_ms()) {
                            Ok(emergency) => emergency,
                            Err(error) => {
                                if let Some(session) = self.sessions.get_mut(&network_name) {
                                    session.coordinator_emergency = None;
                                }
                                tracing::debug!(
                                    network = %network_name,
                                    action,
                                    %error,
                                    "Coordinator 接管响应包含不可信的紧急租约"
                                );
                                saw_failure = true;
                                continue;
                            }
                        };
                    if let Some(session) = self.sessions.get_mut(&network_name) {
                        session.coordinator_emergency = emergency;
                    }
                    tracing::debug!(
                        network = %network_name,
                        action,
                        leader = ?status.current_leader,
                        term = ?status.latest_term.as_ref().map(|term| term.term),
                        election_stage = ?status.latest_election.as_ref().map(|election| election.stage),
                        "Coordinator 接管轮次已刷新权威状态"
                    );
                }
                Err(error) => {
                    if matches!(action, "issue_emergency" | "renew_emergency") {
                        if let Some(session) = self.sessions.get_mut(&network_name) {
                            session.coordinator_emergency = None;
                        }
                    }
                    tracing::debug!(
                        network = %network_name,
                        action,
                        %error,
                        "Coordinator 接管动作失败，将在下一轮重新读取权威状态"
                    );
                    saw_failure = true;
                }
            }
        }
        if saw_failure {
            CoordinatorTakeoverRefreshOutcome::Failed
        } else if saw_authority {
            CoordinatorTakeoverRefreshOutcome::Healthy
        } else {
            CoordinatorTakeoverRefreshOutcome::Failed
        }
    }

    /// Candidate administration always targets the authoritative Coordinator.
    /// Prefer the live data-plane registration, otherwise use the configured
    /// endpoint for one short-lived command and close it immediately.
    async fn coordinator_candidate_signaling(
        &mut self,
        network_name: &str,
    ) -> Result<(NetworkId, Arc<SignalingClient>, bool), RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        let network = self
            .configs
            .list_networks()
            .map_err(|error| {
                RuntimeControlError::Persistence(format!(
                    "加载 Coordinator 候选网络配置失败: {error:#}"
                ))
            })?
            .into_iter()
            .find(|network| network.name == network_name)
            .ok_or_else(|| {
                RuntimeControlError::NotFound(format!("网络 [{network_name}] 不存在"))
            })?;
        let network_id_text = network.network_id.as_deref().ok_or_else(|| {
            coordinator_candidate_unavailable(format!(
                "网络 [{network_name}] 缺少稳定网络 ID，拒绝访问 Coordinator"
            ))
        })?;
        let network_id = NetworkId::parse(network_id_text.to_owned()).map_err(|error| {
            coordinator_candidate_invalid(format!(
                "网络 [{network_name}] 的稳定网络 ID 无效: {error:#}"
            ))
        })?;
        if let Some(signaling) = self
            .sessions
            .values()
            .find(|session| session.network_id.as_deref() == Some(network_id.as_str()))
            .and_then(|session| session.signaling.clone())
        {
            return Ok((network_id, signaling, false));
        }
        let coordinator_url = network.coordinator_url.trim();
        if coordinator_url.is_empty() {
            return Err(coordinator_candidate_unavailable(format!(
                "网络 [{network_name}] 没有可用的 Coordinator 信令端点"
            )));
        }
        let identity = self.configs.load_node_identity().map_err(|error| {
            coordinator_candidate_unavailable(format!(
                "加载 Coordinator 候选控制连接所需节点身份失败: {error:#}"
            ))
        })?;
        let signaling = SignalingClient::connect(coordinator_url, identity, 0, NatType::Unknown)
            .await
            .map_err(|error| {
                coordinator_candidate_unavailable(format!(
                    "建立 Coordinator 候选控制连接失败: {error:#}"
                ))
            })?;
        Ok((network_id, Arc::new(signaling), true))
    }

    async fn close_ephemeral_coordinator_candidate_signaling(
        &self,
        signaling: &Arc<SignalingClient>,
        ephemeral: bool,
    ) {
        if ephemeral {
            if let Err(error) = signaling.close().await {
                tracing::warn!(%error, "关闭一次性 Coordinator 候选控制连接失败");
            }
        }
    }

    /// Invitation management prefers the live authoritative signaling session.
    /// Applicants previewing/redeeming before joining use the endpoint carried
    /// by their command. Owner operations may fall back to the endpoint bound in
    /// local network configuration without changing that binding.
    async fn invitation_signaling(
        &mut self,
        network_id: &NetworkId,
        coordinator_url: Option<&str>,
    ) -> Result<(Arc<SignalingClient>, bool), RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        if let Some(signaling) = self
            .sessions
            .values()
            .find(|session| session.network_id.as_deref() == Some(network_id.as_str()))
            .and_then(|session| session.signaling.clone())
        {
            return Ok((signaling, false));
        }

        let coordinator_url = coordinator_url
            .filter(|url| !url.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| {
                self.configs
                    .list_networks()
                    .ok()
                    .and_then(|networks| {
                        networks.into_iter().find(|network| {
                            network.network_id.as_deref() == Some(network_id.as_str())
                        })
                    })
                    .map(|network| network.coordinator_url)
                    .filter(|url| !url.trim().is_empty())
            });
        let Some(coordinator_url) = coordinator_url else {
            return Err(invitation_unavailable(
                "目标网络当前未运行，且没有可用的 Websocket 邀请端点",
            ));
        };
        let identity = self.configs.load_node_identity().map_err(|error| {
            invitation_unavailable(format!("加载邀请控制连接所需节点身份失败: {error:#}"))
        })?;
        let signaling = SignalingClient::connect(&coordinator_url, identity, 0, NatType::Unknown)
            .await
            .map_err(|error| invitation_unavailable(format!("建立邀请控制连接失败: {error:#}")))?;
        Ok((Arc::new(signaling), true))
    }

    async fn close_ephemeral_invitation_signaling(
        &self,
        signaling: &Arc<SignalingClient>,
        ephemeral: bool,
    ) {
        if ephemeral {
            if let Err(error) = signaling.close().await {
                tracing::warn!(%error, "关闭一次性邀请控制连接失败");
            }
        }
    }

    /// Review operations must use the established data-plane registration.
    /// Applicant-only operations may open one short-lived signaling connection
    /// when the target network has not been joined yet. Reusing the active
    /// session is mandatory when present so the Coordinator never sees two
    /// registrations for the same node on the same network.
    async fn join_request_signaling(
        &mut self,
        network_id: &NetworkId,
        coordinator_url: Option<&str>,
        allow_ephemeral: bool,
    ) -> Result<(Arc<SignalingClient>, bool), RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        if let Some(signaling) = self
            .sessions
            .values()
            .find(|session| session.network_id.as_deref() == Some(network_id.as_str()))
            .and_then(|session| session.signaling.clone())
        {
            return Ok((signaling, false));
        }
        if !allow_ephemeral {
            return Err(join_request_unavailable(
                "审批操作需要目标网络使用中的权威数据面连接",
            ));
        }
        let Some(coordinator_url) = coordinator_url.filter(|url| !url.trim().is_empty()) else {
            return Err(join_request_unavailable(
                "目标网络当前未运行，且没有可用的签名协调端点",
            ));
        };
        let identity = self.configs.load_node_identity().map_err(|error| {
            join_request_unavailable(format!("加载审批连接所需节点身份失败: {error:#}"))
        })?;
        let signaling = SignalingClient::connect(coordinator_url, identity, 0, NatType::Unknown)
            .await
            .map_err(|error| {
                join_request_unavailable(format!("建立审批控制连接失败: {error:#}"))
            })?;
        Ok((Arc::new(signaling), true))
    }

    async fn close_ephemeral_join_request_signaling(
        &self,
        signaling: &Arc<SignalingClient>,
        ephemeral: bool,
    ) {
        if ephemeral {
            if let Err(error) = signaling.close().await {
                tracing::warn!(%error, "关闭一次性审批控制连接失败");
            }
        }
    }

    async fn start_node(&mut self) -> Result<StartSummary, RuntimeControlError> {
        self.start_node_until(Instant::now() + self.timeouts.start)
            .await
    }

    async fn fail_lifecycle(&self, error: RuntimeControlError) -> RuntimeControlError {
        let lifecycle = self.lifecycle.failed().await;
        self.state.set_lifecycle(lifecycle).await;
        error
    }

    async fn start_node_until(
        &mut self,
        deadline: Instant,
    ) -> Result<StartSummary, RuntimeControlError> {
        let networks = self.configs.list_networks().map_err(|error| {
            RuntimeControlError::Persistence(format!("加载持久化网络列表失败: {error:#}"))
        })?;
        let configured = networks.len();
        self.state
            .update(|snapshot| {
                snapshot.permissions = runtime_metadata::trusted_control_plane_permissions();
                snapshot.configuration.networks.clear();
            })
            .await;
        let lifecycle = self.lifecycle.begin_start(configured, Vec::new()).await;
        self.state.set_lifecycle(lifecycle).await;

        // Starting the node is not the same operation as `up --all`: restore
        // only the default network here. Explicit `up <network...>` commands
        // add their selected networks afterwards. Loading every persisted
        // network at bootstrap can create unrelated TUNs with overlapping
        // virtual addresses before the requested plan is applied.
        let selection = if networks.is_empty() {
            NodeNetworkSelection::None
        } else {
            NodeNetworkSelection::Default
        };
        let plan = match NodeRuntimePlan::load(&self.configs, selection) {
            Ok(plan) => plan,
            Err(error) => {
                let lifecycle = self.lifecycle.failed().await;
                self.state.set_lifecycle(lifecycle).await;
                return Err(RuntimeControlError::Persistence(format!(
                    "加载节点启动计划失败: {error:#}"
                )));
            }
        };
        match self
            .start_persisted_plan_until(plan, deadline, &BTreeSet::new())
            .await
        {
            Ok(summary) => Ok(summary),
            Err(error) => Err(self.fail_lifecycle(error).await),
        }
    }

    async fn start_persisted_plan_until(
        &mut self,
        plan: NodeRuntimePlan,
        deadline: Instant,
        skip_networks: &BTreeSet<String>,
    ) -> Result<StartSummary, RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        let configured = plan.len();
        let mut summary = StartSummary {
            requested: configured,
            ..StartSummary::default()
        };

        let selected_names = plan
            .networks()
            .iter()
            .map(|network| network.name.clone())
            .collect::<BTreeSet<_>>();
        let mut service_failures = self
            .restore_owned_embedded_services(selected_names, skip_networks, deadline)
            .await?;

        for spec in plan.into_networks() {
            if skip_networks.contains(&spec.name) {
                continue;
            }
            if self.sessions.contains_key(&spec.name) {
                summary.already_running.push(spec.name);
                continue;
            }
            if let Some(message) = service_failures.remove(&spec.name) {
                let error = RuntimeControlError::Launch(format!(
                    "内嵌服务恢复失败，未启动数据面: {message}"
                ));
                self.record_launch_failure(&spec.name, &error).await;
                summary.failed.push(StartFailure {
                    network_name: spec.name,
                    message: error.to_string(),
                    stage: error.network_setup_stage(),
                    problem: error.platform_problem(),
                });
                continue;
            }
            let network_name = spec.name.clone();
            match self.start_spec_until(spec, deadline).await {
                Ok(()) => summary.started.push(network_name),
                Err(error) => summary.failed.push(StartFailure {
                    network_name,
                    message: error.to_string(),
                    stage: error.network_setup_stage(),
                    problem: error.platform_problem(),
                }),
            }
        }

        self.reconcile_finished_sessions().await;
        let active = self.sessions.len();
        let failed = summary
            .failed
            .iter()
            .map(|failure| failure.network_name.clone())
            .collect::<Vec<_>>();
        let lifecycle = if configured > 0 && active == 0 {
            self.lifecycle
                .failed_with_configuration(configured, failed)
                .await
        } else {
            self.lifecycle.running(active, failed).await
        };
        self.state.set_lifecycle(lifecycle).await;
        Ok(summary)
    }

    async fn restore_owned_embedded_services(
        &self,
        selected_names: BTreeSet<String>,
        skip_networks: &BTreeSet<String>,
        deadline: Instant,
    ) -> Result<HashMap<String, String>, RuntimeControlError> {
        let networks = self.configs.list_networks().map_err(|error| {
            RuntimeControlError::Persistence(format!("加载持久化网络列表失败: {error:#}"))
        })?;
        let running_services = self
            .services
            .list()
            .await
            .map_err(map_service_error)?
            .into_iter()
            .map(|service| service.network_name)
            .collect::<BTreeSet<_>>();
        let mut service_failures = HashMap::new();
        for network in networks.iter().filter(|network| {
            selected_names.contains(&network.name)
                && network.owns_embedded_services
                && !skip_networks.contains(&network.name)
        }) {
            if let Err(error) = self
                .restore_owned_embedded_service(network, &running_services, deadline)
                .await
            {
                service_failures.insert(network.name.clone(), error.to_string());
            }
        }
        Ok(service_failures)
    }

    async fn restore_owned_embedded_service(
        &self,
        network: &NetworkConfig,
        running_services: &BTreeSet<String>,
        deadline: Instant,
    ) -> Result<(), RuntimeControlError> {
        if running_services.contains(&network.name) {
            if let Some(service) = self
                .services
                .list()
                .await
                .map_err(map_service_error)?
                .into_iter()
                .find(|service| service.network_name == network.name)
            {
                let service = if network.relay_enabled && service.relay_addr.is_none() {
                    match self.services.enable_relay(&network.name).await {
                        Ok(updated) => updated,
                        Err(error) => {
                            return Err(self
                                .project_embedded_service_start_failure(&network.name, error)
                                .await);
                        }
                    }
                } else {
                    service
                };
                self.record_running_embedded_service(&service).await;
                return Ok(());
            }
        }

        self.mark_embedded_service_status(&network.name, NodeEmbeddedServiceStatus::Starting)
            .await;
        let host_public_key = self
            .configs
            .load_node_identity()
            .map_err(|error| {
                RuntimeControlError::Persistence(format!(
                    "网络 [{}] 加载节点身份失败: {error:#}",
                    network.name
                ))
            })?
            .public_key_bytes();
        let request = EmbeddedServiceStartRequest::new(
            network.name.clone(),
            network.signaling_port.unwrap_or(0),
            network.relay_port.unwrap_or(0),
        )
        .with_host_public_key(host_public_key)
        .with_relay_enabled(network.relay_enabled);
        let request = match network.external_host.clone() {
            Some(host) => request.with_external_host(host),
            None => request.with_external_host("127.0.0.1"),
        };
        let request = match network.ip_pool.clone() {
            Some(pool) => request.with_ip_pool(pool),
            None => request,
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            self.mark_embedded_service_status(&network.name, NodeEmbeddedServiceStatus::Failed)
                .await;
            return Err(RuntimeControlError::Timeout(format!(
                "start/timeout: 网络 [{}] 的内嵌服务未在启动期限内恢复",
                network.name
            )));
        }
        let service = match timeout(remaining, self.services.start(request)).await {
            Ok(Ok(service)) => service,
            Ok(Err(error)) => {
                return Err(self
                    .project_embedded_service_start_failure(&network.name, error)
                    .await);
            }
            Err(_) => {
                self.mark_embedded_service_status(&network.name, NodeEmbeddedServiceStatus::Failed)
                    .await;
                return Err(RuntimeControlError::Timeout(format!(
                    "start/timeout: 网络 [{}] 的内嵌服务未在期限内恢复",
                    network.name
                )));
            }
        };
        self.record_running_embedded_service(&service).await;

        if let Err(error) = self.configs.set_embedded_service_metadata(
            &network.name,
            service.signaling_addr.port(),
            service
                .relay_addr
                .map(|addr| addr.port())
                .or(network.relay_port),
            network.relay_enabled,
            network.external_host.clone(),
            network.ip_pool.clone(),
        ) {
            self.stop_embedded_service(&network.name).await;
            return Err(RuntimeControlError::Persistence(format!(
                "网络 [{}] 的内嵌服务已启动，但端点持久化失败: {error:#}",
                network.name
            )));
        }
        Ok(())
    }

    async fn project_embedded_service_start_failure(
        &self,
        network_name: &str,
        error: EmbeddedServiceError,
    ) -> RuntimeControlError {
        if matches!(&error, EmbeddedServiceError::RelayStartFailed { .. }) {
            if let Ok(service) = self.services.list().await.and_then(|services| {
                services
                    .into_iter()
                    .find(|service| service.network_name == network_name)
                    .ok_or_else(|| EmbeddedServiceError::NotFound(network_name.into()))
            }) {
                self.record_running_embedded_service(&service).await;
                return map_service_error(error);
            }
        }
        self.mark_embedded_service_status(network_name, NodeEmbeddedServiceStatus::Failed)
            .await;
        map_service_error(error)
    }

    async fn stop_node(&mut self) -> Result<StopSummary, RuntimeControlError> {
        let deadline = Instant::now() + self.timeouts.stop;
        let lifecycle = self.lifecycle.begin_stop().await;
        self.state.set_lifecycle(lifecycle).await;
        let summary = match self.stop_until(Vec::new(), true, true, deadline).await {
            Ok(summary) => summary,
            Err(error) => return Err(self.fail_lifecycle(error).await),
        };
        let cleanly_stopped = summary.is_success();
        let lifecycle = if cleanly_stopped {
            self.lifecycle.stopped().await
        } else {
            self.lifecycle.failed().await
        };
        self.state.set_lifecycle(lifecycle).await;
        Ok(summary)
    }

    async fn restart_node(&mut self) -> Result<RestartSummary, RuntimeControlError> {
        let deadline = Instant::now() + self.timeouts.restart;
        let plan =
            NodeRuntimePlan::load(&self.configs, NodeNetworkSelection::All).map_err(|error| {
                RuntimeControlError::Persistence(format!(
                    "restart/{}: 加载重启配置失败，现有运行态未改变: {error:#}",
                    RestartPhase::PersistLoad.as_str()
                ))
            })?;
        let names = plan
            .networks()
            .iter()
            .map(|network| network.name.clone())
            .collect::<Vec<_>>();

        let lifecycle = self.lifecycle.begin_stop().await;
        self.state.set_lifecycle(lifecycle).await;
        let stopped = match self.stop_until(Vec::new(), true, true, deadline).await {
            Ok(summary) => summary,
            Err(error) => return Err(self.fail_lifecycle(error).await),
        };

        let mut summary = RestartSummary {
            requested: plan.len(),
            ..RestartSummary::default()
        };
        for failure in stopped.failed {
            summary.failed.push(RestartFailure {
                network_name: failure.network_name,
                phase: RestartPhase::Stop,
                message: failure.message,
                stage: None,
                problem: None,
            });
        }

        let stopped_runtime_outcomes = stopped.cleanup.runtime_outcomes;
        summary.cleanup = match self.inspect_cleanup(&names).await {
            Ok(cleanup) => cleanup,
            Err(error) => return Err(self.fail_lifecycle(error).await),
        };
        summary.cleanup.runtime_outcomes = stopped_runtime_outcomes.clone();

        let mut blocked = summary
            .failed
            .iter()
            .map(|failure| failure.network_name.clone())
            .collect::<BTreeSet<_>>();
        for name in &names {
            if summary.cleanup.blocks_restart(name) && !blocked.contains(name) {
                summary.failed.push(RestartFailure {
                    network_name: name.clone(),
                    phase: RestartPhase::Cleanup,
                    message: cleanup_block_message(&summary.cleanup, name),
                    stage: None,
                    problem: None,
                });
                blocked.insert(name.clone());
            }
        }

        let lifecycle = self.lifecycle.begin_start(plan.len(), Vec::new()).await;
        self.state.set_lifecycle(lifecycle).await;
        let started = match self
            .start_persisted_plan_until(plan, deadline, &blocked)
            .await
        {
            Ok(summary) => summary,
            Err(error) => return Err(self.fail_lifecycle(error).await),
        };
        summary.restarted = started.started;
        for failure in started.failed {
            summary.failed.push(RestartFailure {
                network_name: failure.network_name,
                phase: RestartPhase::Start,
                message: failure.message,
                stage: failure.stage,
                problem: failure.problem,
            });
        }
        summary.cleanup = match self.inspect_cleanup(&names).await {
            Ok(mut cleanup) => {
                cleanup.runtime_outcomes = stopped_runtime_outcomes;
                cleanup
            }
            Err(error) => return Err(self.fail_lifecycle(error).await),
        };
        self.publish_restart_lifecycle(&summary).await;
        Ok(summary)
    }

    async fn start_selection(
        &mut self,
        selection: NodeNetworkSelection,
    ) -> Result<StartSummary, RuntimeControlError> {
        let plan = NodeRuntimePlan::load(&self.configs, selection).map_err(|error| {
            RuntimeControlError::Persistence(format!("加载网络启动计划失败: {error:#}"))
        })?;
        self.start_plan(plan).await
    }

    async fn start_plan(
        &mut self,
        plan: NodeRuntimePlan,
    ) -> Result<StartSummary, RuntimeControlError> {
        let deadline = Instant::now() + self.timeouts.start;
        self.start_plan_until(plan, deadline).await
    }

    async fn start_plan_until(
        &mut self,
        plan: NodeRuntimePlan,
        deadline: Instant,
    ) -> Result<StartSummary, RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        let requested = plan.len();
        let mut summary = StartSummary {
            requested,
            ..StartSummary::default()
        };

        let selected_names = plan
            .networks()
            .iter()
            .map(|network| network.name.clone())
            .collect::<BTreeSet<_>>();
        let no_skips = BTreeSet::new();
        let mut service_failures = self
            .restore_owned_embedded_services(selected_names, &no_skips, deadline)
            .await?;

        for spec in plan.into_networks() {
            if self.sessions.contains_key(&spec.name) {
                summary.already_running.push(spec.name);
                continue;
            }
            if let Some(message) = service_failures.remove(&spec.name) {
                let error = RuntimeControlError::Launch(format!(
                    "内嵌服务恢复失败，未启动数据面: {message}"
                ));
                self.record_launch_failure(&spec.name, &error).await;
                summary.failed.push(StartFailure {
                    network_name: spec.name,
                    message: error.to_string(),
                    stage: error.network_setup_stage(),
                    problem: error.platform_problem(),
                });
                continue;
            }

            let network_name = spec.name.clone();
            match self.start_spec_until(spec, deadline).await {
                Ok(()) => summary.started.push(network_name),
                Err(error) => {
                    summary.failed.push(StartFailure {
                        network_name,
                        message: error.to_string(),
                        stage: error.network_setup_stage(),
                        problem: error.platform_problem(),
                    });
                }
            }
        }

        self.publish_dynamic_lifecycle().await;
        Ok(summary)
    }

    async fn start_spec(
        &mut self,
        spec: super::NodeNetworkSpec,
    ) -> Result<(), RuntimeControlError> {
        self.start_spec_until(spec, Instant::now() + self.timeouts.start)
            .await
    }

    async fn start_spec_until(
        &mut self,
        mut spec: super::NodeNetworkSpec,
        deadline: Instant,
    ) -> Result<(), RuntimeControlError> {
        if let Some(outcome) = self.cleanup_failures.get(&spec.name) {
            return Err(RuntimeControlError::Unavailable(format!(
                "start/cleanup: 网络 [{}] 的既有运行资源尚未清理，禁止重新启动: {}",
                spec.name,
                outcome.summary()
            )));
        }
        if self.retained_owners.contains_key(&spec.name) {
            return Err(RuntimeControlError::Unavailable(format!(
                "start/cleanup: 网络 [{}] 仍保留可重试的运行时资源所有者，禁止重新启动",
                spec.name
            )));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(RuntimeControlError::Timeout(format!(
                "start/timeout: 网络 [{}] 未在启动期限内开始",
                spec.name
            )));
        }
        commands::apply_runtime_options_to_config(&mut spec.config, &self.options).map_err(
            |error| {
                RuntimeControlError::Invalid(format!(
                    "应用网络 [{}] 启动覆盖失败: {error:#}",
                    spec.name
                ))
            },
        )?;

        let config_snapshot = runtime_metadata::network_config_snapshot(&spec.name, &spec.config);
        let initial_roles = roles_from_config(&spec.config);
        self.record_network_config(config_snapshot.clone()).await;
        self.record_network(NodeNetworkSnapshot {
            name: spec.name.clone(),
            tun_name: crate::multi_network::derive_tun_name(
                Some(&spec.name),
                &spec.config.tun.name,
            ),
            status: NodeNetworkStatus::Connecting,
            assigned_ipv6: None,
            assigned_ipv4: None,
            p2p_listen_addr: None,
            uptime_secs: 0,
            roles: initial_roles.clone(),
            peer_count: 0,
            devices: None,
            last_disconnected_at_unix_ms: None,
            traffic: NodeTrafficSnapshot::default(),
            nat: None,
            p2p_endpoints: Vec::new(),
            relay_provider_node_id: None,
        })
        .await;

        let network_name = spec.name.clone();
        let network_id = spec
            .network_id
            .as_deref()
            .map(|network_id| NetworkId::parse(network_id.to_owned()))
            .transpose()
            .map_err(|error| {
                RuntimeControlError::Invalid(format!(
                    "网络 [{}] 的权威网络 ID 无法解析: {error}",
                    spec.name
                ))
            })?;
        let local_exit_enabled = self.configs.node_local_exit_enabled().map_err(|error| {
            RuntimeControlError::Persistence(format!(
                "网络 [{network_name}] 读取本机 Exit owner intent 失败: {error:#}"
            ))
        })?;
        let launch = self.launcher.launch(NetworkLaunchRequest {
            network_name: network_name.clone(),
            network_id,
            config_path: spec.config_path.to_string_lossy().into_owned(),
            config: spec.config,
            local_exit_enabled,
        });
        let started = match timeout(remaining.min(self.timeouts.start), launch).await {
            Ok(started) => started,
            Err(_) => {
                let error = RuntimeControlError::Timeout(format!(
                    "start/timeout: 网络 [{network_name}] 未在启动期限内完成"
                ));
                self.record_launch_failure(&network_name, &error).await;
                return Err(error);
            }
        };
        let started = match started {
            Ok(started) => started,
            Err(error) => {
                self.record_launch_failure(&network_name, &error).await;
                return Err(error);
            }
        };

        self.record_identity(started.identity).await;
        self.record_network(NodeNetworkSnapshot {
            name: network_name.clone(),
            tun_name: started.tun_name.clone(),
            status: NodeNetworkStatus::Online,
            assigned_ipv6: Some(started.assigned_ipv6),
            assigned_ipv4: started.assigned_ipv4,
            p2p_listen_addr: Some(started.p2p_listen_addr),
            uptime_secs: 0,
            roles: initial_roles,
            peer_count: 0,
            devices: None,
            last_disconnected_at_unix_ms: None,
            traffic: NodeTrafficSnapshot::default(),
            nat: Some(started.nat),
            p2p_endpoints: started.p2p_endpoints,
            relay_provider_node_id: None,
        })
        .await;
        self.state
            .update(|snapshot| {
                if snapshot
                    .last_error
                    .as_ref()
                    .is_some_and(|problem| problem.network_name.as_deref() == Some(&network_name))
                {
                    snapshot.last_error = None;
                }
            })
            .await;
        if !self.publish_started_routing(&config_snapshot).await {
            let _ = started.shutdown.send(true);
            let _ = timeout(self.timeouts.stop, started.handle).await;
            return Err(RuntimeControlError::Persistence(format!(
                "网络 [{network_name}] 运行时已启动，但权威路由摘要未能发布，已停止该运行时"
            )));
        }
        self.cleanup_failures.remove(&network_name);
        self.retained_owners.remove(&network_name);
        self.completed_cleanup.remove(&network_name);
        let session_routing_control = started.routing_control.clone();
        self.sessions.insert(
            network_name.clone(),
            NetworkRuntimeSession {
                network_id: started.network_id,
                signaling: started.signaling,
                coordinator_recovery: None,
                coordinator_emergency: None,
                coordinator_continuity: CoordinatorContinuityMetrics::default(),
                tun_name: started.tun_name,
                routing_control: started.routing_control,
                shutdown: started.shutdown,
                handle: started.handle,
            },
        );
        self.sync_live_tun_names();
        if let Some(policy) = self.active_traffic_policy.clone() {
            if let Err(error) = request_runtime_apply_traffic_policy(
                &session_routing_control,
                policy,
                self.timeouts.routing_update,
            )
            .await
            {
                tracing::warn!(
                    network_name,
                    error = %describe_routing_request_failure(&error),
                    "新启动网络同步已应用流量策略失败"
                );
            }
        }
        self.refresh_local_exit_capability_state().await;
        Ok(())
    }

    async fn create(
        &mut self,
        command: NodeCreateNetworkCommand,
    ) -> Result<CreateResult, RuntimeControlError> {
        if self.configs.network_exists(&command.name)
            || self.sessions.contains_key(&command.name)
            || self
                .services
                .list()
                .await
                .map_err(map_service_error)?
                .iter()
                .any(|service| service.network_name == command.name)
        {
            return Err(RuntimeControlError::CreationConflict {
                reason: "duplicate_name",
                message: format!("网络 [{}] 已存在或正在运行", command.name),
            });
        }

        // Candidate admission derives its authoritative network ID from the
        // signed NetworkRecord. Persist the record and owner configuration
        // before binding embedded services so startup can never use a
        // fabricated or implicit network identity.
        let coordinator_url = format!("ws://127.0.0.1:{}", command.signaling_port);
        let created = match self.configs.create_owned_network(
            command.create_profile(),
            &coordinator_url,
            true,
        ) {
            Ok(created) => created,
            Err(error) => return Err(map_network_creation_error(&command.name, error)),
        };

        let host_public_key = match self.configs.load_node_identity() {
            Ok(identity) => identity.public_key_bytes(),
            Err(error) => {
                self.remove_created_network_persistence(&command.name).await;
                return Err(RuntimeControlError::Persistence(format!(
                    "网络 [{}] 加载节点身份失败: {error:#}",
                    command.name
                )));
            }
        };
        let service_request = EmbeddedServiceStartRequest::new(
            command.name.clone(),
            command.signaling_port,
            command.relay_port,
        )
        .with_host_public_key(host_public_key);
        let service_request = match command.external_host.clone() {
            Some(host) => service_request.with_external_host(host),
            None => service_request.with_external_host("127.0.0.1"),
        };
        self.mark_embedded_service_status(&command.name, NodeEmbeddedServiceStatus::Starting)
            .await;
        let service = match self.services.start(service_request).await {
            Ok(service) => service,
            Err(error) => {
                if matches!(&error, EmbeddedServiceError::RelayStartFailed { .. }) {
                    self.rollback_created_network(&command.name).await;
                } else {
                    self.rollback_created_network_after_service_failure(&command.name)
                        .await;
                }
                return Err(map_service_error(error));
            }
        };
        self.record_running_embedded_service(&service).await;
        let joined_membership = match self
            .configs
            .persist_owned_network_membership(&created.record)
        {
            Ok(membership) => membership,
            Err(error) => {
                self.rollback_created_network(&command.name).await;
                return Err(RuntimeControlError::Persistence(format!(
                    "网络 [{}] 的创建者成员关系持久化失败，已回滚: {error:#}",
                    command.name
                )));
            }
        };
        self.record_membership(&joined_membership, None).await;
        let config_file = created.config_path;
        if let Err(error) = self.configs.set_embedded_service_metadata(
            &command.name,
            service.signaling_addr.port(),
            service.relay_addr.map(|addr| addr.port()),
            true,
            command.external_host.clone(),
            None,
        ) {
            self.rollback_created_network(&command.name).await;
            return Err(RuntimeControlError::Persistence(format!(
                "网络 [{}] 的内嵌服务已启动，但端点持久化失败，已回滚: {error:#}",
                command.name
            )));
        }
        let config = match ClientConfig::from_file(&config_file) {
            Ok(config) => config,
            Err(error) => {
                self.rollback_created_network(&command.name).await;
                return Err(RuntimeControlError::Persistence(format!(
                    "读取新网络 [{}] 配置失败，已回滚: {error:#}",
                    command.name
                )));
            }
        };
        self.record_network_config(runtime_metadata::network_config_snapshot(
            &command.name,
            &config,
        ))
        .await;

        if command.auto_connect {
            let spec = super::NodeNetworkSpec {
                name: command.name.clone(),
                network_id: Some(created.record.network_id.to_string()),
                config_path: config_file,
                config,
            };
            if let Err(error) = self.start_spec(spec).await {
                self.rollback_created_network(&command.name).await;
                return Err(RuntimeControlError::Launch(format!(
                    "网络 [{}] 运行时启动失败，已回滚配置与内嵌服务: {error}",
                    command.name
                )));
            }
            self.record_membership(&joined_membership, Some(NodeNetworkStatus::Online))
                .await;
        } else {
            self.record_network(NodeNetworkSnapshot {
                name: command.name.clone(),
                tun_name: crate::multi_network::derive_tun_name(
                    Some(&command.name),
                    &config.tun.name,
                ),
                status: NodeNetworkStatus::Offline,
                assigned_ipv6: None,
                assigned_ipv4: None,
                p2p_listen_addr: None,
                uptime_secs: 0,
                roles: roles_from_config(&config),
                peer_count: 0,
                devices: None,
                last_disconnected_at_unix_ms: None,
                traffic: NodeTrafficSnapshot::default(),
                nat: None,
                p2p_endpoints: Vec::new(),
                relay_provider_node_id: None,
            })
            .await;
        }

        self.publish_dynamic_lifecycle().await;
        Ok(CreateResult {
            network_name: command.name,
            network_id: created.record.network_id.to_string(),
            public_key: created.record.public_key.to_string(),
            owner_role: MembershipRole::Owner,
            next_steps: vec![
                NodeNetworkCreationNextStep::InviteMembers,
                NodeNetworkCreationNextStep::ConfigurePolicy,
                NodeNetworkCreationNextStep::ContributeCapabilities,
            ],
            config_saved: true,
            started: command.auto_connect,
            ticket: service.ticket,
        })
    }

    async fn join(
        &mut self,
        command: Box<NodeJoinNetworkCommand>,
    ) -> Result<JoinResult, RuntimeControlError> {
        let (coordinator_url, default_name) = parse_join_target(&command.target)?;
        let network_name = command.network_name.clone().unwrap_or(default_name);

        if self.configs.network_exists(&network_name) {
            self.verify_existing_join_identity(&network_name, &coordinator_url, command.as_ref())?;
            if !command.start {
                return Ok(JoinResult {
                    network_name,
                    coordinator_url,
                    config_saved: false,
                    started: false,
                });
            }
            let summary = self
                .start_selection(NodeNetworkSelection::Named(vec![network_name.clone()]))
                .await?;
            if summary.started.is_empty() && !summary.failed.is_empty() {
                return Err(RuntimeControlError::Launch(summary.message("加入网络")));
            }
            return Ok(JoinResult {
                network_name,
                coordinator_url,
                config_saved: false,
                started: !summary.started.is_empty() || !summary.already_running.is_empty(),
            });
        }

        let config_file = self
            .configs
            .create_network(&network_name, &coordinator_url, true)
            .map_err(|error| {
                RuntimeControlError::Persistence(format!(
                    "保存网络 [{network_name}] 配置失败: {error:#}"
                ))
            })?;

        if let Some(network_id) = command.network_id.as_deref() {
            let network_public_key = command
                .discovery_record
                .as_ref()
                .map(|record| record.document.public_key.to_string())
                .or_else(|| {
                    command
                        .signed_join_preview
                        .as_ref()
                        .map(|preview| preview.public_key.to_string())
                });
            let metadata_result = match network_public_key.as_deref() {
                Some(public_key) => self.configs.set_network_identity_metadata(
                    &network_name,
                    network_id,
                    public_key,
                ),
                None => self
                    .configs
                    .set_network_id_metadata(&network_name, network_id),
            };
            if let Err(error) = metadata_result {
                let rollback = self.rollback_failed_join(&network_name).await;
                return Err(join_rollback_error(
                    format!("网络 [{network_name}] 已保存，但写入稳定身份失败: {error:#}"),
                    rollback.err(),
                ));
            }
        }

        let mut started = false;
        if command.start {
            let config = match ClientConfig::from_file(&config_file) {
                Ok(config) => config,
                Err(error) => {
                    let rollback = self.rollback_failed_join(&network_name).await;
                    return Err(join_rollback_error(
                        format!("网络 [{network_name}] 已保存，但读取配置失败: {error:#}"),
                        rollback.err(),
                    ));
                }
            };
            let spec = super::NodeNetworkSpec {
                name: network_name.clone(),
                network_id: command
                    .discovery_record
                    .as_ref()
                    .map(|record| record.document.network_id.to_string())
                    .or_else(|| command.network_id.clone()),
                config_path: config_file,
                config,
            };
            if let Err(error) = self.start_spec(spec).await {
                let rollback = self.rollback_failed_join(&network_name).await;
                return Err(join_rollback_error(
                    format!("网络 [{network_name}] 配置已保存，但启动失败: {error}"),
                    rollback.err(),
                ));
            }
            started = true;
        }

        self.publish_dynamic_lifecycle().await;
        Ok(JoinResult {
            network_name,
            coordinator_url,
            config_saved: true,
            started,
        })
    }

    fn verify_existing_join_identity(
        &self,
        network_name: &str,
        coordinator_url: &str,
        command: &NodeJoinNetworkCommand,
    ) -> Result<(), RuntimeControlError> {
        let networks = self.configs.list_networks().map_err(|error| {
            RuntimeControlError::Persistence(format!(
                "网络 [{network_name}] 已存在，但读取本地身份元数据失败: {error:#}"
            ))
        })?;
        let existing = networks
            .into_iter()
            .find(|network| network.name == network_name)
            .ok_or_else(|| {
                RuntimeControlError::Conflict(format!("网络配置已存在: {network_name}"))
            })?;

        if existing.coordinator_url != coordinator_url {
            return Err(RuntimeControlError::Conflict(format!(
                "网络 [{network_name}] 已绑定其他协调端点，不能覆盖为 [{coordinator_url}]"
            )));
        }

        let Some(expected_id) = command.network_id.as_deref() else {
            return Ok(());
        };
        match existing.network_id.as_deref() {
            Some(existing_id) if existing_id == expected_id => Ok(()),
            Some(existing_id) => Err(RuntimeControlError::Conflict(format!(
                "网络 [{network_name}] 已绑定稳定网络 ID [{existing_id}]，与加入记录 [{expected_id}] 不一致"
            ))),
            None => {
                let network_public_key = command
                    .discovery_record
                    .as_ref()
                    .map(|record| record.document.public_key.to_string())
                    .or_else(|| {
                        command
                            .signed_join_preview
                            .as_ref()
                            .map(|preview| preview.public_key.to_string())
                    });
                let metadata_result = match network_public_key.as_deref() {
                    Some(public_key) => self.configs.set_network_identity_metadata(
                        network_name,
                        expected_id,
                        public_key,
                    ),
                    None => self
                        .configs
                        .set_network_id_metadata(network_name, expected_id),
                };
                metadata_result.map_err(|error| {
                    RuntimeControlError::Persistence(format!(
                        "网络 [{network_name}] 的稳定身份元数据写入失败: {error:#}"
                    ))
                })
            }
        }
    }

    async fn leave(&mut self, network_name: String) -> Result<LeaveResult, RuntimeControlError> {
        let config_removed = self.configs.network_exists(&network_name);
        let deadline = Instant::now() + self.timeouts.stop;
        match self
            .stop_until(vec![network_name.clone()], false, true, deadline)
            .await
        {
            Ok(summary) if summary.is_success() => {}
            Ok(summary) => {
                return Err(RuntimeControlError::Launch(format!(
                    "退出网络 [{network_name}] 前停止运行时失败: {}",
                    summary.message()
                )));
            }
            Err(RuntimeControlError::NotFound(_)) => {
                // An offline configured network has no actor/service to stop.
            }
            Err(error) => return Err(error),
        }

        if config_removed {
            self.configs
                .delete_network(&network_name)
                .map_err(|error| {
                    RuntimeControlError::Persistence(format!(
                        "退出网络 [{network_name}] 时删除本地配置失败: {error:#}"
                    ))
                })?;
        }
        self.forget_network(&network_name).await;
        self.publish_dynamic_lifecycle().await;

        Ok(LeaveResult {
            network_name,
            config_removed,
        })
    }

    async fn rollback_failed_join(&self, network_name: &str) -> Result<(), RuntimeControlError> {
        self.state
            .update(|snapshot| {
                snapshot
                    .configuration
                    .networks
                    .retain(|network| network.network_name != network_name);
                snapshot
                    .networks
                    .retain(|network| network.name != network_name);
                snapshot
                    .peers
                    .retain(|peer| peer.network_name != network_name);
                snapshot
                    .routing_summaries
                    .retain(|summary| summary.network_name != network_name);
                if snapshot
                    .last_error
                    .as_ref()
                    .is_some_and(|problem| problem.network_name.as_deref() == Some(network_name))
                {
                    snapshot.last_error = None;
                }
            })
            .await;
        self.configs.delete_network(network_name).map_err(|error| {
            RuntimeControlError::Persistence(format!(
                "回滚网络 [{network_name}] 的未完成配置失败: {error:#}"
            ))
        })
    }

    async fn update_routing(
        &mut self,
        command: NodeUpdateRoutingCommand,
    ) -> Result<ipc::RoutingUpdateResult, RuntimeControlError> {
        self.reconcile_finished_sessions().await;

        let network_name = command.network_name.clone();
        let routing_control = self
            .sessions
            .get(&network_name)
            .map(|session| session.routing_control.clone())
            .ok_or_else(|| RuntimeControlError::NotFound(format!("网络未运行: {network_name}")))?;

        let previous = self
            .state
            .snapshot()
            .await
            .configuration
            .networks
            .into_iter()
            .find(|network| network.network_name == network_name)
            .ok_or_else(|| {
                RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的共享配置快照缺失，未应用路由更新"
                ))
            })?;
        let previous_roles = self
            .state
            .snapshot()
            .await
            .networks
            .into_iter()
            .find(|network| network.name == network_name)
            .map(|network| network.roles)
            .ok_or_else(|| {
                RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的共享运行快照缺失，未应用路由更新"
                ))
            })?;
        ensure_member_role(&network_name, &previous_roles)?;

        if let Err(problem) = command.validate_runtime_policy() {
            let message = problem.message.clone();
            self.record_routing_problem(
                &network_name,
                NodeRoutingSummaryStatus::Invalid,
                "runtime.routing.problem.invalid",
                NodeProblemCode::InvalidRequest,
                message.clone(),
            )
            .await;
            return Err(RuntimeControlError::Invalid(message));
        }

        let result = match request_runtime_routing_update(
            &routing_control,
            &command,
            self.timeouts.routing_update,
        )
        .await
        {
            Ok(result) => result,
            Err(RuntimeRoutingRequestError::ControlClosed) => {
                self.record_routing_problem(
                    &network_name,
                    NodeRoutingSummaryStatus::ApplyFailed,
                    "runtime.routing.problem.hot_update_failed",
                    NodeProblemCode::Unavailable,
                    format!("网络 [{network_name}] 的路由运行时控制通道已关闭，未应用新的路由策略"),
                )
                .await;
                return Err(RuntimeControlError::NotFound(format!(
                    "网络 [{network_name}] 的运行时控制通道已关闭"
                )));
            }
            Err(failure) => {
                let failure_message = describe_routing_request_failure(&failure);
                let rollback = rollback_runtime_routing(
                    &routing_control,
                    &previous,
                    self.timeouts.routing_update,
                )
                .await;
                return Err(match rollback {
                    Ok(()) => {
                        self.record_routing_problem(
                            &network_name,
                            NodeRoutingSummaryStatus::ApplyFailed,
                            "runtime.routing.problem.hot_update_failed",
                            NodeProblemCode::Unavailable,
                            format!(
                                "网络 [{network_name}] 路由热更新失败: {failure_message}；旧路由已重新应用"
                            ),
                        )
                        .await;
                        RuntimeControlError::Persistence(format!(
                            "网络 [{network_name}] 路由热更新失败: {failure_message}；已通过运行时重新应用旧配置，文件和运行态已回滚"
                        ))
                    }
                    Err(rollback_error) => {
                        self.record_routing_problem(
                            &network_name,
                            NodeRoutingSummaryStatus::ApplyFailed,
                            "runtime.routing.problem.rollback_failed",
                            NodeProblemCode::Unavailable,
                            format!(
                                "网络 [{network_name}] 路由热更新失败且旧路由回滚失败: {failure_message}；{rollback_error}"
                            ),
                        )
                        .await;
                        RuntimeControlError::Persistence(format!(
                            "网络 [{network_name}] 路由热更新失败: {failure_message}；旧配置回滚未能确认: {rollback_error}"
                        ))
                    }
                });
            }
        };

        let mut updated = previous.clone();
        updated.routing_mode = command.mode;
        updated.exit_node = command.exit_node.clone();
        updated.exit_node_enabled = command.is_exit_node;
        if let Some(direct_cidrs) = command.direct_cidrs.clone() {
            updated.direct_cidrs = direct_cidrs;
        }
        if let Some(proxy_cidrs) = command.proxy_cidrs.clone() {
            updated.proxy_cidrs = proxy_cidrs;
        }

        let mut updated_roles = previous_roles.clone();
        set_role_enabled(
            &mut updated_roles,
            NodeNetworkRole::ExitNode,
            command.is_exit_node,
        );

        if !self
            .publish_role_projection(updated, updated_roles.clone())
            .await
        {
            let rollback =
                rollback_runtime_routing(&routing_control, &previous, self.timeouts.routing_update)
                    .await;
            // The failed publish did not replace an existing entry. Restore the
            // previous projection if a concurrent state transition removed it
            // while the runtime update was in flight.
            self.restore_role_projection(previous, previous_roles).await;
            return Err(match rollback {
                Ok(()) => {
                    self.record_routing_problem(
                        &network_name,
                        NodeRoutingSummaryStatus::ApplyFailed,
                        "runtime.routing.problem.publish_failed",
                        NodeProblemCode::Internal,
                        format!(
                            "网络 [{network_name}] 的权威路由摘要发布失败，已重新应用旧路由并回滚共享快照"
                        ),
                    )
                    .await;
                    RuntimeControlError::Persistence(format!(
                        "网络 [{network_name}] 的共享快照发布失败，运行态、持久化配置和共享快照已回滚"
                    ))
                }
                Err(rollback_error) => {
                    self.record_routing_problem(
                        &network_name,
                        NodeRoutingSummaryStatus::ApplyFailed,
                        "runtime.routing.problem.rollback_failed",
                        NodeProblemCode::Internal,
                        format!(
                            "网络 [{network_name}] 的权威路由摘要发布失败且运行态回滚失败: {rollback_error}"
                        ),
                    )
                    .await;
                    RuntimeControlError::Persistence(format!(
                        "网络 [{network_name}] 的共享快照发布失败，且运行态回滚失败: {rollback_error}"
                    ))
                }
            });
        }

        self.events.publish(NodeEventKind::RoutingChanged {
            network_name,
            mode: command.mode,
            exit_node: command.exit_node,
            is_exit_node: command.is_exit_node,
        });
        if updated_roles != previous_roles {
            self.events.publish(NodeEventKind::RoleChanged {
                network_name: command.network_name,
                role: NodeNetworkRole::ExitNode,
                enabled: command.is_exit_node,
                roles: updated_roles,
            });
        }
        self.refresh_local_exit_capability_state().await;

        Ok(result)
    }

    async fn set_network_role(
        &mut self,
        command: NodeSetNetworkRoleCommand,
    ) -> Result<RoleUpdateResult, RuntimeControlError> {
        self.reconcile_finished_sessions().await;

        match command.role {
            NodeNetworkRole::Member => {
                return Err(RuntimeControlError::Conflict(
                    "成员角色是节点网络内的基线能力，不能单独启用或禁用".into(),
                ));
            }
            NodeNetworkRole::Discovery => {
                return Err(RuntimeControlError::Unavailable(format!(
                    "{:?} 角色目前只能随内嵌协调服务整体创建/停止；尚未提供不重启网络即可独立切换该能力的后端，未修改任何状态",
                    command.role
                )));
            }
            NodeNetworkRole::Relay => return self.set_relay_role(command).await,
            NodeNetworkRole::ExitNode => {}
        }

        let network_name = command.network_name.clone();
        let routing_control = self
            .sessions
            .get(&network_name)
            .map(|session| session.routing_control.clone())
            .ok_or_else(|| RuntimeControlError::NotFound(format!("网络未运行: {network_name}")))?;

        let before = self.state.snapshot().await;
        let previous_config = before
            .configuration
            .networks
            .iter()
            .find(|network| network.network_name == network_name)
            .cloned()
            .ok_or_else(|| {
                RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的共享配置快照缺失，未应用角色更新"
                ))
            })?;
        let previous_roles = before
            .networks
            .iter()
            .find(|network| network.name == network_name)
            .map(|network| network.roles.clone())
            .ok_or_else(|| {
                RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的共享运行快照缺失，未应用角色更新"
                ))
            })?;
        ensure_member_role(&network_name, &previous_roles)?;

        let mut desired_roles = previous_roles.clone();
        set_role_enabled(&mut desired_roles, command.role, command.enabled);
        let routing_command = NodeUpdateRoutingCommand {
            network_name: network_name.clone(),
            mode: previous_config.routing_mode,
            exit_node: previous_config.exit_node.clone(),
            is_exit_node: desired_roles.contains(&NodeNetworkRole::ExitNode),
            direct_cidrs: None,
            proxy_cidrs: None,
        };

        match request_runtime_routing_update(
            &routing_control,
            &routing_command,
            self.timeouts.routing_update,
        )
        .await
        {
            Ok(_) => {}
            Err(RuntimeRoutingRequestError::ControlClosed) => {
                self.record_routing_problem(
                    &network_name,
                    NodeRoutingSummaryStatus::ApplyFailed,
                    "runtime.routing.problem.hot_update_failed",
                    NodeProblemCode::Unavailable,
                    format!("网络 [{network_name}] 的角色运行时控制通道已关闭，未应用新的角色策略"),
                )
                .await;
                return Err(RuntimeControlError::NotFound(format!(
                    "网络 [{network_name}] 的运行时控制通道已关闭"
                )));
            }
            Err(failure) => {
                let failure_message = describe_routing_request_failure(&failure);
                let rollback = rollback_runtime_routing(
                    &routing_control,
                    &previous_config,
                    self.timeouts.routing_update,
                )
                .await;
                return Err(match rollback {
                    Ok(()) => {
                        self.record_routing_problem(
                            &network_name,
                            NodeRoutingSummaryStatus::ApplyFailed,
                            "runtime.routing.problem.hot_update_failed",
                            NodeProblemCode::Unavailable,
                            format!(
                                "网络 [{network_name}] 角色运行态更新失败: {failure_message}；旧路由已重新应用"
                            ),
                        )
                        .await;
                        RuntimeControlError::Persistence(format!(
                            "网络 [{network_name}] 角色运行态更新失败: {failure_message}；已重新应用旧配置，运行态与持久化配置已回滚"
                        ))
                    }
                    Err(rollback_error) => {
                        self.record_routing_problem(
                            &network_name,
                            NodeRoutingSummaryStatus::ApplyFailed,
                            "runtime.routing.problem.rollback_failed",
                            NodeProblemCode::Unavailable,
                            format!(
                                "网络 [{network_name}] 角色运行态更新失败且旧路由回滚失败: {failure_message}；{rollback_error}"
                            ),
                        )
                        .await;
                        RuntimeControlError::Persistence(format!(
                            "网络 [{network_name}] 角色运行态更新失败: {failure_message}；旧配置回滚未能确认: {rollback_error}"
                        ))
                    }
                });
            }
        }

        let mut updated_config = previous_config.clone();
        updated_config.exit_node_enabled = desired_roles.contains(&NodeNetworkRole::ExitNode);
        if !self
            .publish_role_projection(updated_config, desired_roles.clone())
            .await
        {
            let rollback = rollback_runtime_routing(
                &routing_control,
                &previous_config,
                self.timeouts.routing_update,
            )
            .await;
            self.restore_role_projection(previous_config, previous_roles.clone())
                .await;
            return Err(match rollback {
                Ok(()) => {
                    self.record_routing_problem(
                        &network_name,
                        NodeRoutingSummaryStatus::ApplyFailed,
                        "runtime.routing.problem.publish_failed",
                        NodeProblemCode::Internal,
                        format!(
                            "网络 [{network_name}] 的角色摘要发布失败，已重新应用旧路由并回滚共享快照"
                        ),
                    )
                    .await;
                    RuntimeControlError::Persistence(format!(
                        "网络 [{network_name}] 的角色共享快照发布失败，运行态、持久化配置和共享快照已回滚"
                    ))
                }
                Err(rollback_error) => {
                    self.record_routing_problem(
                        &network_name,
                        NodeRoutingSummaryStatus::ApplyFailed,
                        "runtime.routing.problem.rollback_failed",
                        NodeProblemCode::Internal,
                        format!(
                            "网络 [{network_name}] 的角色摘要发布失败且运行态回滚失败: {rollback_error}"
                        ),
                    )
                    .await;
                    RuntimeControlError::Persistence(format!(
                        "网络 [{network_name}] 的角色共享快照发布失败，且运行态回滚失败: {rollback_error}"
                    ))
                }
            });
        }

        self.events.publish(NodeEventKind::RoleChanged {
            network_name: network_name.clone(),
            role: command.role,
            enabled: command.enabled,
            roles: desired_roles.clone(),
        });
        self.refresh_local_exit_capability_state().await;

        Ok(RoleUpdateResult {
            network_name,
            role: command.role,
            enabled: command.enabled,
            roles: desired_roles,
        })
    }

    async fn set_relay_role(
        &mut self,
        command: NodeSetNetworkRoleCommand,
    ) -> Result<RoleUpdateResult, RuntimeControlError> {
        let network_name = command.network_name.clone();
        if !self.sessions.contains_key(&network_name) {
            return Err(RuntimeControlError::NotFound(format!(
                "网络未运行: {network_name}"
            )));
        }

        let persisted = self
            .configs
            .list_networks()
            .map_err(|error| {
                RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 读取 Relay owner intent 失败: {error:#}"
                ))
            })?
            .into_iter()
            .find(|network| network.name == network_name)
            .ok_or_else(|| {
                RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的持久化元数据缺失，未应用 Relay 角色更新"
                ))
            })?;
        if !persisted.owns_embedded_services {
            return Err(RuntimeControlError::Unavailable(format!(
                "网络 [{network_name}] 不由本机托管内嵌服务，不能切换 Relay"
            )));
        }

        let services = self.services.list().await.map_err(map_service_error)?;
        if !services
            .iter()
            .any(|service| service.network_name == network_name)
        {
            return Err(RuntimeControlError::NotFound(format!(
                "网络 [{network_name}] 的内嵌服务未运行，无法切换 Relay"
            )));
        }

        let before = self.state.snapshot().await;
        let previous_config = before
            .configuration
            .networks
            .iter()
            .find(|network| network.network_name == network_name)
            .cloned()
            .ok_or_else(|| {
                RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的共享配置快照缺失，未应用 Relay 角色更新"
                ))
            })?;
        let previous_roles = before
            .networks
            .iter()
            .find(|network| network.name == network_name)
            .map(|network| network.roles.clone())
            .ok_or_else(|| {
                RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的共享运行快照缺失，未应用 Relay 角色更新"
                ))
            })?;
        ensure_member_role(&network_name, &previous_roles)?;
        let previous_relay = before
            .embedded_services
            .iter()
            .find(|service| service.network_name == network_name)
            .cloned()
            .ok_or_else(|| {
                RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的内嵌服务快照缺失，未应用 Relay 角色更新"
                ))
            })?;

        let mut desired_roles = previous_roles.clone();
        set_role_enabled(&mut desired_roles, NodeNetworkRole::Relay, command.enabled);

        let transition_status = if command.enabled {
            NodeEmbeddedServiceStatus::Starting
        } else {
            NodeEmbeddedServiceStatus::Stopping
        };
        self.record_embedded_relay_status(&network_name, transition_status, None)
            .await;
        let updated = if command.enabled {
            self.services.enable_relay(&network_name).await
        } else {
            self.services.disable_relay(&network_name).await
        };
        let updated = match updated {
            Ok(updated) => updated,
            Err(error) => {
                let failure_health = match &error {
                    EmbeddedServiceError::RelayStartFailed { health, .. }
                    | EmbeddedServiceError::RelayStopFailed { health, .. } => {
                        Some((**health).clone())
                    }
                    _ => None,
                };
                self.record_embedded_relay_projection(
                    &network_name,
                    NodeEmbeddedServiceStatus::Failed,
                    None,
                    failure_health,
                    None,
                    None,
                )
                .await;
                return Err(map_service_error(error));
            }
        };

        let relay_port = updated
            .relay_addr
            .map(|addr| addr.port())
            .or(previous_relay.relay_addr.map(|addr| addr.port()));
        if let Err(error) =
            self.configs
                .set_embedded_relay_intent(&network_name, command.enabled, relay_port)
        {
            let rollback = self
                .rollback_relay_runtime(&network_name, !command.enabled)
                .await;
            self.restore_relay_projection(&network_name, &previous_relay)
                .await;
            return Err(match rollback {
                Ok(()) => RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的 Relay owner intent 持久化失败: {error:#}；运行态已回滚"
                )),
                Err(rollback_error) => RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的 Relay owner intent 持久化失败: {error:#}；运行态回滚失败: {rollback_error}"
                )),
            });
        }

        if !self
            .publish_network_roles(&network_name, desired_roles.clone())
            .await
        {
            let runtime_rollback = self
                .rollback_relay_runtime(&network_name, !command.enabled)
                .await;
            let persistence_rollback = self.configs.set_embedded_relay_intent(
                &network_name,
                persisted.relay_enabled,
                persisted.relay_port,
            );
            self.restore_role_projection(previous_config, previous_roles.clone())
                .await;
            self.restore_relay_projection(&network_name, &previous_relay)
                .await;
            return Err(match (runtime_rollback, persistence_rollback) {
                (Ok(()), Ok(())) => RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的 Relay 角色共享快照发布失败；运行态、owner intent 和角色已回滚"
                )),
                (runtime_result, persistence_result) => RuntimeControlError::Persistence(format!(
                    "网络 [{network_name}] 的 Relay 角色共享快照发布失败；运行态回滚: {}；owner intent 回滚: {}",
                    runtime_result
                        .err()
                        .map_or_else(|| "成功".into(), |error| error.to_string()),
                    persistence_result
                        .err()
                        .map_or_else(|| "成功".into(), |error| format!("{error:#}"))
                )),
            });
        }

        self.record_embedded_relay_snapshot(&updated).await;
        if desired_roles != previous_roles {
            self.events.publish(NodeEventKind::RoleChanged {
                network_name: network_name.clone(),
                role: NodeNetworkRole::Relay,
                enabled: command.enabled,
                roles: desired_roles.clone(),
            });
        }

        Ok(RoleUpdateResult {
            network_name,
            role: NodeNetworkRole::Relay,
            enabled: command.enabled,
            roles: desired_roles,
        })
    }

    async fn rollback_relay_runtime(
        &self,
        network_name: &str,
        enabled: bool,
    ) -> Result<(), RuntimeControlError> {
        let result = if enabled {
            self.services.enable_relay(network_name).await.map(|_| ())
        } else {
            self.services.disable_relay(network_name).await.map(|_| ())
        };
        result.map_err(map_service_error)
    }

    async fn restore_relay_projection(
        &self,
        network_name: &str,
        service: &NodeEmbeddedServiceSnapshot,
    ) {
        self.record_embedded_relay_projection(
            network_name,
            service.relay_status,
            service.relay_addr,
            service.relay_health.clone(),
            service.relay_authorization.clone(),
            service.relay_governance.clone(),
        )
        .await;
    }

    async fn stop(
        &mut self,
        networks: Vec<String>,
        all: bool,
    ) -> Result<StopSummary, RuntimeControlError> {
        let deadline = Instant::now() + self.timeouts.stop;
        self.stop_until(networks, all, true, deadline).await
    }

    async fn stop_until(
        &mut self,
        networks: Vec<String>,
        all: bool,
        stop_embedded_services: bool,
        deadline: Instant,
    ) -> Result<StopSummary, RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        let services = if stop_embedded_services {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(RuntimeControlError::Timeout(
                    "stop/timeout: 在枚举待停止网络前已超过期限".into(),
                ));
            }
            match timeout(remaining, self.services.list()).await {
                Ok(Ok(services)) => services
                    .into_iter()
                    .map(|service| service.network_name)
                    .collect::<BTreeSet<_>>(),
                Ok(Err(error)) => return Err(map_service_error(error)),
                Err(_) => {
                    return Err(RuntimeControlError::Timeout(
                        "stop/timeout: 枚举内嵌服务超过停止期限".into(),
                    ));
                }
            }
        } else {
            BTreeSet::new()
        };
        let targets = if all {
            self.sessions
                .keys()
                .cloned()
                .chain(services.iter().cloned())
                .chain(self.cleanup_failures.keys().cloned())
                .chain(self.completed_cleanup.keys().cloned())
                .collect::<BTreeSet<_>>()
        } else {
            let requested = networks.into_iter().collect::<BTreeSet<_>>();
            let missing = requested
                .iter()
                .filter(|name| {
                    !self.sessions.contains_key(*name)
                        && !services.contains(*name)
                        && !self.cleanup_failures.contains_key(*name)
                        && !self.completed_cleanup.contains_key(*name)
                })
                .cloned()
                .collect::<Vec<_>>();
            if !missing.is_empty() {
                return Err(RuntimeControlError::NotFound(format!(
                    "网络未运行: {}",
                    missing.join(", ")
                )));
            }
            requested
        };

        // Send every shutdown signal before waiting. This lets independent
        // network actors and owned services stop concurrently under one
        // manager-wide deadline instead of multiplying the timeout by target
        // count.
        let mut pending_sessions = Vec::new();
        let mut service_targets = Vec::new();
        for name in &targets {
            if let Some(session) = self.sessions.remove(name) {
                self.mark_network_status(Some(name), NodeNetworkStatus::Stopping)
                    .await;
                let accepted = session.shutdown.send(true).is_ok();
                pending_sessions.push((name.clone(), session, accepted));
            }
            let has_embedded_service = services.contains(name);
            if has_embedded_service {
                self.mark_embedded_service_status(name, NodeEmbeddedServiceStatus::Stopping)
                    .await;
                service_targets.push(name.clone());
            }
        }
        self.sync_live_tun_names();

        let services = self.services.clone();
        let session_waits =
            pending_sessions
                .into_iter()
                .map(|(network_name, session, accepted)| async move {
                    wait_for_session_shutdown(network_name.clone(), session, accepted, deadline)
                        .await
                });
        let service_waits = service_targets.into_iter().map(|network_name| {
            let services = services.clone();
            async move {
                let result = stop_embedded_service_until(&services, &network_name, deadline).await;
                (network_name, result)
            }
        });
        let (session_results, service_results) =
            tokio::join!(join_all(session_waits), join_all(service_waits));

        let mut failures = BTreeMap::<String, Vec<String>>::new();
        let mut runtime_outcomes = BTreeMap::new();
        let mut clean_session_names = BTreeSet::new();
        let mut observed_session_names = BTreeSet::new();
        for session_result in session_results {
            let network_name = session_result.network_name;
            observed_session_names.insert(network_name.clone());
            if let Some(session) = session_result.retry_session {
                // The task is still running its bounded cleanup. Keep the
                // session so a later stop can observe the real outcome.
                self.sessions.insert(network_name.clone(), session);
                self.sync_live_tun_names();
                let message = session_result.result.err().map_or_else(
                    || "停止任务未返回清理结果".into(),
                    |error| error.to_string(),
                );
                failures
                    .entry(network_name.clone())
                    .or_default()
                    .push(message.clone());
                let mut outcome = RuntimeCleanupOutcome::default();
                outcome.record("运行时清理", CleanupStatus::Unknown(message));
                self.cleanup_failures
                    .insert(network_name.clone(), outcome.clone());
                runtime_outcomes.insert(network_name.clone(), outcome);
                self.mark_network_status(Some(&network_name), NodeNetworkStatus::Failed)
                    .await;
                continue;
            }

            match session_result.result {
                Ok(exit) => {
                    if exit.cleanup.is_clean() {
                        clean_session_names.insert(network_name.clone());
                        self.cleanup_failures.remove(&network_name);
                        self.retained_owners.remove(&network_name);
                    } else {
                        if let Some(owner) = exit.retained_owner {
                            self.retained_owners.insert(network_name.clone(), owner);
                        }
                        failures
                            .entry(network_name.clone())
                            .or_default()
                            .push(format!("资源清理未完成: {}", exit.cleanup.summary()));
                        self.cleanup_failures
                            .insert(network_name.clone(), exit.cleanup.clone());
                        self.mark_network_status(Some(&network_name), NodeNetworkStatus::Failed)
                            .await;
                    }
                    runtime_outcomes.insert(network_name, exit.cleanup);
                }
                Err(error) => {
                    let message = error.to_string();
                    failures
                        .entry(network_name.clone())
                        .or_default()
                        .push(message.clone());
                    let mut outcome = RuntimeCleanupOutcome::default();
                    outcome.record("运行时清理", CleanupStatus::Unknown(message));
                    self.cleanup_failures
                        .insert(network_name.clone(), outcome.clone());
                    runtime_outcomes.insert(network_name.clone(), outcome);
                    self.mark_network_status(Some(&network_name), NodeNetworkStatus::Failed)
                        .await;
                }
            }
        }
        for name in &targets {
            if observed_session_names.contains(name) {
                continue;
            }
            if let Some(outcome) = self.completed_cleanup.remove(name) {
                clean_session_names.insert(name.clone());
                runtime_outcomes.insert(name.clone(), outcome);
                continue;
            }
            if let Some(outcome) = self.cleanup_failures.get(name).cloned() {
                failures
                    .entry(name.clone())
                    .or_default()
                    .push(format!("资源清理仍未完成: {}", outcome.summary()));
                runtime_outcomes.insert(name.clone(), outcome);
                self.mark_network_status(Some(name), NodeNetworkStatus::Failed)
                    .await;
            }
        }

        self.finish_clean_networks(&clean_session_names).await;
        for (network_name, result) in service_results {
            match result {
                Ok(()) => {
                    self.mark_embedded_service_status(
                        &network_name,
                        NodeEmbeddedServiceStatus::Stopped,
                    )
                    .await;
                }
                Err(error) => {
                    self.mark_embedded_service_status(
                        &network_name,
                        NodeEmbeddedServiceStatus::Failed,
                    )
                    .await;
                    failures
                        .entry(network_name)
                        .or_default()
                        .push(error.to_string());
                }
            }
        }

        let target_names = targets.iter().cloned().collect::<Vec<_>>();
        let mut stopped = Vec::with_capacity(targets.len());
        let mut failed = Vec::new();
        for name in targets {
            if let Some(mut messages) = failures.remove(&name) {
                messages.sort();
                messages.dedup();
                failed.push(StopFailure {
                    network_name: name,
                    message: messages.join("; "),
                });
            } else {
                stopped.push(name);
            }
        }

        let mut cleanup = self.inspect_cleanup(&target_names).await?;
        cleanup.runtime_outcomes = runtime_outcomes;
        self.publish_stop_lifecycle(&failed).await;
        self.refresh_local_exit_capability_state_with_deadline(deadline)
            .await;
        Ok(StopSummary {
            stopped,
            failed,
            cleanup,
        })
    }

    async fn restart(
        &mut self,
        networks: Vec<String>,
        all: bool,
    ) -> Result<RestartSummary, RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        let deadline = Instant::now() + self.timeouts.restart;
        let targets = if all {
            self.sessions
                .keys()
                .chain(self.cleanup_failures.keys())
                .chain(self.completed_cleanup.keys())
                .cloned()
                .collect::<BTreeSet<_>>()
        } else {
            let requested = networks.into_iter().collect::<BTreeSet<_>>();
            let missing = requested
                .iter()
                .filter(|name| {
                    !self.sessions.contains_key(*name)
                        && !self.cleanup_failures.contains_key(*name)
                        && !self.completed_cleanup.contains_key(*name)
                })
                .cloned()
                .collect::<Vec<_>>();
            if !missing.is_empty() {
                return Err(RuntimeControlError::NotFound(format!(
                    "网络未运行，无法重启: {}",
                    missing.join(", ")
                )));
            }
            requested
        };

        if targets.is_empty() {
            return Ok(RestartSummary::default());
        }
        let names = targets.into_iter().collect::<Vec<_>>();

        // Load and validate every target before changing the live runtime. A
        // malformed persisted file therefore leaves the old sessions untouched.
        let plan = NodeRuntimePlan::load(&self.configs, NodeNetworkSelection::Named(names.clone()))
            .map_err(|error| {
                RuntimeControlError::Persistence(format!(
                    "restart/{}: 加载重启配置失败，现有运行态未改变: {error:#}",
                    RestartPhase::PersistLoad.as_str()
                ))
            })?;
        if Instant::now() >= deadline {
            return Err(RuntimeControlError::Timeout(
                "restart/timeout: 在 persist_load 阶段超过期限".into(),
            ));
        }

        let mut summary = RestartSummary {
            requested: names.len(),
            ..RestartSummary::default()
        };
        let stopped_summary = self
            .stop_until(names.clone(), false, false, deadline)
            .await?;
        let mut stopped = stopped_summary
            .stopped
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        for failure in stopped_summary.failed {
            summary.failed.push(RestartFailure {
                network_name: failure.network_name,
                phase: RestartPhase::Stop,
                message: failure.message,
                stage: None,
                problem: None,
            });
        }

        summary.cleanup = self.inspect_cleanup(&names).await?;
        summary.cleanup.runtime_outcomes = stopped_summary.cleanup.runtime_outcomes;
        for name in &names {
            if !summary.cleanup.blocks_restart(name) {
                continue;
            }
            stopped.remove(name);
            summary
                .failed
                .retain(|failure| failure.network_name != *name);
            summary.failed.push(RestartFailure {
                network_name: name.clone(),
                phase: RestartPhase::Cleanup,
                message: cleanup_block_message(&summary.cleanup, name),
                stage: None,
                problem: None,
            });
        }

        for spec in plan.into_networks() {
            let network_name = spec.name.clone();
            if !stopped.contains(&network_name) {
                continue;
            }
            match self.start_spec_until(spec, deadline).await {
                Ok(()) => summary.restarted.push(network_name),
                Err(error) => summary.failed.push(RestartFailure {
                    network_name,
                    phase: RestartPhase::Start,
                    message: error.to_string(),
                    stage: error.network_setup_stage(),
                    problem: error.platform_problem(),
                }),
            }
        }

        self.publish_restart_lifecycle(&summary).await;
        Ok(summary)
    }

    async fn rebuild_tun(
        &mut self,
        network_name: String,
    ) -> Result<RestartSummary, RuntimeControlError> {
        let capabilities = self.state.snapshot().await.tun_capabilities;
        if !capabilities.can_rebuild {
            let reason = capabilities
                .blocking_reason()
                .unwrap_or(crate::tun::TunCapabilityReason::Unknown);
            let stage = reason.network_setup_stage();
            return Err(RuntimeControlError::NetworkSetup {
                stage,
                message: stage.fallback_message().into(),
            });
        }

        self.restart(vec![network_name], false).await
    }

    async fn cleanup_residuals(
        &mut self,
        networks: Vec<String>,
        all: bool,
    ) -> Result<StopSummary, RuntimeControlError> {
        self.reconcile_finished_sessions().await;
        let requested = networks.into_iter().collect::<BTreeSet<_>>();
        let targets = if all {
            self.retained_owners
                .keys()
                .chain(self.cleanup_failures.keys())
                .cloned()
                .collect::<BTreeSet<_>>()
        } else {
            let running = requested
                .iter()
                .filter(|name| self.sessions.contains_key(*name))
                .cloned()
                .collect::<Vec<_>>();
            if !running.is_empty() {
                return Err(RuntimeControlError::Conflict(format!(
                    "以下网络仍在运行，必须先等待运行会话退出再清理残留: {}",
                    running.join(", ")
                )));
            }
            let missing = requested
                .iter()
                .filter(|name| {
                    !self.retained_owners.contains_key(*name)
                        && !self.cleanup_failures.contains_key(*name)
                })
                .cloned()
                .collect::<Vec<_>>();
            if !missing.is_empty() {
                return Err(RuntimeControlError::NotFound(format!(
                    "以下网络没有可重试的运行时残留所有者: {}",
                    missing.join(", ")
                )));
            }
            requested
        };

        let deadline = Instant::now() + self.timeouts.stop;
        let target_names = targets.iter().cloned().collect::<Vec<_>>();
        let mut cleaned = BTreeSet::new();
        let mut failed = Vec::new();
        let mut runtime_outcomes = BTreeMap::new();

        for network_name in targets {
            if self.sessions.contains_key(&network_name) {
                failed.push(StopFailure {
                    network_name: network_name.clone(),
                    message: "运行会话尚未退出，拒绝绕过会话所有权直接清理残留".into(),
                });
                continue;
            }
            let Some(owner) = self.retained_owners.get_mut(&network_name) else {
                let message = self.cleanup_failures.get(&network_name).map_or_else(
                    || "运行时资源所有者已丢失，无法安全重试清理".into(),
                    |outcome| {
                        format!(
                            "运行时资源所有者已丢失，进程重启后不可恢复；最后结果: {}",
                            outcome.summary()
                        )
                    },
                );
                failed.push(StopFailure {
                    network_name: network_name.clone(),
                    message,
                });
                continue;
            };

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                failed.push(StopFailure {
                    network_name: network_name.clone(),
                    message: "cleanup/timeout: 在清理该网络前已超过期限".into(),
                });
                continue;
            }

            let (outcome, timed_out) = match timeout(remaining, owner.shutdown()).await {
                Ok(outcome) => (outcome, false),
                Err(_) => {
                    let mut outcome = RuntimeCleanupOutcome::default();
                    outcome.record(
                        "运行时清理",
                        CleanupStatus::Deferred("重试在停止期限内未完成".into()),
                    );
                    (outcome, true)
                }
            };
            runtime_outcomes.insert(network_name.clone(), outcome.clone());
            if outcome.is_clean() {
                self.retained_owners.remove(&network_name);
                self.cleanup_failures.remove(&network_name);
                self.completed_cleanup.insert(network_name.clone(), outcome);
                cleaned.insert(network_name);
            } else {
                self.cleanup_failures
                    .insert(network_name.clone(), outcome.clone());
                self.completed_cleanup.remove(&network_name);
                failed.push(StopFailure {
                    network_name: network_name.clone(),
                    message: if timed_out {
                        format!("cleanup/timeout: 资源清理重试未完成: {}", outcome.summary())
                    } else {
                        format!("资源清理重试未完成: {}", outcome.summary())
                    },
                });
                self.mark_network_status(Some(&network_name), NodeNetworkStatus::Failed)
                    .await;
            }
        }

        self.finish_clean_networks(&cleaned).await;
        let mut cleanup = self.inspect_cleanup(&target_names).await?;
        cleanup.runtime_outcomes = runtime_outcomes;
        self.publish_dynamic_lifecycle().await;
        Ok(StopSummary {
            stopped: cleaned.into_iter().collect(),
            failed,
            cleanup,
        })
    }

    async fn diagnostics_cancellable(
        &mut self,
        cancel: watch::Receiver<bool>,
    ) -> Result<NodeDiagnosticsSnapshot, RuntimeControlError> {
        let result =
            run_diagnostic_collection(self.timeouts.diagnostics, cancel, self.diagnostics()).await;

        // Diagnostics currently use only in-memory snapshots. Keep this explicit
        // completion step so cancellation and timeout cannot mark an operation
        // terminal before actor-owned collection state has been released.
        self.finish_diagnostic_run().await;
        result
    }

    async fn finish_diagnostic_run(&mut self) {
        self.reconcile_finished_sessions().await;
    }

    async fn diagnostics(&mut self) -> Result<NodeDiagnosticsSnapshot, RuntimeControlError> {
        let started_at_unix_ms = unix_time_ms();
        let diagnostic_id = next_diagnostic_id(started_at_unix_ms);
        self.reconcile_finished_sessions().await;
        let lifecycle = self.lifecycle.snapshot().await;
        let snapshot = self.state.snapshot().await;
        let mut names = self
            .sessions
            .keys()
            .chain(self.retained_owners.keys())
            .chain(self.cleanup_failures.keys())
            .chain(self.completed_cleanup.keys())
            .cloned()
            .collect::<BTreeSet<_>>();
        names.extend(
            self.registry
                .get_all()
                .await
                .into_iter()
                .map(|session| session.network_name),
        );
        names.extend(snapshot.networks.iter().map(|network| network.name.clone()));
        names.extend(
            snapshot
                .configuration
                .networks
                .iter()
                .map(|network| network.network_name.clone()),
        );
        names.extend(snapshot.peers.iter().map(|peer| peer.network_name.clone()));
        names.extend(
            self.services
                .list()
                .await
                .map_err(map_service_error)?
                .into_iter()
                .map(|service| service.network_name),
        );
        let names = names.into_iter().collect::<Vec<_>>();
        let mut cleanup = self.inspect_cleanup(&names).await?;
        let mut outcomes = self.completed_cleanup.clone();
        outcomes.extend(self.cleanup_failures.clone());
        cleanup.runtime_outcomes = outcomes;

        let retained_owner_networks = self.retained_owners.keys().cloned().collect::<Vec<_>>();
        let cleanup_candidate_networks = self
            .retained_owners
            .keys()
            .chain(self.cleanup_failures.keys())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let residue = cleanup.to_public();
        let checks = build_diagnostic_checks(&snapshot, &residue, started_at_unix_ms);
        let recovery_actions = diagnostic_recovery_actions(&checks, &residue);
        let protected_networks = snapshot
            .networks
            .iter()
            .filter(|network| {
                matches!(
                    network.status,
                    NodeNetworkStatus::Online | NodeNetworkStatus::Degraded
                )
            })
            .map(|network| network.name.as_str())
            .collect::<BTreeSet<_>>();
        let protected_interfaces = self
            .sessions
            .iter()
            .filter(|(network_name, _)| protected_networks.contains(network_name.as_str()))
            .map(|(_, session)| session.tun_name.clone())
            .collect::<Vec<_>>();
        let leak_detection = collect_leak_detection(
            LeakDetectionContext::new(
                snapshot.traffic_session.state == TrafficProtectionState::Protected,
                protected_interfaces,
            ),
            unix_time_ms(),
        )
        .await;
        let completed_at_unix_ms = unix_time_ms();
        let exit_health = build_exit_health_snapshot(
            &snapshot,
            &leak_detection,
            started_at_unix_ms,
            completed_at_unix_ms,
        );
        let exit_health_assessment = exit_health.assess(completed_at_unix_ms);
        let leak_detection_assessment = leak_detection.assess(completed_at_unix_ms);
        let sanitized_report = build_sanitized_diagnostic_report(
            &diagnostic_id,
            started_at_unix_ms,
            completed_at_unix_ms,
            false,
            &checks,
            &exit_health,
            &leak_detection,
            &recovery_actions,
            &residue,
        );
        Ok(NodeDiagnosticsSnapshot {
            diagnostic_id,
            started_at_unix_ms,
            completed_at_unix_ms,
            timed_out: false,
            lifecycle,
            retained_owner_networks,
            cleanup_candidate_networks,
            residue,
            checks,
            exit_health,
            exit_health_assessment,
            leak_detection,
            leak_detection_assessment,
            recovery_actions,
            sanitized_report,
        })
    }

    async fn finish_clean_networks(&self, clean_networks: &BTreeSet<String>) {
        if clean_networks.is_empty() {
            return;
        }
        join_all(
            clean_networks
                .iter()
                .map(|name| self.registry.unregister(name)),
        )
        .await;
        self.state
            .update(|snapshot| {
                for network in snapshot
                    .networks
                    .iter_mut()
                    .filter(|network| clean_networks.contains(network.name.as_str()))
                {
                    network.status = NodeNetworkStatus::Offline;
                    network.assigned_ipv6 = None;
                    network.assigned_ipv4 = None;
                    network.p2p_listen_addr = None;
                    network.uptime_secs = 0;
                    network.peer_count = 0;
                }
                snapshot
                    .peers
                    .retain(|peer| !clean_networks.contains(peer.network_name.as_str()));
                for summary in snapshot
                    .routing_summaries
                    .iter_mut()
                    .filter(|summary| clean_networks.contains(summary.network_name.as_str()))
                {
                    summary.status = NodeRoutingSummaryStatus::Stale;
                    summary.problem = Some(routing_problem(
                        &summary.network_name,
                        "runtime.routing.problem.stopped",
                        NodeProblemCode::Unavailable,
                        format!(
                            "网络 [{}] 已停止，最后一次成功路由应用不再生效",
                            summary.network_name
                        ),
                    ));
                }
            })
            .await;
    }

    async fn inspect_cleanup(
        &self,
        names: &[String],
    ) -> Result<RuntimeCleanupReport, RuntimeControlError> {
        let name_set = names.iter().map(String::as_str).collect::<BTreeSet<_>>();
        let listener_names = self
            .registry
            .get_all()
            .await
            .iter()
            .filter(|session| name_set.contains(session.network_name.as_str()))
            .map(|session| session.network_name.clone())
            .collect::<BTreeSet<_>>();
        let peer_names = self
            .state
            .snapshot()
            .await
            .peers
            .iter()
            .filter(|peer| name_set.contains(peer.network_name.as_str()))
            .map(|peer| peer.network_name.clone())
            .collect::<BTreeSet<_>>();
        let session_names = names
            .iter()
            .filter(|name| self.sessions.contains_key(*name))
            .cloned()
            .collect::<BTreeSet<_>>();
        let embedded_services = self
            .services
            .list()
            .await
            .map_err(map_service_error)?
            .iter()
            .filter(|service| name_set.contains(service.network_name.as_str()))
            .count();
        let residual_networks = session_names
            .iter()
            .chain(listener_names.iter())
            .chain(peer_names.iter())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok(RuntimeCleanupReport {
            sessions_remaining: session_names.len(),
            listeners_remaining: listener_names.len(),
            peers_remaining: peer_names.len(),
            embedded_services_remaining: embedded_services,
            configuration_retained: names.iter().all(|name| self.configs.network_exists(name)),
            runtime_outcomes: self
                .cleanup_failures
                .iter()
                .filter(|(name, _)| name_set.contains(name.as_str()))
                .map(|(name, outcome)| (name.clone(), outcome.clone()))
                .collect(),
            residual_networks,
        })
    }

    async fn shutdown(&mut self) -> Result<StopSummary, RuntimeControlError> {
        let summary = self.stop(Vec::new(), true).await?;
        if !summary.is_success() && self.launcher.is_embedded() {
            return Ok(summary);
        }
        match self.services.shutdown().await {
            Ok(_) | Err(EmbeddedServiceError::ActorClosed) => Ok(summary),
            Err(error) => Err(map_service_error(error)),
        }
    }

    async fn reconcile_finished_sessions(&mut self) {
        let finished = self
            .sessions
            .iter()
            .filter(|(_, session)| session.handle.is_finished())
            .map(|(network_name, _)| network_name.clone())
            .collect::<Vec<_>>();

        let had_finished_sessions = !finished.is_empty();
        for network_name in finished {
            let Some(session) = self.sessions.remove(&network_name) else {
                continue;
            };
            match session.handle.await {
                Ok(exit) if exit.cleanup.is_clean() => {
                    self.cleanup_failures.remove(&network_name);
                    self.retained_owners.remove(&network_name);
                    self.completed_cleanup
                        .insert(network_name.clone(), exit.cleanup);
                    self.registry.unregister(&network_name).await;
                }
                Ok(exit) => {
                    if let Some(owner) = exit.retained_owner {
                        self.retained_owners.insert(network_name.clone(), owner);
                    }
                    self.completed_cleanup.remove(&network_name);
                    self.cleanup_failures
                        .insert(network_name.clone(), exit.cleanup);
                    self.mark_network_status(Some(&network_name), NodeNetworkStatus::Failed)
                        .await;
                }
                Err(error) => {
                    let message = format!(
                        "网络 [{network_name}] 的运行时任务异常退出，清理结果未知: {error}"
                    );
                    let mut outcome = RuntimeCleanupOutcome::default();
                    outcome.record("运行时清理", CleanupStatus::Unknown(message));
                    self.completed_cleanup.remove(&network_name);
                    self.cleanup_failures.insert(network_name.clone(), outcome);
                    self.mark_network_status(Some(&network_name), NodeNetworkStatus::Failed)
                        .await;
                }
            }
        }
        if had_finished_sessions {
            self.sync_live_tun_names();
            self.refresh_local_exit_capability_state().await;
        }
    }

    async fn remove_created_network_persistence(&self, network_name: &str) {
        if let Ok(Some(joined)) = self
            .configs
            .joined_membership_for_network_name(network_name)
        {
            let _ = self
                .configs
                .remove_joined_membership(joined.membership.network_id.as_str());
        }
        let _ = self.configs.delete_network(network_name);
    }

    async fn rollback_created_network(&mut self, network_name: &str) {
        self.remove_created_network_persistence(network_name).await;
        self.stop_embedded_service(network_name).await;
        self.forget_network(network_name).await;
    }

    async fn rollback_created_network_after_service_failure(&mut self, network_name: &str) {
        self.remove_created_network_persistence(network_name).await;
        if let Err(error) = self.services.stop(network_name).await {
            if !matches!(error, EmbeddedServiceError::NotFound(_)) {
                tracing::warn!("网络 [{network_name}] 内嵌服务启动失败后的清理失败: {error}");
            }
        }
        self.forget_network(network_name).await;
        self.mark_embedded_service_status(network_name, NodeEmbeddedServiceStatus::Failed)
            .await;
    }

    async fn stop_embedded_service(&self, network_name: &str) {
        self.mark_embedded_service_status(network_name, NodeEmbeddedServiceStatus::Stopping)
            .await;
        match self.services.stop(network_name).await {
            Ok(_) | Err(EmbeddedServiceError::NotFound(_)) => {
                self.mark_embedded_service_status(network_name, NodeEmbeddedServiceStatus::Stopped)
                    .await;
            }
            Err(error) => {
                self.mark_embedded_service_status(network_name, NodeEmbeddedServiceStatus::Failed)
                    .await;
                tracing::warn!("网络 [{network_name}] 内嵌服务停止失败: {error}");
            }
        }
    }

    async fn forget_network(&self, network_name: &str) {
        self.state
            .update(|snapshot| {
                snapshot
                    .networks
                    .retain(|network| network.name != network_name);
                snapshot
                    .configuration
                    .networks
                    .retain(|network| network.network_name != network_name);
                snapshot
                    .memberships
                    .retain(|membership| membership.network_name != network_name);
                snapshot
                    .embedded_services
                    .retain(|service| service.network_name != network_name);
                snapshot
                    .peers
                    .retain(|peer| peer.network_name != network_name);
                snapshot
                    .routing_summaries
                    .retain(|summary| summary.network_name != network_name);
                if snapshot
                    .last_error
                    .as_ref()
                    .is_some_and(|problem| problem.network_name.as_deref() == Some(network_name))
                {
                    snapshot.last_error = None;
                }
            })
            .await;
    }

    async fn record_launch_failure(&self, network_name: &str, error: &RuntimeControlError) {
        self.mark_network_status(Some(network_name), NodeNetworkStatus::Failed)
            .await;
        self.state
            .update(|snapshot| {
                snapshot.last_error =
                    Some(runtime_control_problem(error).for_network(network_name));
            })
            .await;
        self.record_routing_problem(
            network_name,
            NodeRoutingSummaryStatus::ApplyFailed,
            "runtime.routing.problem.start_failed",
            NodeProblemCode::Unavailable,
            format!("网络 [{network_name}] 路由运行时启动失败，未发布生效中的策略"),
        )
        .await;
    }

    async fn record_identity(&self, identity: NodeIdentitySnapshot) {
        if let Some(existing) = self.state.snapshot().await.identity {
            if conflicting_identity_binding(&existing, &identity) {
                tracing::warn!(
                    "节点运行时检测到不同的网络身份，共享节点快照继续使用首次加载的身份"
                );
            }
            return;
        }

        self.state
            .update(|snapshot| {
                if snapshot.identity.is_none() {
                    snapshot.identity = Some(identity);
                }
            })
            .await;
    }

    async fn record_running_embedded_service(&self, service: &EmbeddedServiceSnapshot) {
        let snapshot = NodeEmbeddedServiceSnapshot::running_from_embedded(service);
        let network_name = snapshot.network_name.clone();
        let relay_status = snapshot.relay_status;
        self.state
            .update(|state| {
                if let Some(existing) = state
                    .embedded_services
                    .iter_mut()
                    .find(|existing| existing.network_name == snapshot.network_name)
                {
                    *existing = snapshot;
                } else {
                    state.embedded_services.push(snapshot);
                }
                state
                    .embedded_services
                    .sort_by(|left, right| left.network_name.cmp(&right.network_name));
            })
            .await;
        self.events.publish(NodeEventKind::EmbeddedServiceChanged {
            network_name: network_name.clone(),
            status: NodeEmbeddedServiceStatus::Running,
        });
        self.events.publish(NodeEventKind::RelayChanged {
            network_name,
            status: relay_status,
        });
    }

    async fn mark_embedded_service_status(
        &self,
        network_name: &str,
        status: NodeEmbeddedServiceStatus,
    ) {
        let relay_status = match status {
            NodeEmbeddedServiceStatus::Starting => NodeEmbeddedServiceStatus::Starting,
            NodeEmbeddedServiceStatus::Stopping => NodeEmbeddedServiceStatus::Stopping,
            NodeEmbeddedServiceStatus::Failed => NodeEmbeddedServiceStatus::Failed,
            NodeEmbeddedServiceStatus::Running | NodeEmbeddedServiceStatus::Stopped => status,
        };
        let snapshot = NodeEmbeddedServiceSnapshot {
            network_name: network_name.to_string(),
            status,
            signaling_addr: None,
            relay_status,
            relay_addr: None,
            relay_health: None,
            relay_authorization: None,
            relay_governance: None,
            coordinator_candidates: None,
            public_coordinator_url: None,
        };
        self.state
            .update(|state| {
                if let Some(existing) = state
                    .embedded_services
                    .iter_mut()
                    .find(|existing| existing.network_name == snapshot.network_name)
                {
                    *existing = snapshot;
                } else {
                    state.embedded_services.push(snapshot);
                }
                state
                    .embedded_services
                    .sort_by(|left, right| left.network_name.cmp(&right.network_name));
            })
            .await;
        self.events.publish(NodeEventKind::EmbeddedServiceChanged {
            network_name: network_name.to_string(),
            status,
        });
        self.events.publish(NodeEventKind::RelayChanged {
            network_name: network_name.to_string(),
            status: relay_status,
        });
    }

    /// Project only a Relay lifecycle transition. Embedded signaling remains
    /// independently observable and is deliberately not republished here.
    async fn record_embedded_relay_status(
        &self,
        network_name: &str,
        status: NodeEmbeddedServiceStatus,
        relay_addr: Option<SocketAddr>,
    ) {
        self.record_embedded_relay_projection(network_name, status, relay_addr, None, None, None)
            .await;
    }

    async fn record_embedded_relay_snapshot(&self, service: &EmbeddedServiceSnapshot) {
        let relay_status = match service.relay_health.as_ref().map(|health| health.lifecycle) {
            Some(fuckipv6_common::domain::RelayLifecycleState::Running) => {
                NodeEmbeddedServiceStatus::Running
            }
            Some(fuckipv6_common::domain::RelayLifecycleState::Starting) => {
                NodeEmbeddedServiceStatus::Starting
            }
            Some(fuckipv6_common::domain::RelayLifecycleState::Stopping) => {
                NodeEmbeddedServiceStatus::Stopping
            }
            Some(
                fuckipv6_common::domain::RelayLifecycleState::Failed
                | fuckipv6_common::domain::RelayLifecycleState::Unsupported,
            ) => NodeEmbeddedServiceStatus::Failed,
            Some(fuckipv6_common::domain::RelayLifecycleState::Stopped) => {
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
        self.record_embedded_relay_projection(
            &service.network_name,
            relay_status,
            service.relay_addr,
            service.relay_health.clone(),
            service.relay_authorization.clone(),
            service.relay_governance.clone(),
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_embedded_relay_projection(
        &self,
        network_name: &str,
        status: NodeEmbeddedServiceStatus,
        relay_addr: Option<SocketAddr>,
        relay_health: Option<RelayHealthSnapshot>,
        relay_authorization: Option<RelayAuthorizationAuditSnapshot>,
        relay_governance: Option<RelayGovernanceAuditSnapshot>,
    ) {
        let mut updated = false;
        self.state
            .update(|state| {
                if let Some(existing) = state
                    .embedded_services
                    .iter_mut()
                    .find(|existing| existing.network_name == network_name)
                {
                    existing.relay_status = status;
                    existing.relay_addr = relay_addr;
                    existing.relay_health = relay_health;
                    existing.relay_authorization = relay_authorization;
                    existing.relay_governance = relay_governance;
                    updated = true;
                }
            })
            .await;
        if updated {
            self.events.publish(NodeEventKind::RelayChanged {
                network_name: network_name.to_string(),
                status,
            });
        } else {
            tracing::warn!("网络 [{network_name}] 缺少内嵌服务快照，未发布 Relay 状态事件");
        }
    }

    async fn publish_started_routing(&self, config: &NodeNetworkConfigSnapshot) -> bool {
        let mut published = false;
        self.state
            .update(|snapshot| {
                let has_config = snapshot
                    .configuration
                    .networks
                    .iter()
                    .any(|network| network.network_name == config.network_name);
                let has_runtime = snapshot
                    .networks
                    .iter()
                    .any(|network| network.name == config.network_name);
                if !has_config || !has_runtime {
                    return;
                }
                replace_routing_summary(
                    snapshot,
                    routing_summary_with_status(
                        snapshot,
                        config,
                        NodeRoutingSummaryStatus::Current,
                        None,
                    ),
                );
                published = true;
            })
            .await;
        published
    }

    async fn record_routing_problem(
        &self,
        network_name: &str,
        status: NodeRoutingSummaryStatus,
        message_key: &'static str,
        code: NodeProblemCode,
        message: impl Into<String>,
    ) {
        let problem = routing_problem(network_name, message_key, code, message);
        self.state
            .update(|snapshot| {
                let config = snapshot
                    .configuration
                    .networks
                    .iter()
                    .find(|config| config.network_name == network_name)
                    .cloned();
                if let Some(config) = config {
                    replace_routing_summary(
                        snapshot,
                        routing_summary_with_status(snapshot, &config, status, Some(problem)),
                    );
                } else if let Some(summary) = snapshot
                    .routing_summaries
                    .iter_mut()
                    .find(|summary| summary.network_name == network_name)
                {
                    summary.status = status;
                    summary.problem = Some(problem);
                }
            })
            .await;
    }

    async fn record_network_config(&self, config: NodeNetworkConfigSnapshot) {
        self.state
            .update(|snapshot| {
                if let Some(existing) = snapshot
                    .configuration
                    .networks
                    .iter_mut()
                    .find(|existing| existing.network_name == config.network_name)
                {
                    *existing = config;
                } else {
                    snapshot.configuration.networks.push(config);
                }
            })
            .await;
    }

    async fn publish_role_projection(
        &self,
        config: NodeNetworkConfigSnapshot,
        roles: Vec<NodeNetworkRole>,
    ) -> bool {
        let mut published = false;
        self.state
            .update(|snapshot| {
                let has_config = snapshot
                    .configuration
                    .networks
                    .iter()
                    .any(|network| network.network_name == config.network_name);
                let has_runtime = snapshot
                    .networks
                    .iter()
                    .any(|network| network.name == config.network_name);
                if !has_config || !has_runtime {
                    return;
                }

                if let Some(existing) = snapshot
                    .configuration
                    .networks
                    .iter_mut()
                    .find(|network| network.network_name == config.network_name)
                {
                    *existing = config.clone();
                }
                if let Some(existing) = snapshot
                    .networks
                    .iter_mut()
                    .find(|network| network.name == config.network_name)
                {
                    existing.roles = roles.clone();
                }
                replace_routing_summary(
                    snapshot,
                    routing_summary_with_status(
                        snapshot,
                        &config,
                        NodeRoutingSummaryStatus::Current,
                        None,
                    ),
                );
                published = true;
            })
            .await;
        published
    }

    /// Update only the runtime role projection for capabilities whose owner
    /// intent is not represented by the Exit routing configuration.
    async fn publish_network_roles(&self, network_name: &str, roles: Vec<NodeNetworkRole>) -> bool {
        let mut published = false;
        self.state
            .update(|snapshot| {
                if let Some(existing) = snapshot
                    .networks
                    .iter_mut()
                    .find(|network| network.name == network_name)
                {
                    existing.roles = roles;
                    published = true;
                }
            })
            .await;
        published
    }

    async fn restore_role_projection(
        &self,
        config: NodeNetworkConfigSnapshot,
        roles: Vec<NodeNetworkRole>,
    ) {
        let network_name = config.network_name.clone();
        self.state
            .update(|snapshot| {
                if let Some(existing) = snapshot
                    .configuration
                    .networks
                    .iter_mut()
                    .find(|network| network.network_name == network_name)
                {
                    *existing = config;
                } else {
                    snapshot.configuration.networks.push(config);
                }
                if let Some(existing) = snapshot
                    .networks
                    .iter_mut()
                    .find(|network| network.name == network_name)
                {
                    existing.roles = roles;
                }
            })
            .await;
    }

    async fn record_network(&self, network: NodeNetworkSnapshot) {
        let network_name = network.name.clone();
        let status = network.status;
        self.state
            .update(|snapshot| {
                if let Some(existing) = snapshot
                    .networks
                    .iter_mut()
                    .find(|existing| existing.name == network.name)
                {
                    *existing = network;
                } else {
                    snapshot.networks.push(network);
                }
            })
            .await;
        self.events.publish(NodeEventKind::NetworkChanged {
            network_name,
            status,
        });
    }

    async fn record_membership(
        &self,
        joined: &JoinedNetworkMembership,
        runtime: Option<NodeNetworkStatus>,
    ) {
        let membership = network_membership_snapshot(joined, runtime);
        self.state
            .update(|snapshot| {
                snapshot
                    .memberships
                    .retain(|existing| existing.network_id != membership.network_id);
                snapshot.memberships.push(membership);
                snapshot
                    .memberships
                    .sort_by(|left, right| left.network_name.cmp(&right.network_name));
            })
            .await;
    }

    async fn mark_network_status(&self, network_name: Option<&str>, status: NodeNetworkStatus) {
        let snapshot = self
            .state
            .update(|snapshot| {
                if status == NodeNetworkStatus::Offline {
                    snapshot
                        .peers
                        .retain(|peer| network_name.is_none_or(|name| peer.network_name != name));
                }
                for network in &mut snapshot.networks {
                    if network_name.is_none_or(|name| network.name == name) {
                        network.status = status;
                        if status == NodeNetworkStatus::Offline {
                            network.peer_count = 0;
                        }
                    }
                }
            })
            .await;
        for network in snapshot.networks.iter().filter(|network| {
            network_name.is_none_or(|name| network.name == name) && network.status == status
        }) {
            self.events.publish(NodeEventKind::NetworkChanged {
                network_name: network.name.clone(),
                status,
            });
        }
    }

    async fn publish_dynamic_lifecycle(&self) {
        if self.lifecycle.snapshot().await.phase != NodePhase::Running {
            return;
        }
        let configured = self
            .configs
            .list_networks()
            .map_or(0, |networks| networks.len());
        let snapshot = self.state.snapshot().await;
        let failed = snapshot
            .networks
            .iter()
            .filter(|network| network.status == NodeNetworkStatus::Failed)
            .map(|network| network.name.clone())
            .collect();
        let lifecycle = self
            .lifecycle
            .running_with_configuration(configured, self.sessions.len(), failed)
            .await;
        self.state.set_lifecycle(lifecycle).await;
    }

    async fn publish_restart_lifecycle(&self, summary: &RestartSummary) {
        let failed = summary
            .failed
            .iter()
            .map(|failure| failure.network_name.clone())
            .collect();
        let lifecycle = self
            .lifecycle
            .running_with_configuration(summary.requested, self.sessions.len(), failed)
            .await;
        self.state.set_lifecycle(lifecycle).await;
    }

    async fn publish_stop_lifecycle(&self, failures: &[StopFailure]) {
        if self.lifecycle.snapshot().await.phase != NodePhase::Running {
            return;
        }
        let configured = self
            .configs
            .list_networks()
            .map_or(0, |networks| networks.len());
        let failed = failures
            .iter()
            .map(|failure| failure.network_name.clone())
            .collect();
        let lifecycle = self
            .lifecycle
            .running_with_configuration(configured, self.sessions.len(), failed)
            .await;
        self.state.set_lifecycle(lifecycle).await;
    }
}

fn conflicting_identity_binding(
    existing: &NodeIdentitySnapshot,
    incoming: &NodeIdentitySnapshot,
) -> bool {
    existing.node_id != incoming.node_id
        || existing.public_key_fingerprint != incoming.public_key_fingerprint
}

struct SessionShutdownResult {
    network_name: String,
    result: Result<NetworkRuntimeExit, RuntimeControlError>,
    retry_session: Option<NetworkRuntimeSession>,
}

async fn wait_for_session_shutdown(
    network_name: String,
    session: NetworkRuntimeSession,
    accepted: bool,
    deadline: Instant,
) -> SessionShutdownResult {
    let NetworkRuntimeSession {
        network_id,
        signaling,
        coordinator_recovery,
        coordinator_emergency,
        coordinator_continuity,
        tun_name,
        routing_control,
        shutdown,
        mut handle,
    } = session;
    if !accepted {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return SessionShutdownResult {
                network_name: network_name.clone(),
                result: Err(RuntimeControlError::Timeout(format!(
                    "stop/timeout: 网络 [{network_name}] 的关闭通道已断开且任务未退出；清理结果未知"
                ))),
                retry_session: Some(NetworkRuntimeSession {
                    network_id: network_id.clone(),
                    signaling: signaling.clone(),
                    coordinator_recovery: coordinator_recovery.clone(),
                    coordinator_emergency: coordinator_emergency.clone(),
                    coordinator_continuity: coordinator_continuity.clone(),
                    tun_name: tun_name.clone(),
                    routing_control,
                    shutdown,
                    handle,
                }),
            };
        }
        return match timeout(remaining, &mut handle).await {
            Ok(Ok(outcome)) => SessionShutdownResult {
                network_name: network_name.clone(),
                result: Ok(outcome),
                retry_session: None,
            },
            Ok(Err(error)) => SessionShutdownResult {
                network_name: network_name.clone(),
                result: Err(RuntimeControlError::Unavailable(format!(
                    "stop/task_failed: 网络 [{network_name}] 的运行时任务异常退出: {error}"
                ))),
                retry_session: None,
            },
            Err(_) => SessionShutdownResult {
                network_name: network_name.clone(),
                result: Err(RuntimeControlError::Timeout(format!(
                    "stop/timeout: 网络 [{network_name}] 的关闭通道已断开且任务未退出；清理结果未知"
                ))),
                retry_session: Some(NetworkRuntimeSession {
                    network_id: network_id.clone(),
                    signaling: signaling.clone(),
                    coordinator_recovery: coordinator_recovery.clone(),
                    coordinator_emergency: coordinator_emergency.clone(),
                    coordinator_continuity: coordinator_continuity.clone(),
                    tun_name: tun_name.clone(),
                    routing_control,
                    shutdown,
                    handle,
                }),
            },
        };
    }

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return SessionShutdownResult {
            network_name: network_name.clone(),
            result: Err(RuntimeControlError::Timeout(format!(
                "stop/timeout: 网络 [{network_name}] 未在期限内退出；清理结果未知，任务继续执行清理"
            ))),
            retry_session: Some(NetworkRuntimeSession {
                network_id: network_id.clone(),
                signaling: signaling.clone(),
                coordinator_recovery: coordinator_recovery.clone(),
                coordinator_emergency: coordinator_emergency.clone(),
                coordinator_continuity: coordinator_continuity.clone(),
                tun_name: tun_name.clone(),
                routing_control,
                shutdown,
                handle,
            }),
        };
    }

    match timeout(remaining, &mut handle).await {
        Ok(Ok(outcome)) => SessionShutdownResult {
            network_name: network_name.clone(),
            result: Ok(outcome),
            retry_session: None,
        },
        Ok(Err(error)) => SessionShutdownResult {
            network_name: network_name.clone(),
            result: Err(RuntimeControlError::Unavailable(format!(
                "stop/task_failed: 网络 [{network_name}] 的运行时任务异常退出，清理结果未知: {error}"
            ))),
            retry_session: None,
        },
        Err(_) => SessionShutdownResult {
            network_name: network_name.clone(),
            result: Err(RuntimeControlError::Timeout(format!(
                "stop/timeout: 网络 [{network_name}] 未在期限内退出；清理结果未知，任务继续执行清理"
            ))),
            retry_session: Some(NetworkRuntimeSession {
                network_id: network_id.clone(),
                signaling: signaling.clone(),
                coordinator_recovery: coordinator_recovery.clone(),
                coordinator_emergency: coordinator_emergency.clone(),
                coordinator_continuity: coordinator_continuity.clone(),
                tun_name: tun_name.clone(),
                routing_control,
                shutdown,
                handle,
            }),
        },
    }
}

async fn stop_embedded_service_until(
    services: &EmbeddedServiceManager,
    network_name: &str,
    deadline: Instant,
) -> Result<(), RuntimeControlError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(RuntimeControlError::Timeout(format!(
            "stop/timeout: 网络 [{network_name}] 的内嵌服务未在停止期限内退出"
        )));
    }

    match timeout(remaining, services.stop(network_name)).await {
        Ok(Ok(_)) | Ok(Err(EmbeddedServiceError::NotFound(_))) => Ok(()),
        Ok(Err(error)) => Err(map_service_error(error)),
        Err(_) => Err(RuntimeControlError::Timeout(format!(
            "stop/timeout: 网络 [{network_name}] 的内嵌服务未在停止期限内退出"
        ))),
    }
}

fn parse_join_target(target: &str) -> Result<(String, String), RuntimeControlError> {
    let target = target.trim();
    if target.starts_with(NetworkTicket::URI_SCHEME) {
        let ticket = NetworkTicket::parse(target).map_err(|error| {
            RuntimeControlError::Invalid(format!("解析网络邀请票据失败: {error:#}"))
        })?;
        return Ok((ticket.websocket_url(), ticket.network_name));
    }

    if target.starts_with("ws://") || target.starts_with("wss://") {
        return Ok((
            target.to_string(),
            ConfigManager::extract_network_name(target),
        ));
    }

    let coordinator_url = if target.contains(':') {
        format!("ws://{target}")
    } else {
        format!("ws://{target}:6666")
    };
    Ok((
        coordinator_url.clone(),
        ConfigManager::extract_network_name(&coordinator_url),
    ))
}

fn join_rollback_error(
    message: String,
    rollback_error: Option<RuntimeControlError>,
) -> RuntimeControlError {
    match rollback_error {
        Some(rollback_error) => RuntimeControlError::Persistence(format!(
            "{message}；且回滚未完成配置失败: {rollback_error}"
        )),
        None => RuntimeControlError::Launch(message),
    }
}

fn cleanup_block_message(report: &RuntimeCleanupReport, network_name: &str) -> String {
    let mut reasons = Vec::new();
    if report
        .residual_networks
        .iter()
        .any(|name| name == network_name)
    {
        reasons.push("仍检测到 session、listener 或 peer 残留".to_string());
    }
    if let Some(outcome) = report.runtime_outcomes.get(network_name) {
        reasons.extend(outcome.issues());
    }
    if reasons.is_empty() {
        "停止后的资源清理结果不干净".into()
    } else {
        reasons.join("; ")
    }
}

fn map_service_error(error: EmbeddedServiceError) -> RuntimeControlError {
    match error {
        EmbeddedServiceError::InvalidRequest(message) => RuntimeControlError::Invalid(message),
        EmbeddedServiceError::AlreadyRunning(name) => {
            RuntimeControlError::Conflict(format!("网络 [{name}] 的内嵌服务已在运行"))
        }
        EmbeddedServiceError::NotFound(name) => {
            RuntimeControlError::NotFound(format!("网络 [{name}] 的内嵌服务未运行"))
        }
        EmbeddedServiceError::StartFailed {
            network_name,
            message,
        } => RuntimeControlError::Launch(format!(
            "网络 [{network_name}] 的内嵌服务启动失败: {message}"
        )),
        EmbeddedServiceError::StopFailed {
            network_name,
            message,
        } => RuntimeControlError::Unavailable(format!(
            "网络 [{network_name}] 的内嵌服务停止失败: {message}"
        )),
        EmbeddedServiceError::ShutdownFailed { message } => {
            RuntimeControlError::Unavailable(format!("内嵌网络服务关闭未完全成功: {message}"))
        }
        EmbeddedServiceError::PersistenceFailed {
            network_name,
            message,
        } => RuntimeControlError::Unavailable(format!(
            "网络 [{network_name}] 的持久化管理操作失败: {message}"
        )),
        EmbeddedServiceError::OperationFailed {
            network_name,
            message,
        } => RuntimeControlError::Unavailable(format!(
            "网络 [{network_name}] 的管理操作失败: {message}"
        )),
        EmbeddedServiceError::RelayStartFailed {
            network_name,
            reason_code,
            message,
            ..
        } => RuntimeControlError::RelayLifecycleFailed {
            reason_code,
            message: format!("网络 [{network_name}] 的 Relay 启动失败: {message}"),
        },
        EmbeddedServiceError::RelayStopFailed {
            network_name,
            reason_code,
            message,
            ..
        } => RuntimeControlError::RelayLifecycleFailed {
            reason_code,
            message: format!("网络 [{network_name}] 的 Relay 停止失败: {message}"),
        },
        EmbeddedServiceError::ActorClosed => RuntimeControlError::ActorClosed,
    }
}

async fn request_runtime_routing_update(
    routing_control: &mpsc::UnboundedSender<ipc::RuntimeCommand>,
    command: &NodeUpdateRoutingCommand,
    wait: Duration,
) -> Result<ipc::RoutingUpdateResult, RuntimeRoutingRequestError> {
    let (reply, response) = oneshot::channel();
    routing_control
        .send(ipc::RuntimeCommand::UpdateRouting {
            mode: runtime_routing_mode_name(command.mode).into(),
            exit_node: command.exit_node.clone(),
            is_exit_node: command.is_exit_node,
            direct_cidrs: command.direct_cidrs.clone(),
            proxy_cidrs: command.proxy_cidrs.clone(),
            reply,
        })
        .map_err(|_| RuntimeRoutingRequestError::ControlClosed)?;

    match timeout(wait, response).await {
        Err(_) => Err(RuntimeRoutingRequestError::TimedOut(wait)),
        Ok(Err(_)) => Err(RuntimeRoutingRequestError::ResponseClosed),
        Ok(Ok(Ok(result))) => Ok(result),
        Ok(Ok(Err(error))) => Err(RuntimeRoutingRequestError::Rejected(error)),
    }
}

async fn rollback_runtime_routing(
    routing_control: &mpsc::UnboundedSender<ipc::RuntimeCommand>,
    previous: &NodeNetworkConfigSnapshot,
    wait: Duration,
) -> Result<(), RuntimeControlError> {
    let command = NodeUpdateRoutingCommand {
        network_name: previous.network_name.clone(),
        mode: previous.routing_mode,
        exit_node: previous.exit_node.clone(),
        is_exit_node: previous.exit_node_enabled,
        direct_cidrs: Some(previous.direct_cidrs.clone()),
        proxy_cidrs: Some(previous.proxy_cidrs.clone()),
    };
    request_runtime_routing_update(routing_control, &command, wait)
        .await
        .map(|_| ())
        .map_err(|error| {
            RuntimeControlError::Persistence(format!(
                "网络 [{}] 的旧路由回滚失败: {}",
                previous.network_name,
                describe_routing_request_failure(&error)
            ))
        })
}

fn describe_routing_request_failure(error: &RuntimeRoutingRequestError) -> String {
    match error {
        RuntimeRoutingRequestError::ControlClosed => "运行时控制通道已关闭".into(),
        RuntimeRoutingRequestError::TimedOut(wait) => {
            format!("等待运行时响应超时（{} 秒）", wait.as_secs_f64())
        }
        RuntimeRoutingRequestError::ResponseClosed => "运行时在完成前关闭了响应通道".into(),
        RuntimeRoutingRequestError::Rejected(message) => format!("运行时拒绝更新: {message}"),
        RuntimeRoutingRequestError::LocalExitRejected(error) => {
            format!("运行时拒绝本机 Exit 请求: {error}")
        }
    }
}

async fn request_runtime_local_exit(
    routing_control: &mpsc::UnboundedSender<ipc::RuntimeCommand>,
    enabled: bool,
    wait: Duration,
) -> Result<ipc::LocalExitRuntimeStatus, RuntimeRoutingRequestError> {
    let (reply, response) = oneshot::channel();
    routing_control
        .send(ipc::RuntimeCommand::SetLocalExitCapability { enabled, reply })
        .map_err(|_| RuntimeRoutingRequestError::ControlClosed)?;

    match timeout(wait, response).await {
        Err(_) => Err(RuntimeRoutingRequestError::TimedOut(wait)),
        Ok(Err(_)) => Err(RuntimeRoutingRequestError::ResponseClosed),
        Ok(Ok(Ok(result))) => Ok(result),
        Ok(Ok(Err(error))) => Err(RuntimeRoutingRequestError::LocalExitRejected(error)),
    }
}

async fn request_runtime_local_exit_status(
    routing_control: &mpsc::UnboundedSender<ipc::RuntimeCommand>,
    wait: Duration,
) -> Result<ipc::LocalExitRuntimeStatus, RuntimeRoutingRequestError> {
    let (reply, response) = oneshot::channel();
    routing_control
        .send(ipc::RuntimeCommand::LocalExitStatus { reply })
        .map_err(|_| RuntimeRoutingRequestError::ControlClosed)?;

    match timeout(wait, response).await {
        Err(_) => Err(RuntimeRoutingRequestError::TimedOut(wait)),
        Ok(Err(_)) => Err(RuntimeRoutingRequestError::ResponseClosed),
        Ok(Ok(Ok(result))) => Ok(result),
        Ok(Ok(Err(error))) => Err(RuntimeRoutingRequestError::LocalExitRejected(error)),
    }
}

async fn request_runtime_apply_traffic_policy(
    routing_control: &mpsc::UnboundedSender<ipc::RuntimeCommand>,
    policy: TrafficPolicy,
    wait: Duration,
) -> Result<(), RuntimeRoutingRequestError> {
    let (reply, response) = oneshot::channel();
    routing_control
        .send(ipc::RuntimeCommand::ApplyTrafficPolicy {
            policy: Box::new(policy),
            reply,
        })
        .map_err(|_| RuntimeRoutingRequestError::ControlClosed)?;

    match timeout(wait, response).await {
        Err(_) => Err(RuntimeRoutingRequestError::TimedOut(wait)),
        Ok(Err(_)) => Err(RuntimeRoutingRequestError::ResponseClosed),
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(error))) => Err(RuntimeRoutingRequestError::Rejected(error)),
    }
}

async fn request_runtime_verify_traffic_policy(
    routing_control: &mpsc::UnboundedSender<ipc::RuntimeCommand>,
    expected_revision: u64,
    expected_content_hash: ContentHash,
    wait: Duration,
) -> Result<bool, RuntimeRoutingRequestError> {
    let (reply, response) = oneshot::channel();
    routing_control
        .send(ipc::RuntimeCommand::VerifyTrafficPolicy {
            expected_revision,
            expected_content_hash,
            reply,
        })
        .map_err(|_| RuntimeRoutingRequestError::ControlClosed)?;

    match timeout(wait, response).await {
        Err(_) => Err(RuntimeRoutingRequestError::TimedOut(wait)),
        Ok(Err(_)) => Err(RuntimeRoutingRequestError::ResponseClosed),
        Ok(Ok(Ok(verified))) => Ok(verified),
        Ok(Ok(Err(error))) => Err(RuntimeRoutingRequestError::Rejected(error)),
    }
}

async fn request_runtime_traffic_policy_observation(
    routing_control: &mpsc::UnboundedSender<ipc::RuntimeCommand>,
    wait: Duration,
) -> Option<TrafficRoutingObservation> {
    let (reply, response) = oneshot::channel();
    routing_control
        .send(ipc::RuntimeCommand::TrafficPolicyObservation { reply })
        .ok()?;

    match timeout(wait, response).await {
        Ok(Ok(observation)) => Some(observation),
        _ => None,
    }
}

pub(crate) fn local_exit_unsupported_error(
    capabilities: &ExitNodeCapabilities,
) -> Option<RuntimeControlError> {
    if capabilities.supported {
        return None;
    }
    let message = if capabilities.unsupported_reasons.is_empty() {
        "当前平台缺少可用的本机 Exit 数据面能力".to_string()
    } else {
        capabilities.unsupported_explanation()
    };
    if capabilities
        .unsupported_reasons
        .contains(&ExitNodeUnsupportedReason::PrivilegesRequired)
    {
        Some(RuntimeControlError::PermissionDenied(message))
    } else {
        Some(RuntimeControlError::Unsupported(message))
    }
}

pub(crate) fn runtime_control_problem(error: &RuntimeControlError) -> NodeProblem {
    if let RuntimeControlError::Platform(problem) = error {
        return problem.clone();
    }
    NodeProblem::new(error.problem_code(), error.to_string())
        .with_message_key(error.message_key())
        .retryable(error.retryable())
}

fn local_exit_request_error(
    network_name: &str,
    error: &RuntimeRoutingRequestError,
) -> RuntimeControlError {
    match error {
        RuntimeRoutingRequestError::ControlClosed => RuntimeControlError::Unavailable(format!(
            "网络 [{network_name}] 的本机 Exit 运行时控制通道已关闭"
        )),
        RuntimeRoutingRequestError::TimedOut(wait) => RuntimeControlError::Timeout(format!(
            "网络 [{network_name}] 等待本机 Exit 启停响应超时（{} 秒）",
            wait.as_secs_f64()
        )),
        RuntimeRoutingRequestError::ResponseClosed => RuntimeControlError::Unavailable(format!(
            "网络 [{network_name}] 的运行时在完成本机 Exit 启停前关闭了响应通道"
        )),
        RuntimeRoutingRequestError::LocalExitRejected(error) => {
            local_exit_error_with_network(network_name, error.clone())
        }
        RuntimeRoutingRequestError::Rejected(message) => RuntimeControlError::Unavailable(format!(
            "网络 [{network_name}] 的运行时拒绝本机 Exit 启停: {message}"
        )),
    }
}

fn local_exit_error_with_network(
    network_name: &str,
    error: RuntimeControlError,
) -> RuntimeControlError {
    let context = format!("网络 [{network_name}] 的本机 Exit 启停");
    match error {
        RuntimeControlError::Platform(problem) => {
            RuntimeControlError::Platform(problem.for_network(network_name))
        }
        RuntimeControlError::ActorClosed => {
            RuntimeControlError::Unavailable(format!("{context}：节点运行时已关闭"))
        }
        RuntimeControlError::Invalid(message) => {
            RuntimeControlError::Invalid(format!("{context}：{message}"))
        }
        RuntimeControlError::Conflict(message) => {
            RuntimeControlError::Conflict(format!("{context}：{message}"))
        }
        RuntimeControlError::CreationConflict { reason, message } => {
            RuntimeControlError::CreationConflict {
                reason,
                message: format!("{context}：{message}"),
            }
        }
        RuntimeControlError::PermissionDenied(message) => {
            RuntimeControlError::PermissionDenied(format!("{context}：{message}"))
        }
        RuntimeControlError::Cancelled(message) => {
            RuntimeControlError::Cancelled(format!("{context}：{message}"))
        }
        RuntimeControlError::Unsupported(message) => {
            RuntimeControlError::Unsupported(format!("{context}：{message}"))
        }
        RuntimeControlError::NotFound(message) => {
            RuntimeControlError::NotFound(format!("{context}：{message}"))
        }
        RuntimeControlError::Unavailable(message) => {
            RuntimeControlError::Unavailable(format!("{context}：{message}"))
        }
        RuntimeControlError::RelayLifecycleFailed {
            reason_code,
            message,
        } => RuntimeControlError::RelayLifecycleFailed {
            reason_code,
            message: format!("{context}：{message}"),
        },
        RuntimeControlError::ResourceExhausted(message) => {
            RuntimeControlError::ResourceExhausted(format!("{context}：{message}"))
        }
        RuntimeControlError::Persistence(message) => {
            RuntimeControlError::Persistence(format!("{context}：{message}"))
        }
        RuntimeControlError::Storage(message) => {
            RuntimeControlError::Storage(format!("{context}：{message}"))
        }
        RuntimeControlError::Launch(message) => {
            RuntimeControlError::Launch(format!("{context}：{message}"))
        }
        RuntimeControlError::NetworkSetup { stage, message } => RuntimeControlError::NetworkSetup {
            stage,
            message: format!("{context}：{message}"),
        },
        RuntimeControlError::Timeout(message) => {
            RuntimeControlError::Timeout(format!("{context}：{message}"))
        }
        RuntimeControlError::JoinRequest {
            code,
            message_key,
            message,
        } => RuntimeControlError::JoinRequest {
            code,
            message_key,
            message: format!("{context}：{message}"),
        },
        RuntimeControlError::Invitation {
            code,
            message_key,
            message,
        } => RuntimeControlError::Invitation {
            code,
            message_key,
            message: format!("{context}：{message}"),
        },
        RuntimeControlError::CoordinatorCandidate {
            code,
            message_key,
            message,
        } => RuntimeControlError::CoordinatorCandidate {
            code,
            message_key,
            message: format!("{context}：{message}"),
        },
        RuntimeControlError::AdminRecovery {
            code,
            message_key,
            message,
        } => RuntimeControlError::AdminRecovery {
            code,
            message_key,
            message: format!("{context}：{message}"),
        },
    }
}

fn local_exit_request_results(
    results: Vec<(
        String,
        Result<ipc::LocalExitRuntimeStatus, RuntimeRoutingRequestError>,
    )>,
) -> (Vec<ipc::LocalExitRuntimeStatus>, Option<NodeProblem>) {
    let mut statuses = Vec::with_capacity(results.len());
    let mut problem = None;
    for (network_name, result) in results {
        match result {
            Ok(status) => statuses.push(status),
            Err(error) if problem.is_none() => {
                let error = local_exit_request_error(&network_name, &error);
                problem = Some(runtime_control_problem(&error));
            }
            Err(_) => {}
        }
    }
    (statuses, problem)
}

fn local_exit_results_are_draining(
    results: &[(
        String,
        Result<ipc::LocalExitRuntimeStatus, RuntimeRoutingRequestError>,
    )],
) -> bool {
    results.iter().any(|(_, result)| {
        result.as_ref().is_ok_and(|status| {
            matches!(
                status.stage,
                ipc::LocalExitRuntimeStage::Draining | ipc::LocalExitRuntimeStage::Cleaning
            )
        })
    })
}

fn local_exit_capability_from_statuses(
    owner_exit_enabled: bool,
    statuses: &[ipc::LocalExitRuntimeStatus],
    problem: Option<NodeProblem>,
) -> LocalExitCapabilitySnapshot {
    let network_allowed = statuses.iter().any(|status| status.network_allowed);
    let effective = statuses
        .iter()
        .filter(|status| status.effective)
        .collect::<Vec<_>>();
    let healthy = !effective.is_empty() && effective.iter().all(|status| status.healthy);
    let active_clients = statuses.iter().fold(0u32, |total, status| {
        total.saturating_add(status.active_clients)
    });
    let total_clients = statuses.iter().fold(0u64, |total, status| {
        total.saturating_add(status.total_clients)
    });
    let draining = statuses
        .iter()
        .any(|status| status.stage == ipc::LocalExitRuntimeStage::Draining);
    let cleaning = statuses
        .iter()
        .any(|status| status.stage == ipc::LocalExitRuntimeStage::Cleaning);
    let failed = statuses
        .iter()
        .any(|status| status.stage == ipc::LocalExitRuntimeStage::Failed);
    let status_problem = statuses.iter().find_map(|status| status.problem.clone());
    let effective_unhealthy =
        owner_exit_enabled && !draining && !cleaning && !effective.is_empty() && !healthy;
    let problem = problem.or(status_problem).or_else(|| {
        effective_unhealthy.then(|| {
            NodeProblem::new(
                NodeProblemCode::Unavailable,
                "本机 Exit 已授权，但数据面健康检查未通过",
            )
            .retryable(true)
        })
    });
    let stage = if problem.is_some() || failed {
        LocalExitCapabilityStage::Failed
    } else if cleaning {
        LocalExitCapabilityStage::Cleaning
    } else if draining {
        LocalExitCapabilityStage::Draining
    } else if !owner_exit_enabled {
        LocalExitCapabilityStage::Disabled
    } else if !network_allowed {
        LocalExitCapabilityStage::WaitingForNetworkAuthorization
    } else if healthy {
        LocalExitCapabilityStage::Enabled
    } else {
        LocalExitCapabilityStage::HealthChecking
    };

    LocalExitCapabilitySnapshot {
        owner_exit_enabled,
        stage,
        healthy: stage == LocalExitCapabilityStage::Enabled,
        network_allowed,
        active_clients,
        total_clients,
        problem,
        last_transition_at_unix_ms: 0,
    }
}

fn runtime_routing_mode_name(mode: NodeRoutingMode) -> &'static str {
    match mode {
        NodeRoutingMode::MeshOnly => "MeshOnly",
        NodeRoutingMode::BypassMainland => "BypassMainland",
        NodeRoutingMode::GlobalProxy => "GlobalProxy",
    }
}

fn roles_from_config(config: &ClientConfig) -> Vec<NodeNetworkRole> {
    let mut roles = vec![NodeNetworkRole::Member];
    if config.exit_node.enabled {
        roles.push(NodeNetworkRole::ExitNode);
    }
    roles
}

fn map_network_creation_error(
    network_name: &str,
    error: NetworkCreationError,
) -> RuntimeControlError {
    match error {
        NetworkCreationError::Invalid(message) => {
            RuntimeControlError::Invalid(format!("网络 [{network_name}] 创建参数无效: {message}"))
        }
        NetworkCreationError::DuplicateName(_) => RuntimeControlError::CreationConflict {
            reason: "duplicate_name",
            message: format!("网络 [{network_name}] 已经存在"),
        },
        NetworkCreationError::DuplicateId(network_id) => RuntimeControlError::CreationConflict {
            reason: "duplicate_id",
            message: format!("网络 [{network_name}] 的稳定 ID [{network_id}] 已存在"),
        },
        NetworkCreationError::PermissionDenied(message) => RuntimeControlError::PermissionDenied(
            format!("创建网络 [{network_name}] 的权限不足: {message}"),
        ),
        NetworkCreationError::Storage(message) => {
            RuntimeControlError::Storage(format!("保存网络 [{network_name}] 失败: {message}"))
        }
    }
}

fn ensure_member_role(
    network_name: &str,
    roles: &[NodeNetworkRole],
) -> Result<(), RuntimeControlError> {
    if roles.contains(&NodeNetworkRole::Member) {
        return Ok(());
    }
    Err(RuntimeControlError::Persistence(format!(
        "网络 [{network_name}] 的共享运行快照缺少基线 Member 角色，未应用角色更新"
    )))
}

fn set_role_enabled(roles: &mut Vec<NodeNetworkRole>, role: NodeNetworkRole, enabled: bool) {
    roles.retain(|existing| *existing != role);
    if enabled {
        roles.push(role);
    }
    roles.sort_by_key(|role| match role {
        NodeNetworkRole::Member => 0,
        NodeNetworkRole::Discovery => 1,
        NodeNetworkRole::Relay => 2,
        NodeNetworkRole::ExitNode => 3,
    });
}
