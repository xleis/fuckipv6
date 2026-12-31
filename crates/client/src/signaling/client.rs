use anyhow::{Context, Result};
use bytes::Bytes;
use fuckipv6_common::domain::{
    ActivityEntry, AdminRecoveryRequest, AdminRecoveryRequestId, AdminRecoveryStatusView,
    AuditEntry, ContentHash,
    CoordinatorCandidateConfig, CoordinatorCandidateDeclaration, CoordinatorCandidateStatus,
    CoordinatorElectionProposal, CoordinatorElectionVote, CoordinatorEmergencyLeaderResponse,
    CoordinatorEmergencyWriteCredential, CoordinatorRecoveryReport, CoordinatorRecoveryResponse,
    CoordinatorTerm, CoordinatorWriteCredential, GroupId, InvitationCode, InvitationCreateRequest,
    InvitationId, InvitationPreview, InvitationRedeemRequest, InvitationRedemption,
    InvitationState, InvitationStatusView, IssuedInvitation, JoinRequest, JoinRequestId,
    JoinRequestState, MemberLifecycleChange, MemberLifecycleChangeRequest, MemberRemovalPreview,
    MemberRemovalPreviewRequest, NetworkGroupOperation, NetworkGroupReply, NetworkId,
    NetworkJoinPreview, NetworkJoinPreviewRequest, NetworkMemberDirectory, NodeId,
    ResolvedNetworkGroups,
};
use fuckipv6_common::{
    codec, validate_signaling_message_len, Identity, JoinRequestBatchReviewItem,
    JoinRequestReviewResult, NatType, PeerInfo, RelayEndpoint, SignalingMessage, VirtualIps,
    MAX_SIGNALING_MESSAGE_SIZE,
};
use fuckipv6_common::protocol::ExitNodeRegionEntry;
use futures::{SinkExt, StreamExt};
use std::collections::{BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::{mpsc, oneshot, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio::time::{sleep, Duration, Instant};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{protocol::WebSocketConfig, Message},
};

const INITIAL_RECONNECT_DELAY: Duration = Duration::from_secs(1);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const SIGNALING_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
const SIGNALING_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(6);
const JOIN_REQUEST_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);
const SERVICE_GROUP_CACHE_TTL: Duration = Duration::from_secs(1);
const SERVICE_GROUP_REQUEST_TIMEOUT: Duration = Duration::from_millis(750);
const MAX_SERVICE_GROUP_CACHE_ENTRIES: usize = 128;
const INVITATION_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);
const NETWORK_JOIN_PREVIEW_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);
const COORDINATOR_CANDIDATE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);
const ADMIN_RECOVERY_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
struct SignalingHeartbeat {
    last_seen: Arc<StdMutex<Instant>>,
}

impl SignalingHeartbeat {
    fn new() -> Self {
        Self {
            last_seen: Arc::new(StdMutex::new(Instant::now())),
        }
    }

    fn mark(&self) {
        if let Ok(mut last_seen) = self.last_seen.lock() {
            *last_seen = Instant::now();
        }
    }

    fn elapsed(&self) -> Duration {
        self.last_seen
            .lock()
            .map(|last_seen| last_seen.elapsed())
            .unwrap_or(Duration::ZERO)
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SignalingCloseError {
    #[error("信令连接任务异常退出: {0}")]
    TaskFailed(#[source] tokio::task::JoinError),
    #[error("信令连接任务未在期限内退出，句柄已保留")]
    TimedOut,
}

impl SignalingCloseError {
    pub(crate) fn is_timed_out(&self) -> bool {
        matches!(self, Self::TimedOut)
    }
}

fn signaling_websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_SIGNALING_MESSAGE_SIZE))
        .max_frame_size(Some(MAX_SIGNALING_MESSAGE_SIZE))
}

/// 信令客户端
pub struct SignalingClient {
    registered_node_id: NodeId,
    service_groups: Arc<StdMutex<ServiceGroupCache>>,
    tx: mpsc::UnboundedSender<OutboundMessage>,
    event_rx: Arc<RwLock<mpsc::UnboundedReceiver<SignalingEvent>>>,
    assigned_ip_rx: watch::Receiver<Option<Ipv6Addr>>,
    assigned_virtual_ips_rx: watch::Receiver<Option<VirtualIps>>,
    relay_endpoint_rx: watch::Receiver<Option<RelayEndpoint>>,
    relay_endpoints_rx: watch::Receiver<Vec<RelayEndpoint>>,
    known_peers_rx: watch::Receiver<Vec<PeerInfo>>,
    shutdown_tx: watch::Sender<bool>,
    reconnect: Arc<tokio::sync::Notify>,
    heartbeat: SignalingHeartbeat,
    task: StdMutex<Option<JoinHandle<()>>>,
    join_requests: Arc<JoinRequestResponseHub>,
    join_request_gate: Arc<Mutex<()>>,
    invitations: Arc<InvitationResponseHub>,
    invitation_gate: Arc<Mutex<()>>,
    network_join_previews: Arc<NetworkJoinPreviewResponseHub>,
    network_join_preview_gate: Arc<Mutex<()>>,
    coordinator_candidates: Arc<CoordinatorCandidateResponseHub>,
    coordinator_candidate_gate: Arc<Mutex<()>>,
    admin_recoveries: Arc<AdminRecoveryResponseHub>,
    admin_recovery_gate: Arc<Mutex<()>>,
}

#[derive(Default)]
struct ServiceGroupCache {
    registered: bool,
    generation: u64,
    entries: VecDeque<ServiceGroupCacheEntry>,
}

impl ServiceGroupCache {
    fn disconnect(&mut self) {
        self.registered = false;
        self.generation = self.generation.wrapping_add(1);
        self.entries.clear();
    }
}

struct ServiceGroupCacheEntry {
    network_id: NetworkId,
    subject: NodeId,
    access_epoch: u64,
    required: BTreeSet<GroupId>,
    groups: Option<BTreeSet<GroupId>>,
    expires: Instant,
}

struct OutboundMessage {
    message: SignalingMessage,
    dispatch: Option<Arc<ScopedDispatch>>,
}

struct ScopedDispatch {
    deadline: Instant,
    attempted: AtomicBool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JoinRequestStatusSnapshot {
    pub request_id: JoinRequestId,
    pub state: JoinRequestState,
    pub revision: u64,
    pub information_request: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JoinRequestResponse {
    Status(JoinRequestStatusSnapshot),
    List(Vec<JoinRequest>),
    Activity(Vec<AuditEntry>),
    MemberDirectory(NetworkMemberDirectory),
    Groups(Vec<u8>),
    Review {
        network_id: NetworkId,
        reviews: Vec<JoinRequestReviewResult>,
    },
    RemovalPreview(MemberRemovalPreview),
    LifecycleChanged(MemberLifecycleChange),
    AdminAllocation(fuckipv6_common::NetworkAllocation),
    AdminBlacklist {
        clients: Vec<String>,
        changed: bool,
    },
    AdminRemoteNodeControl {
        ok: bool,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum JoinRequestControlError {
    #[error("审批控制连接已断开")]
    Disconnected,
    #[error("审批控制请求超时")]
    TimedOut,
    #[error("审批控制请求尚未发送，执行窗口已结束")]
    DispatchExpired,
    #[error("审批控制请求被拒绝")]
    Rejected(u16),
    #[error("{1}")]
    RejectedWithDetail(u16, String),
    #[error("审批控制响应无效")]
    InvalidResponse,
    #[error("审批控制连接尚未就绪")]
    Unavailable,
}

impl JoinRequestControlError {
    pub(crate) fn message_key(self) -> &'static str {
        match self {
            Self::Disconnected | Self::Unavailable => "join_request.error.unavailable",
            Self::TimedOut => "join_request.error.timeout",
            Self::DispatchExpired => "topology.batch.skip.deadline",
            Self::Rejected(401) | Self::RejectedWithDetail(401, _) => {
                "join_request.error.unauthorized"
            }
            Self::Rejected(403) | Self::RejectedWithDetail(403, _) => {
                "join_request.error.forbidden"
            }
            Self::Rejected(404) | Self::RejectedWithDetail(404, _) => {
                "join_request.error.not_found"
            }
            Self::Rejected(429) | Self::RejectedWithDetail(429, _) => {
                "join_request.error.rate_limited"
            }
            Self::Rejected(503) | Self::RejectedWithDetail(503, _) => {
                "join_request.error.overloaded"
            }
            Self::RejectedWithDetail(_, _) => "error.invalid_request",
            Self::Rejected(_) | Self::InvalidResponse => "join_request.error.unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingJoinRequest {
    Status(JoinRequestId),
    List(NetworkId),
    Activity(NetworkId),
    MemberDirectory(NetworkId),
    Groups(NetworkId, [u8; 16]),
    Review {
        network_id: NetworkId,
        request_ids: Vec<JoinRequestId>,
    },
    RemovalPreview(MemberRemovalPreviewRequest),
    LifecycleChange(MemberLifecycleChangeRequest),
    AdminAllocation(NetworkId),
    AdminBlacklist(NetworkId),
    AdminRemoteNodeControl(NetworkId, NodeId),
}

struct PendingJoinRequestResponse {
    expected: PendingJoinRequest,
    sender: oneshot::Sender<std::result::Result<JoinRequestResponse, JoinRequestControlError>>,
    dispatch: Option<Arc<ScopedDispatch>>,
}

#[derive(Default)]
struct JoinRequestResponseHub {
    pending: StdMutex<Option<PendingJoinRequestResponse>>,
}

impl JoinRequestResponseHub {
    fn register(
        &self,
        expected: PendingJoinRequest,
        dispatch: Option<Arc<ScopedDispatch>>,
    ) -> std::result::Result<
        oneshot::Receiver<std::result::Result<JoinRequestResponse, JoinRequestControlError>>,
        JoinRequestControlError,
    > {
        let (sender, receiver) = oneshot::channel();
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pending
            .as_ref()
            .is_some_and(|pending| !pending.sender.is_closed())
        {
            return Err(JoinRequestControlError::Unavailable);
        }
        *pending = Some(PendingJoinRequestResponse {
            expected,
            sender,
            dispatch,
        });
        Ok(receiver)
    }

    fn begin_dispatch(&self, dispatch: &Arc<ScopedDispatch>) -> bool {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Instant::now() < dispatch.deadline
            && pending.as_ref().is_some_and(|pending| {
                !pending.sender.is_closed()
                    && pending
                        .dispatch
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, dispatch))
            })
            && !dispatch.attempted.swap(true, Ordering::AcqRel)
    }

    /// Route an approval response only when it belongs to the active request.
    /// Unknown approval responses are dropped rather than published through the
    /// general event stream, which may contain applicant prose.
    fn route(&self, message: &SignalingMessage) -> bool {
        let matches = match message {
            SignalingMessage::Error { .. } => self.has_pending(),
            SignalingMessage::JoinRequestStatus { request_id, .. } => self.matches(
                |expected| matches!(expected, PendingJoinRequest::Status(id) if id == request_id),
            ),
            SignalingMessage::JoinRequestListResponse { .. } => {
                self.matches(|expected| matches!(expected, PendingJoinRequest::List(_)))
            }
            SignalingMessage::NetworkActivityListAck { network_id, .. } => self.matches(|expected| {
                matches!(expected, PendingJoinRequest::Activity(id) if id == network_id)
            }),
            SignalingMessage::MemberDirectoryListAck { directory } => self.matches(|expected| {
                matches!(
                    expected,
                    PendingJoinRequest::MemberDirectory(network_id)
                        if *network_id == directory.network_id
                )
            }),
            SignalingMessage::NetworkGroupsAck { network_id, request_nonce, .. } => self.matches(|expected| {
                matches!(expected, PendingJoinRequest::Groups(id, nonce) if id == network_id && nonce == request_nonce)
            }),
            SignalingMessage::JoinRequestReviewAck {
                network_id,
                reviews,
            } => self.matches(|expected| {
                matches!(
                    expected,
                    PendingJoinRequest::Review {
                        network_id: expected_network,
                        request_ids,
                    } if expected_network == network_id
                        && reviews.len() == request_ids.len()
                        && reviews.iter().all(|review| request_ids.contains(&review.request_id))
                )
            }),
            SignalingMessage::MemberRemovalPreviewAck { preview } => self.matches(|expected| {
                matches!(
                    expected,
                    PendingJoinRequest::RemovalPreview(request)
                        if request.network_id == preview.network_id
                            && request.target_node_id == preview.target_node_id
                )
            }),
            SignalingMessage::MemberLifecycleChangeAck { change } => self.matches(|expected| {
                matches!(
                    expected,
                    PendingJoinRequest::LifecycleChange(request)
                        if request.network_id == change.network_id
                            && request.target_node_id == change.target_node_id
                            && request.action == change.action
                )
            }),
            SignalingMessage::AdminAllocationAck { network_id, .. } => self.matches(|expected| {
                matches!(expected, PendingJoinRequest::AdminAllocation(id) if id == network_id)
            }),
            SignalingMessage::AdminBlacklistAck { network_id, .. } => self.matches(|expected| {
                matches!(expected, PendingJoinRequest::AdminBlacklist(id) if id == network_id)
            }),
            SignalingMessage::AdminRemoteNodeControlAck {
                network_id,
                target_node_id,
                ..
            } => self.matches(|expected| {
                matches!(
                    expected,
                    PendingJoinRequest::AdminRemoteNodeControl(id, target)
                        if id == network_id && target == target_node_id
                )
            }),
            _ => return false,
        };

        let is_approval_response = matches!(
            message,
            SignalingMessage::JoinRequestStatus { .. }
                | SignalingMessage::JoinRequestListResponse { .. }
                | SignalingMessage::NetworkActivityListAck { .. }
                | SignalingMessage::MemberDirectoryListAck { .. }
                | SignalingMessage::NetworkGroupsAck { .. }
                | SignalingMessage::JoinRequestReviewAck { .. }
                | SignalingMessage::MemberRemovalPreviewAck { .. }
                | SignalingMessage::MemberLifecycleChangeAck { .. }
                | SignalingMessage::AdminAllocationAck { .. }
                | SignalingMessage::AdminBlacklistAck { .. }
                | SignalingMessage::AdminRemoteNodeControlAck { .. }
        );
        if !matches {
            return is_approval_response;
        }

        let response = match message {
            SignalingMessage::JoinRequestStatus {
                request_id,
                state,
                revision,
                information_request,
            } => JoinRequestResponse::Status(JoinRequestStatusSnapshot {
                request_id: request_id.clone(),
                state: *state,
                revision: *revision,
                information_request: information_request.clone(),
            }),
            SignalingMessage::JoinRequestListResponse { requests } => {
                JoinRequestResponse::List(requests.clone())
            }
            SignalingMessage::NetworkActivityListAck { entries, .. } => {
                JoinRequestResponse::Activity(entries.clone())
            }
            SignalingMessage::MemberDirectoryListAck { directory } => {
                JoinRequestResponse::MemberDirectory(directory.clone())
            }
            SignalingMessage::NetworkGroupsAck { payload, .. } => {
                JoinRequestResponse::Groups(payload.clone())
            }
            SignalingMessage::JoinRequestReviewAck {
                network_id,
                reviews,
            } => JoinRequestResponse::Review {
                network_id: network_id.clone(),
                reviews: reviews.clone(),
            },
            SignalingMessage::MemberRemovalPreviewAck { preview } => {
                JoinRequestResponse::RemovalPreview(preview.clone())
            }
            SignalingMessage::AdminAllocationAck { allocation, .. } => {
                JoinRequestResponse::AdminAllocation(allocation.clone())
            }
            SignalingMessage::AdminBlacklistAck {
                banned_clients,
                changed,
                ..
            } => JoinRequestResponse::AdminBlacklist {
                clients: banned_clients.clone(),
                changed: *changed,
            },
            SignalingMessage::AdminRemoteNodeControlAck { ok, message, .. } => {
                JoinRequestResponse::AdminRemoteNodeControl {
                    ok: *ok,
                    message: message.clone(),
                }
            }
            SignalingMessage::MemberLifecycleChangeAck { change } => {
                JoinRequestResponse::LifecycleChanged(change.clone())
            }
            SignalingMessage::Error { code, message } => {
                return self.finish(Err(JoinRequestControlError::RejectedWithDetail(
                    *code,
                    message.clone(),
                )));
            }
            _ => unreachable!("approval response match was checked above"),
        };
        self.finish(Ok(response))
    }

    fn has_pending(&self) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    fn matches(&self, predicate: impl FnOnce(&PendingJoinRequest) -> bool) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|pending| predicate(&pending.expected))
    }

    fn finish(
        &self,
        result: std::result::Result<JoinRequestResponse, JoinRequestControlError>,
    ) -> bool {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pending) = pending {
            let _ = pending.sender.send(result);
        }
        true
    }

    fn fail_pending(&self, error: JoinRequestControlError) {
        let _ = self.finish(Err(error));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CoordinatorCandidateControlError {
    #[error("Coordinator 候选控制连接已断开")]
    Disconnected,
    #[error("Coordinator 候选控制请求超时")]
    TimedOut,
    #[error("Coordinator 候选控制请求被拒绝")]
    Rejected(u16),
    #[error("Coordinator 候选控制连接尚未就绪")]
    Unavailable,
}

impl CoordinatorCandidateControlError {
    pub(crate) fn message_key(self) -> &'static str {
        match self {
            Self::Disconnected | Self::Unavailable => "coordinator_candidate.error.unavailable",
            Self::TimedOut => "coordinator_candidate.error.timeout",
            Self::Rejected(401) => "coordinator_candidate.error.unauthorized",
            Self::Rejected(403) => "coordinator_candidate.error.forbidden",
            Self::Rejected(429) => "coordinator_candidate.error.rate_limited",
            Self::Rejected(503) => "coordinator_candidate.error.overloaded",
            Self::Rejected(_) => "coordinator_candidate.error.unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // The runtime takeover loop consumes these pending variants.
enum PendingCoordinatorCandidate {
    Config {
        network_id: NetworkId,
        revision: u64,
    },
    Declaration {
        network_id: NetworkId,
        config_revision: u64,
    },
    Status(NetworkId),
    TermInstall {
        network_id: NetworkId,
        term: u64,
        fencing_token: u64,
    },
    TermLeaseRenew {
        network_id: NetworkId,
        term: u64,
        fencing_token: u64,
        expires_at_unix_ms: u64,
    },
    ElectionPropose {
        network_id: NetworkId,
        proposal_id: ContentHash,
    },
    ElectionVote {
        network_id: NetworkId,
        proposal_id: ContentHash,
        vote: CoordinatorElectionVote,
    },
    ElectionTimeout {
        network_id: NetworkId,
        proposal_id: ContentHash,
    },
    Recovery {
        network_id: NetworkId,
    },
    EmergencyIssue {
        network_id: NetworkId,
    },
    EmergencyRenew {
        network_id: NetworkId,
        leader: NodeId,
        emergency_epoch: u64,
        candidate_config_revision: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CoordinatorCandidateOperationResponse {
    Status(CoordinatorCandidateStatus),
    Recovery(CoordinatorRecoveryResponse),
    Emergency(CoordinatorEmergencyLeaderResponse),
}

impl CoordinatorCandidateOperationResponse {
    fn into_status(
        self,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        match self {
            Self::Status(status) => Ok(status),
            Self::Recovery(_) | Self::Emergency(_) => {
                Err(CoordinatorCandidateControlError::Unavailable)
            }
        }
    }

    fn into_recovery(
        self,
    ) -> std::result::Result<CoordinatorRecoveryResponse, CoordinatorCandidateControlError> {
        match self {
            Self::Recovery(response) => Ok(response),
            Self::Status(_) | Self::Emergency(_) => {
                Err(CoordinatorCandidateControlError::Unavailable)
            }
        }
    }

    fn into_emergency(
        self,
    ) -> std::result::Result<CoordinatorEmergencyLeaderResponse, CoordinatorCandidateControlError>
    {
        match self {
            Self::Emergency(response) => Ok(response),
            Self::Status(_) | Self::Recovery(_) => {
                Err(CoordinatorCandidateControlError::Unavailable)
            }
        }
    }
}

struct PendingCoordinatorCandidateResponse {
    expected: PendingCoordinatorCandidate,
    sender: oneshot::Sender<
        std::result::Result<
            CoordinatorCandidateOperationResponse,
            CoordinatorCandidateControlError,
        >,
    >,
}

#[derive(Default)]
struct CoordinatorCandidateResponseHub {
    pending: StdMutex<Option<PendingCoordinatorCandidateResponse>>,
}

impl CoordinatorCandidateResponseHub {
    fn register(
        &self,
        expected: PendingCoordinatorCandidate,
    ) -> std::result::Result<
        oneshot::Receiver<
            std::result::Result<
                CoordinatorCandidateOperationResponse,
                CoordinatorCandidateControlError,
            >,
        >,
        CoordinatorCandidateControlError,
    > {
        let (sender, receiver) = oneshot::channel();
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pending.is_some() {
            return Err(CoordinatorCandidateControlError::Unavailable);
        }
        *pending = Some(PendingCoordinatorCandidateResponse { expected, sender });
        Ok(receiver)
    }

    fn route(&self, message: &SignalingMessage) -> bool {
        let matches = match message {
            SignalingMessage::Error { .. } => self.has_pending(),
            SignalingMessage::CoordinatorCandidateConfigAck { status } => {
                self.matches(|expected| match expected {
                    PendingCoordinatorCandidate::Config {
                        network_id,
                        revision,
                    } => {
                        status.network_id == *network_id
                            && status
                                .config
                                .as_ref()
                                .is_some_and(|config| config.revision == *revision)
                    }
                    _ => false,
                })
            }
            SignalingMessage::CoordinatorCandidateDeclarationAck { status } => {
                self.matches(|expected| match expected {
                    PendingCoordinatorCandidate::Declaration {
                        network_id,
                        config_revision,
                    } => {
                        status.network_id == *network_id
                            && status
                                .config
                                .as_ref()
                                .is_some_and(|config| config.revision == *config_revision)
                    }
                    _ => false,
                })
            }
            SignalingMessage::CoordinatorCandidateStatusAck { status } => self.matches(
                |expected| matches!(expected, PendingCoordinatorCandidate::Status(network_id) if status.network_id == *network_id),
            ),
            SignalingMessage::CoordinatorTermInstallAck { status } => {
                self.matches(|expected| match expected {
                    PendingCoordinatorCandidate::TermInstall {
                        network_id,
                        term,
                        fencing_token,
                    } => {
                        status.network_id == *network_id
                            && status.latest_term.as_ref().is_some_and(|latest| {
                                latest.term == *term
                                    && latest.fencing_token.0 == *fencing_token
                            })
                    }
                    _ => false,
                })
            }
            SignalingMessage::CoordinatorTermLeaseRenewAck { status } => {
                self.matches(|expected| match expected {
                    PendingCoordinatorCandidate::TermLeaseRenew {
                        network_id,
                        term,
                        fencing_token,
                        expires_at_unix_ms,
                    } => {
                        status.network_id == *network_id
                            && status.latest_term.as_ref().is_some_and(|latest| {
                                latest.term == *term
                                    && latest.fencing_token.0 == *fencing_token
                                    && latest.expires_at_unix_ms == *expires_at_unix_ms
                            })
                    }
                    _ => false,
                })
            }
            SignalingMessage::CoordinatorElectionProposeAck { status } => {
                self.matches(|expected| match expected {
                    PendingCoordinatorCandidate::ElectionPropose {
                        network_id,
                        proposal_id,
                    } => {
                        status.network_id == *network_id
                            && status.latest_election.as_ref().is_some_and(|election| {
                                election.proposal.proposal_id == *proposal_id
                            })
                    }
                    _ => false,
                })
            }
            SignalingMessage::CoordinatorElectionVoteAck { status } => {
                self.matches(|expected| match expected {
                    PendingCoordinatorCandidate::ElectionVote {
                        network_id,
                        proposal_id,
                        vote,
                    } => {
                        status.network_id == *network_id
                            && status.latest_election.as_ref().is_some_and(|election| {
                                election.proposal.proposal_id == *proposal_id
                                    && election.votes.contains(vote)
                            })
                    }
                    _ => false,
                })
            }
            SignalingMessage::CoordinatorElectionTimeoutAck { status } => {
                self.matches(|expected| match expected {
                    PendingCoordinatorCandidate::ElectionTimeout {
                        network_id,
                        proposal_id,
                    } => {
                        status.network_id == *network_id
                            && status.latest_election.as_ref().is_some_and(|election| {
                                election.proposal.proposal_id == *proposal_id
                            })
                    }
                    _ => false,
                })
            }
            SignalingMessage::CoordinatorRecoveryResponse { response } => {
                self.matches(|expected| match expected {
                    PendingCoordinatorCandidate::Recovery { network_id } => {
                        response.status.network_id == *network_id
                            && response.recovery.network_id == *network_id
                    }
                    _ => false,
                })
            }
            SignalingMessage::CoordinatorEmergencyLeaderIssueAck { response } => {
                self.matches(|expected| match expected {
                    PendingCoordinatorCandidate::EmergencyIssue { network_id } => {
                        response.status.network_id == *network_id
                            && response.status.emergency_leader.is_some()
                    }
                    _ => false,
                })
            }
            SignalingMessage::CoordinatorEmergencyLeaderRenewAck { response } => {
                self.matches(|expected| match expected {
                    PendingCoordinatorCandidate::EmergencyRenew {
                        network_id,
                        leader,
                        emergency_epoch,
                        candidate_config_revision,
                    } => {
                        response.renewed
                            && response.status.network_id == *network_id
                            && response.status.emergency_leader.as_ref().is_some_and(|lease| {
                                lease.leader == *leader
                                    && lease.emergency_epoch == *emergency_epoch
                                    && lease.candidate_config_revision
                                        == *candidate_config_revision
                            })
                    }
                    _ => false,
                })
            }
            _ => return false,
        };

        let is_candidate_response = matches!(
            message,
            SignalingMessage::CoordinatorCandidateConfigAck { .. }
                | SignalingMessage::CoordinatorCandidateDeclarationAck { .. }
                | SignalingMessage::CoordinatorCandidateStatusAck { .. }
                | SignalingMessage::CoordinatorTermInstallAck { .. }
                | SignalingMessage::CoordinatorTermLeaseRenewAck { .. }
                | SignalingMessage::CoordinatorElectionProposeAck { .. }
                | SignalingMessage::CoordinatorElectionVoteAck { .. }
                | SignalingMessage::CoordinatorElectionTimeoutAck { .. }
                | SignalingMessage::CoordinatorRecoveryResponse { .. }
                | SignalingMessage::CoordinatorEmergencyLeaderIssueAck { .. }
                | SignalingMessage::CoordinatorEmergencyLeaderRenewAck { .. }
        );
        if !matches {
            return is_candidate_response;
        }

        let response = match message {
            SignalingMessage::CoordinatorCandidateConfigAck { status }
            | SignalingMessage::CoordinatorCandidateDeclarationAck { status }
            | SignalingMessage::CoordinatorCandidateStatusAck { status }
            | SignalingMessage::CoordinatorTermInstallAck { status }
            | SignalingMessage::CoordinatorTermLeaseRenewAck { status }
            | SignalingMessage::CoordinatorElectionProposeAck { status }
            | SignalingMessage::CoordinatorElectionVoteAck { status }
            | SignalingMessage::CoordinatorElectionTimeoutAck { status } => {
                CoordinatorCandidateOperationResponse::Status(status.clone())
            }
            SignalingMessage::CoordinatorRecoveryResponse { response } => {
                CoordinatorCandidateOperationResponse::Recovery(response.clone())
            }
            SignalingMessage::CoordinatorEmergencyLeaderIssueAck { response }
            | SignalingMessage::CoordinatorEmergencyLeaderRenewAck { response } => {
                CoordinatorCandidateOperationResponse::Emergency(response.clone())
            }
            SignalingMessage::Error { code, .. } => {
                return self.finish(Err(CoordinatorCandidateControlError::Rejected(*code)));
            }
            _ => unreachable!("coordinator candidate response match was checked above"),
        };
        self.finish(Ok(response))
    }

    fn has_pending(&self) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    fn matches(&self, predicate: impl FnOnce(&PendingCoordinatorCandidate) -> bool) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|pending| predicate(&pending.expected))
    }

    fn finish(
        &self,
        result: std::result::Result<
            CoordinatorCandidateOperationResponse,
            CoordinatorCandidateControlError,
        >,
    ) -> bool {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pending) = pending {
            let _ = pending.sender.send(result);
        }
        true
    }

    fn fail_pending(&self, error: CoordinatorCandidateControlError) {
        let _ = self.finish(Err(error));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AdminRecoveryControlError {
    #[error("管理员恢复控制连接已断开")]
    Disconnected,
    #[error("管理员恢复控制请求超时")]
    TimedOut,
    #[error("管理员恢复控制请求被拒绝 ({code}): {key}")]
    Rejected { code: u16, key: String },
    #[error("管理员恢复控制响应无效")]
    InvalidResponse,
    #[error("管理员恢复控制连接尚未就绪")]
    Unavailable,
}

impl AdminRecoveryControlError {
    pub(crate) fn message_key(&self) -> &'static str {
        match self {
            Self::Disconnected | Self::Unavailable => "admin_recovery.error.unavailable",
            Self::TimedOut => "admin_recovery.error.timeout",
            Self::InvalidResponse => "admin_recovery.error.invalid_response",
            Self::Rejected { key, .. } => match key.as_str() {
                "admin_recovery.error.already_executed" => "admin_recovery.error.already_executed",
                "admin_recovery.error.expired" => "admin_recovery.error.expired",
                "admin_recovery.error.internal" => "admin_recovery.error.internal",
                "admin_recovery.error.invalid_request" => "admin_recovery.error.invalid_request",
                "admin_recovery.error.invalid_response" => "admin_recovery.error.invalid_response",
                "admin_recovery.error.invalid_revocation_reason" => {
                    "admin_recovery.error.invalid_revocation_reason"
                }
                "admin_recovery.error.network_mismatch" => "admin_recovery.error.network_mismatch",
                "admin_recovery.error.not_executable" => "admin_recovery.error.not_executable",
                "admin_recovery.error.not_found" => "admin_recovery.error.not_found",
                "admin_recovery.error.overloaded" => "admin_recovery.error.overloaded",
                "admin_recovery.error.permission_denied" => {
                    "admin_recovery.error.permission_denied"
                }
                "admin_recovery.error.rate_limited" => "admin_recovery.error.rate_limited",
                "admin_recovery.error.rejected" => "admin_recovery.error.rejected",
                "admin_recovery.error.replayed" => "admin_recovery.error.replayed",
                "admin_recovery.error.request_id_conflict" => {
                    "admin_recovery.error.request_id_conflict"
                }
                "admin_recovery.error.revoked" => "admin_recovery.error.revoked",
                "admin_recovery.error.stale_snapshot" => "admin_recovery.error.stale_snapshot",
                "admin_recovery.error.threshold_not_met" => {
                    "admin_recovery.error.threshold_not_met"
                }
                "admin_recovery.error.timeout" => "admin_recovery.error.timeout",
                "admin_recovery.error.unauthorized" => "admin_recovery.error.unauthorized",
                "admin_recovery.error.unavailable" => "admin_recovery.error.unavailable",
                _ => match self {
                    Self::Rejected { code: 401, .. } => "admin_recovery.error.unauthorized",
                    Self::Rejected { code: 403, .. } => "admin_recovery.error.permission_denied",
                    Self::Rejected { code: 404, .. } => "admin_recovery.error.not_found",
                    Self::Rejected { code: 429, .. } => "admin_recovery.error.rate_limited",
                    Self::Rejected { code: 503, .. } => "admin_recovery.error.overloaded",
                    _ => "admin_recovery.error.rejected",
                },
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AdminRecoveryResponse {
    Status(Box<AdminRecoveryStatusView>),
    List(Vec<AdminRecoveryStatusView>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingAdminRecovery {
    Submit {
        network_id: NetworkId,
        request_id: AdminRecoveryRequestId,
    },
    Status {
        network_id: NetworkId,
        request_id: AdminRecoveryRequestId,
    },
    List {
        network_id: NetworkId,
    },
    Revoke {
        network_id: NetworkId,
        request_id: AdminRecoveryRequestId,
    },
    Execute {
        network_id: NetworkId,
        request_id: AdminRecoveryRequestId,
    },
}

struct PendingAdminRecoveryResponse {
    expected: PendingAdminRecovery,
    sender: oneshot::Sender<std::result::Result<AdminRecoveryResponse, AdminRecoveryControlError>>,
}

#[derive(Default)]
struct AdminRecoveryResponseHub {
    pending: StdMutex<Option<PendingAdminRecoveryResponse>>,
}

impl AdminRecoveryResponseHub {
    fn register(
        &self,
        expected: PendingAdminRecovery,
    ) -> std::result::Result<
        oneshot::Receiver<std::result::Result<AdminRecoveryResponse, AdminRecoveryControlError>>,
        AdminRecoveryControlError,
    > {
        let (sender, receiver) = oneshot::channel();
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pending.is_some() {
            return Err(AdminRecoveryControlError::Unavailable);
        }
        *pending = Some(PendingAdminRecoveryResponse { expected, sender });
        Ok(receiver)
    }

    /// Correlate recovery control responses. Every recovery acknowledgement is
    /// removed from the general event stream even when it is unsolicited or
    /// mismatched, so forged status projections cannot surface as data events.
    fn route(&self, message: &SignalingMessage) -> bool {
        let matches = match message {
            SignalingMessage::Error { .. } => self.has_pending(),
            SignalingMessage::AdminRecoverySubmitAck { status } => self
                .matches_status(status, |expected| {
                    matches!(expected, PendingAdminRecovery::Submit { .. })
                }),
            SignalingMessage::AdminRecoveryStatusAck { status } => self
                .matches_status(status, |expected| {
                    matches!(expected, PendingAdminRecovery::Status { .. })
                }),
            SignalingMessage::AdminRecoveryListAck { requests } => {
                self.matches(|expected| match expected {
                    PendingAdminRecovery::List { network_id } => requests
                        .iter()
                        .all(|status| status.network_id == *network_id),
                    _ => false,
                })
            }
            SignalingMessage::AdminRecoveryRevokeAck { status } => self
                .matches_status(status, |expected| {
                    matches!(expected, PendingAdminRecovery::Revoke { .. })
                }),
            SignalingMessage::AdminRecoveryExecuteAck { status } => self
                .matches_status(status, |expected| {
                    matches!(expected, PendingAdminRecovery::Execute { .. })
                }),
            _ => return false,
        };

        let is_recovery_response = matches!(
            message,
            SignalingMessage::AdminRecoverySubmitAck { .. }
                | SignalingMessage::AdminRecoveryStatusAck { .. }
                | SignalingMessage::AdminRecoveryListAck { .. }
                | SignalingMessage::AdminRecoveryRevokeAck { .. }
                | SignalingMessage::AdminRecoveryExecuteAck { .. }
        );
        if !matches {
            return is_recovery_response;
        }

        let response = match message {
            SignalingMessage::AdminRecoverySubmitAck { status }
            | SignalingMessage::AdminRecoveryStatusAck { status }
            | SignalingMessage::AdminRecoveryRevokeAck { status }
            | SignalingMessage::AdminRecoveryExecuteAck { status } => {
                AdminRecoveryResponse::Status(Box::new(status.clone()))
            }
            SignalingMessage::AdminRecoveryListAck { requests } => {
                AdminRecoveryResponse::List(requests.clone())
            }
            SignalingMessage::Error { code, message } => {
                return self.finish(Err(AdminRecoveryControlError::Rejected {
                    code: *code,
                    key: message.clone(),
                }));
            }
            _ => unreachable!("admin recovery response match was checked above"),
        };
        self.finish(Ok(response))
    }

    fn has_pending(&self) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    fn matches(&self, predicate: impl FnOnce(&PendingAdminRecovery) -> bool) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|pending| predicate(&pending.expected))
    }

    fn matches_status(
        &self,
        status: &AdminRecoveryStatusView,
        kind: impl FnOnce(&PendingAdminRecovery) -> bool,
    ) -> bool {
        self.matches(|expected| {
            kind(expected)
                && match expected {
                    PendingAdminRecovery::Submit {
                        network_id,
                        request_id,
                    }
                    | PendingAdminRecovery::Status {
                        network_id,
                        request_id,
                    }
                    | PendingAdminRecovery::Revoke {
                        network_id,
                        request_id,
                    }
                    | PendingAdminRecovery::Execute {
                        network_id,
                        request_id,
                    } => status.network_id == *network_id && status.request_id == *request_id,
                    PendingAdminRecovery::List { .. } => false,
                }
        })
    }

    fn finish(
        &self,
        result: std::result::Result<AdminRecoveryResponse, AdminRecoveryControlError>,
    ) -> bool {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pending) = pending {
            let _ = pending.sender.send(result);
        }
        true
    }

    fn fail_pending(&self, error: AdminRecoveryControlError) {
        let _ = self.finish(Err(error));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InvitationControlError {
    Disconnected,
    TimedOut,
    Rejected(u16),
    NetworkUnavailable,
    InvalidResponse,
    Unavailable,
}

impl std::fmt::Display for InvitationControlError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Disconnected => "邀请控制连接已断开",
            Self::TimedOut => "邀请控制请求超时",
            Self::Rejected(401) => "邀请控制请求需要重新认证",
            Self::Rejected(403) => "邀请控制请求无权限",
            Self::Rejected(404) => "邀请不存在或不可见",
            Self::Rejected(409 | 412) => "邀请状态已变化，请刷新后重试",
            Self::Rejected(429) => "邀请控制请求过于频繁",
            Self::Rejected(503) => "协调服务器暂时不可用",
            Self::Rejected(_) => "邀请控制请求被拒绝",
            Self::InvalidResponse => "邀请控制响应无效",
            Self::Unavailable => "邀请控制连接尚未就绪",
            Self::NetworkUnavailable => "网络暂时无法接受邀请",
        })
    }
}

impl std::error::Error for InvitationControlError {}

impl InvitationControlError {
    pub(crate) fn message_key(self) -> &'static str {
        match self {
            Self::Disconnected | Self::Unavailable => "invitation.error.unavailable",
            Self::TimedOut => "invitation.error.timeout",
            Self::NetworkUnavailable => "invitation.error.network_unavailable",
            Self::Rejected(401) => "invitation.error.reauthentication_required",
            Self::Rejected(403) => "invitation.error.forbidden",
            Self::Rejected(404) => "invitation.error.not_found",
            Self::Rejected(409 | 412) => "invitation.error.preview_changed",
            Self::Rejected(429) => "invitation.error.rate_limited",
            Self::Rejected(503) => "invitation.error.overloaded",
            Self::Rejected(_) | Self::InvalidResponse => "invitation.error.unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingInvitation {
    Create(NetworkId),
    List(NetworkId),
    Status {
        network_id: NetworkId,
        invitation_id: InvitationId,
    },
    Revoke {
        network_id: NetworkId,
        invitation_id: InvitationId,
    },
    Preview(NetworkId),
    Redeem {
        network_id: NetworkId,
        invitation_id: InvitationId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InvitationResponse {
    Created(IssuedInvitation),
    List(Vec<InvitationStatusView>),
    Status(InvitationStatusView),
    Revoked(InvitationStatusView),
    Preview(Box<InvitationPreview>),
    Redemption(Box<InvitationRedemption>),
}

struct PendingInvitationResponse {
    expected: PendingInvitation,
    sender: oneshot::Sender<std::result::Result<InvitationResponse, InvitationControlError>>,
}

#[derive(Default)]
struct InvitationResponseHub {
    pending: StdMutex<Option<PendingInvitationResponse>>,
}

impl InvitationResponseHub {
    fn register(
        &self,
        expected: PendingInvitation,
    ) -> std::result::Result<
        oneshot::Receiver<std::result::Result<InvitationResponse, InvitationControlError>>,
        InvitationControlError,
    > {
        let (sender, receiver) = oneshot::channel();
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pending.is_some() {
            return Err(InvitationControlError::Unavailable);
        }
        *pending = Some(PendingInvitationResponse { expected, sender });
        Ok(receiver)
    }

    /// Correlate one invitation acknowledgement. All invitation acknowledgements
    /// are removed from the data-plane event stream; `InvitationChanged` remains
    /// available as a redacted projection notification.
    fn route(&self, message: &SignalingMessage) -> bool {
        let matches = match message {
            SignalingMessage::Error { .. } => self.has_pending(),
            SignalingMessage::InvitationCreateAck { issued } => self.matches(|expected| {
                matches!(
                    expected,
                    PendingInvitation::Create(network_id)
                        if network_id == &issued.status.invitation.network_id
                )
            }),
            SignalingMessage::InvitationListAck { .. } => {
                self.matches(|expected| matches!(expected, PendingInvitation::List(_)))
            }
            SignalingMessage::InvitationStatusAck { invitation } => self.matches(|expected| {
                matches!(
                    expected,
                    PendingInvitation::Status {
                        network_id,
                        invitation_id,
                    } if network_id == &invitation.invitation.network_id
                        && invitation_id == &invitation.invitation.invitation_id
                )
            }),
            SignalingMessage::InvitationRevokeAck { invitation } => self.matches(|expected| {
                matches!(
                    expected,
                    PendingInvitation::Revoke {
                        network_id,
                        invitation_id,
                    } if network_id == &invitation.invitation.network_id
                        && invitation_id == &invitation.invitation.invitation_id
                )
            }),
            SignalingMessage::InvitationPreviewAck { preview } => self.matches(|expected| {
                matches!(
                    expected,
                    PendingInvitation::Preview(network_id) if network_id == &preview.network_id
                )
            }),
            SignalingMessage::InvitationRedeemAck { redemption } => self.matches(|expected| {
                matches!(
                    expected,
                    PendingInvitation::Redeem {
                        network_id,
                        invitation_id,
                    } if network_id == &redemption.network_id
                        && invitation_id == &redemption.invitation_id
                )
            }),
            _ => return false,
        };

        let is_invitation_response = matches!(
            message,
            SignalingMessage::InvitationCreateAck { .. }
                | SignalingMessage::InvitationListAck { .. }
                | SignalingMessage::InvitationStatusAck { .. }
                | SignalingMessage::InvitationRevokeAck { .. }
                | SignalingMessage::InvitationPreviewAck { .. }
                | SignalingMessage::InvitationRedeemAck { .. }
        );
        if !matches {
            return is_invitation_response;
        }

        let response = match message {
            SignalingMessage::InvitationCreateAck { issued } => {
                InvitationResponse::Created(issued.clone())
            }
            SignalingMessage::InvitationListAck { invitations } => {
                InvitationResponse::List(invitations.clone())
            }
            SignalingMessage::InvitationStatusAck { invitation } => {
                InvitationResponse::Status(invitation.clone())
            }
            SignalingMessage::InvitationRevokeAck { invitation } => {
                InvitationResponse::Revoked(invitation.clone())
            }
            SignalingMessage::InvitationPreviewAck { preview } => {
                InvitationResponse::Preview(Box::new(preview.clone()))
            }
            SignalingMessage::InvitationRedeemAck { redemption } => {
                InvitationResponse::Redemption(Box::new(redemption.clone()))
            }
            SignalingMessage::Error { code, message } => {
                let error = match (*code, message.as_str()) {
                    (403, "coordinator_candidate.error.governance_frozen")
                    | (
                        403,
                        "Governance is frozen during emergency Coordinator runtime authority",
                    ) => InvitationControlError::NetworkUnavailable,
                    _ => InvitationControlError::Rejected(*code),
                };
                return self.finish(Err(error));
            }
            _ => unreachable!("invitation response match was checked above"),
        };
        self.finish(Ok(response))
    }

    fn has_pending(&self) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    fn matches(&self, predicate: impl FnOnce(&PendingInvitation) -> bool) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|pending| predicate(&pending.expected))
    }

    fn finish(
        &self,
        result: std::result::Result<InvitationResponse, InvitationControlError>,
    ) -> bool {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pending) = pending {
            let _ = pending.sender.send(result);
        }
        true
    }

    fn fail_pending(&self, error: InvitationControlError) {
        let _ = self.finish(Err(error));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NetworkJoinPreviewControlError {
    #[error("加入预览连接已断开")]
    Disconnected,
    #[error("加入预览请求超时")]
    TimedOut,
    #[error("加入预览请求被拒绝")]
    Rejected(u16),
    #[error("加入预览连接尚未就绪")]
    Unavailable,
}

struct PendingNetworkJoinPreviewResponse {
    expected: NetworkJoinPreviewRequest,
    sender:
        oneshot::Sender<std::result::Result<NetworkJoinPreview, NetworkJoinPreviewControlError>>,
}

#[derive(Default)]
struct NetworkJoinPreviewResponseHub {
    pending: StdMutex<Option<PendingNetworkJoinPreviewResponse>>,
}

impl NetworkJoinPreviewResponseHub {
    fn register(
        &self,
        expected: NetworkJoinPreviewRequest,
    ) -> std::result::Result<
        oneshot::Receiver<std::result::Result<NetworkJoinPreview, NetworkJoinPreviewControlError>>,
        NetworkJoinPreviewControlError,
    > {
        let (sender, receiver) = oneshot::channel();
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pending.is_some() {
            return Err(NetworkJoinPreviewControlError::Unavailable);
        }
        *pending = Some(PendingNetworkJoinPreviewResponse { expected, sender });
        Ok(receiver)
    }

    /// A preview acknowledgement never enters the data-plane event stream.
    /// Forged or unsolicited acknowledgements are dropped.
    fn route(&self, message: &SignalingMessage) -> bool {
        let matches = match message {
            SignalingMessage::Error { .. } => self.has_pending(),
            SignalingMessage::NetworkJoinPreviewAck { preview } => self.matches(|expected| {
                network_join_preview_ack_matches(expected, preview, current_timestamp_millis())
            }),
            _ => return false,
        };
        if !matches {
            return matches!(message, SignalingMessage::NetworkJoinPreviewAck { .. });
        }
        let result = match message {
            SignalingMessage::NetworkJoinPreviewAck { preview } => Ok(preview.clone()),
            SignalingMessage::Error { code, .. } => {
                Err(NetworkJoinPreviewControlError::Rejected(*code))
            }
            _ => unreachable!("network join preview response was checked above"),
        };
        self.finish(result)
    }

    fn has_pending(&self) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    fn matches(&self, predicate: impl FnOnce(&NetworkJoinPreviewRequest) -> bool) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|pending| predicate(&pending.expected))
    }

    fn finish(
        &self,
        result: std::result::Result<NetworkJoinPreview, NetworkJoinPreviewControlError>,
    ) -> bool {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pending) = pending {
            let _ = pending.sender.send(result);
        }
        true
    }

    fn fail_pending(&self, error: NetworkJoinPreviewControlError) {
        let _ = self.finish(Err(error));
    }
}

fn network_join_preview_ack_matches(
    expected: &NetworkJoinPreviewRequest,
    preview: &NetworkJoinPreview,
    now_unix_ms: u64,
) -> bool {
    let expected_network_id = NetworkId::from_public_key(preview.public_key.as_str().as_bytes());
    let Ok(terms_hash) = preview.terms.content_hash() else {
        return false;
    };
    let Ok(preview_digest) = preview.compute_digest() else {
        return false;
    };

    NodeId::from_public_key(&expected.coordinator_public_key) == preview.owner
        && expected.network_name == preview.network_name
        && preview.network_id == expected_network_id
        && preview.terms_hash == terms_hash
        && preview.terms.validate().is_ok()
        && preview.policy_revision == preview.terms.network_policy_revision
        && preview.privacy_policy_revision == preview.terms.privacy_policy_revision
        && preview.preview_digest == preview_digest
        && preview.validate_freshness(now_unix_ms).is_ok()
        && preview.signature_is_valid(&expected.coordinator_public_key)
}

#[derive(Clone)]
struct RegistrationIdentity {
    client_id: String,
    public_key: Vec<u8>,
    private_identity: Arc<Identity>,
}

struct ConnectionConfig {
    reconnect: Arc<tokio::sync::Notify>,
    heartbeat: SignalingHeartbeat,
    url: String,
    registration: RegistrationIdentity,
    p2p_port: u16,
    nat_type: NatType,
    candidate_endpoints: Vec<SocketAddr>,
    initial_reconnect_delay: Duration,
    max_reconnect_delay: Duration,
}

struct ConnectionRuntime<'a> {
    outbound_rx: &'a mut mpsc::UnboundedReceiver<OutboundMessage>,
    pending_outbound: &'a mut Vec<SignalingMessage>,
    channels: ConnectionChannels<'a>,
    shutdown_rx: &'a mut watch::Receiver<bool>,
}

#[derive(Clone, Copy)]
struct ConnectionChannels<'a> {
    service_groups: &'a StdMutex<ServiceGroupCache>,
    event_tx: &'a mpsc::UnboundedSender<SignalingEvent>,
    assigned_ip_tx: &'a watch::Sender<Option<Ipv6Addr>>,
    assigned_virtual_ips_tx: &'a watch::Sender<Option<VirtualIps>>,
    relay_endpoint_tx: &'a watch::Sender<Option<RelayEndpoint>>,
    relay_endpoints_tx: &'a watch::Sender<Vec<RelayEndpoint>>,
    known_peers_tx: &'a watch::Sender<Vec<PeerInfo>>,
    join_requests: &'a JoinRequestResponseHub,
    invitations: &'a InvitationResponseHub,
    network_join_previews: &'a NetworkJoinPreviewResponseHub,
    coordinator_candidates: &'a CoordinatorCandidateResponseHub,
    admin_recoveries: &'a AdminRecoveryResponseHub,
}

struct ConnectionState {
    reconnect_delay: Duration,
    has_connected_once: bool,
    assigned_ips: Option<VirtualIps>,
}

fn normalize_ws_url(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.contains("://") {
        trimmed.to_string()
    } else if trimmed.contains(':') {
        format!("ws://{}", trimmed)
    } else {
        format!("ws://{}:6666", trimmed)
    }
}

impl SignalingClient {
    /// 连接到协调服务器，并在连接断开后自动重连。
    pub async fn connect(
        url: &str,
        identity: Identity,
        p2p_port: u16,
        nat_type: NatType,
    ) -> Result<Self> {
        Self::connect_with_candidates(url, identity, p2p_port, nat_type, Vec::new()).await
    }

    /// 连接到协调服务器并上报 ICE 候选端点，在连接断开后自动重连。
    pub async fn connect_with_candidates(
        url: &str,
        identity: Identity,
        p2p_port: u16,
        nat_type: NatType,
        candidate_endpoints: Vec<SocketAddr>,
    ) -> Result<Self> {
        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel::<SignalingEvent>();
        let (assigned_ip_tx, assigned_ip_rx) = watch::channel(None);
        let (assigned_virtual_ips_tx, assigned_virtual_ips_rx) = watch::channel(None);
        let (relay_endpoint_tx, relay_endpoint_rx) = watch::channel(None);
        let (relay_endpoints_tx, relay_endpoints_rx) = watch::channel(Vec::new());
        let (known_peers_tx, known_peers_rx) = watch::channel(Vec::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let join_requests = Arc::new(JoinRequestResponseHub::default());
        let invitations = Arc::new(InvitationResponseHub::default());
        let network_join_previews = Arc::new(NetworkJoinPreviewResponseHub::default());
        let coordinator_candidates = Arc::new(CoordinatorCandidateResponseHub::default());
        let admin_recoveries = Arc::new(AdminRecoveryResponseHub::default());

        let registration = RegistrationIdentity {
            client_id: identity.client_id().to_string(),
            public_key: identity.public_key(),
            private_identity: Arc::new(identity),
        };

        let registered_node_id = NodeId::from_public_key(&registration.public_key);
        let heartbeat = SignalingHeartbeat::new();
        let connection_config = ConnectionConfig {
            reconnect: Arc::new(tokio::sync::Notify::new()),
            heartbeat: heartbeat.clone(),
            url: normalize_ws_url(url),
            registration,
            p2p_port,
            nat_type,
            candidate_endpoints,
            initial_reconnect_delay: INITIAL_RECONNECT_DELAY,
            max_reconnect_delay: MAX_RECONNECT_DELAY,
        };

        let reconnect = connection_config.reconnect.clone();
        let service_groups = Arc::new(StdMutex::new(ServiceGroupCache::default()));
        let task = tokio::spawn(connection_manager(
            connection_config,
            outbound_rx,
            service_groups.clone(),
            event_tx,
            assigned_ip_tx,
            assigned_virtual_ips_tx,
            relay_endpoint_tx,
            relay_endpoints_tx,
            known_peers_tx,
            join_requests.clone(),
            invitations.clone(),
            network_join_previews.clone(),
            coordinator_candidates.clone(),
            admin_recoveries.clone(),
            shutdown_rx,
        ));

        let client = Self {
            registered_node_id,
            service_groups,
            tx: outbound_tx,
            event_rx: Arc::new(RwLock::new(event_rx)),
            assigned_ip_rx,
            assigned_virtual_ips_rx,
            relay_endpoint_rx,
            relay_endpoints_rx,
            known_peers_rx,
            shutdown_tx,
            reconnect,
            heartbeat,
            task: StdMutex::new(Some(task)),
            join_requests,
            join_request_gate: Arc::new(Mutex::new(())),
            invitations,
            invitation_gate: Arc::new(Mutex::new(())),
            network_join_previews,
            network_join_preview_gate: Arc::new(Mutex::new(())),
            coordinator_candidates,
            coordinator_candidate_gate: Arc::new(Mutex::new(())),
            admin_recoveries,
            admin_recovery_gate: Arc::new(Mutex::new(())),
        };

        client.wait_for_initial_registration().await?;
        Ok(client)
    }

    /// 获取分配的虚拟IP (IPv6)
    pub async fn assigned_ip(&self) -> Option<Ipv6Addr> {
        *self.assigned_ip_rx.borrow()
    }

    /// 获取分配的双栈虚拟IP
    pub async fn assigned_virtual_ips(&self) -> Option<VirtualIps> {
        self.assigned_virtual_ips_rx.borrow().clone()
    }

    pub async fn relay_endpoint(&self) -> Option<RelayEndpoint> {
        self.relay_endpoint_rx.borrow().clone()
    }

    pub async fn relay_endpoints(&self) -> Vec<RelayEndpoint> {
        self.relay_endpoints_rx.borrow().clone()
    }

    /// 获取信令层已知的在线节点快照。
    pub async fn known_peers(&self) -> Vec<PeerInfo> {
        self.known_peers_rx.borrow().clone()
    }

    /// 发送消息
    pub fn send(&self, msg: SignalingMessage) -> Result<()> {
        self.tx.send(OutboundMessage {
            message: msg,
            dispatch: None,
        })?;
        Ok(())
    }

    /// 发送心跳
    pub fn send_heartbeat(&self) -> Result<()> {
        self.send(SignalingMessage::heartbeat())
    }

    pub(crate) async fn submit_join_request(
        &self,
        request: JoinRequest,
    ) -> std::result::Result<JoinRequestStatusSnapshot, JoinRequestControlError> {
        let request_id = request.request_id.clone();
        match self
            .send_join_request_operation(
                SignalingMessage::JoinRequestSubmit {
                    request: Box::new(request),
                },
                PendingJoinRequest::Status(request_id),
            )
            .await?
        {
            JoinRequestResponse::Status(status) => Ok(status),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn list_join_requests(
        &self,
        network_id: NetworkId,
    ) -> std::result::Result<Vec<JoinRequest>, JoinRequestControlError> {
        match self
            .send_join_request_operation(
                SignalingMessage::JoinRequestList {
                    network_id: network_id.clone(),
                },
                PendingJoinRequest::List(network_id),
            )
            .await?
        {
            JoinRequestResponse::List(requests) => Ok(requests),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    /// Fetch the bounded network-wide audit replay from the Coordinator. A
    /// Coordinator that predates this message never answers, so callers must
    /// handle `TimedOut` as "network activity is not available yet".
    pub(crate) async fn list_network_activity(
        &self,
        network_id: NetworkId,
        limit: u32,
    ) -> std::result::Result<Vec<AuditEntry>, JoinRequestControlError> {
        match self
            .send_join_request_operation(
                SignalingMessage::NetworkActivityList {
                    network_id: network_id.clone(),
                    limit,
                },
                PendingJoinRequest::Activity(network_id),
            )
            .await?
        {
            JoinRequestResponse::Activity(entries) => Ok(entries),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    /// Mirror this node's own recorded actions to the Coordinator so the shared
    /// network activity feed also shows what members did on their own nodes.
    /// Fire-and-forget on purpose: the reply path stays the existing
    /// ``NetworkActivityList`` replay, and a Coordinator that predates this
    /// message simply drops the frame, so callers must keep the entries pending
    /// until a later refresh confirms them.
    pub(crate) fn publish_network_activity(
        &self,
        network_id: NetworkId,
        entries: Vec<ActivityEntry>,
    ) -> Result<()> {
        self.send(SignalingMessage::NetworkActivityPublish {
            network_id,
            entries,
        })
    }

    pub(crate) async fn list_network_members(
        &self,
        network_id: NetworkId,
    ) -> std::result::Result<NetworkMemberDirectory, JoinRequestControlError> {
        self.list_network_members_until(network_id, None).await
    }

    pub(crate) fn registered_node_id(&self) -> &NodeId {
        &self.registered_node_id
    }

    pub(crate) async fn network_groups(
        &self,
        network_id: NetworkId,
        operation: NetworkGroupOperation,
    ) -> std::result::Result<NetworkGroupReply, JoinRequestControlError> {
        self.network_groups_until(network_id, operation, None).await
    }

    async fn network_groups_until(
        &self,
        network_id: NetworkId,
        operation: NetworkGroupOperation,
        deadline: Option<Instant>,
    ) -> std::result::Result<NetworkGroupReply, JoinRequestControlError> {
        let mut request_nonce = [0; 16];
        getrandom::fill(&mut request_nonce).map_err(|_| JoinRequestControlError::Unavailable)?;
        let payload =
            serde_json::to_vec(&operation).map_err(|_| JoinRequestControlError::Unavailable)?;
        if payload.len() > MAX_SIGNALING_MESSAGE_SIZE - 256 {
            return Err(JoinRequestControlError::Unavailable);
        }
        let response = self
            .send_join_request_operation_until(
                SignalingMessage::NetworkGroups {
                    network_id: network_id.clone(),
                    request_nonce,
                    payload,
                },
                PendingJoinRequest::Groups(network_id.clone(), request_nonce),
                deadline,
            )
            .await?;
        let JoinRequestResponse::Groups(payload) = response else {
            return Err(JoinRequestControlError::InvalidResponse);
        };
        let reply = serde_json::from_slice::<NetworkGroupReply>(&payload)
            .map_err(|_| JoinRequestControlError::InvalidResponse)?;
        let valid = match (&operation, &reply) {
            (_, NetworkGroupReply::Rejected(_)) => true,
            (NetworkGroupOperation::Read, NetworkGroupReply::State(state)) => {
                state.catalog.network_id == network_id && state.catalog.validate().is_ok()
            }
            (NetworkGroupOperation::Apply { change, .. }, NetworkGroupReply::State(state)) => {
                state.catalog.network_id == network_id
                    && state.catalog.validate().is_ok()
                    && Some(state.catalog.revision) == change.expected_revision.checked_add(1)
            }
            (
                NetworkGroupOperation::Preview { change, .. },
                NetworkGroupReply::Preview(preview),
            ) => {
                preview.network_id == network_id
                    && preview.changes.base_revision == change.expected_revision
                    && Some(preview.changes.candidate_revision)
                        == change.expected_revision.checked_add(1)
            }
            (
                NetworkGroupOperation::Resolve { subject, group_ids },
                NetworkGroupReply::Resolved(resolved),
            ) => {
                resolved.memberships.len() == group_ids.len()
                    && resolved
                        .groups_for(&network_id, subject, group_ids)
                        .is_some()
            }
            _ => false,
        };
        if !valid {
            return Err(JoinRequestControlError::InvalidResponse);
        }
        if matches!(
            (&operation, &reply),
            (
                NetworkGroupOperation::Apply { .. },
                NetworkGroupReply::State(_)
            )
        ) {
            let mut cache = self
                .service_groups
                .lock()
                .expect("service group cache lock");
            cache.generation = cache.generation.wrapping_add(1);
            cache.entries.retain(|entry| entry.network_id != network_id);
        }
        Ok(reply)
    }

    pub(crate) async fn admin_get_allocation(
        &self,
        network_id: NetworkId,
    ) -> std::result::Result<fuckipv6_common::NetworkAllocation, JoinRequestControlError> {
        let response = self
            .send_join_request_operation_until(
                SignalingMessage::AdminGetAllocation {
                    network_id: network_id.clone(),
                },
                PendingJoinRequest::AdminAllocation(network_id),
                None,
            )
            .await?;
        match response {
            JoinRequestResponse::AdminAllocation(allocation) => Ok(allocation),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn admin_update_allocation(
        &self,
        network_id: NetworkId,
        allocation: fuckipv6_common::NetworkAllocation,
    ) -> std::result::Result<fuckipv6_common::NetworkAllocation, JoinRequestControlError> {
        let response = self
            .send_join_request_operation_until(
                SignalingMessage::AdminUpdateAllocation {
                    network_id: network_id.clone(),
                    allocation,
                },
                PendingJoinRequest::AdminAllocation(network_id),
                None,
            )
            .await?;
        match response {
            JoinRequestResponse::AdminAllocation(allocation) => Ok(allocation),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn admin_get_blacklist(
        &self,
        network_id: NetworkId,
    ) -> std::result::Result<(Vec<String>, bool), JoinRequestControlError> {
        let response = self
            .send_join_request_operation_until(
                SignalingMessage::AdminGetBlacklist {
                    network_id: network_id.clone(),
                },
                PendingJoinRequest::AdminBlacklist(network_id),
                None,
            )
            .await?;
        match response {
            JoinRequestResponse::AdminBlacklist { clients, changed } => Ok((clients, changed)),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn admin_ban_client(
        &self,
        network_id: NetworkId,
        client_id: String,
    ) -> std::result::Result<(Vec<String>, bool), JoinRequestControlError> {
        let response = self
            .send_join_request_operation_until(
                SignalingMessage::AdminBanClient {
                    network_id: network_id.clone(),
                    client_id,
                },
                PendingJoinRequest::AdminBlacklist(network_id),
                None,
            )
            .await?;
        match response {
            JoinRequestResponse::AdminBlacklist { clients, changed } => Ok((clients, changed)),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn admin_unban_client(
        &self,
        network_id: NetworkId,
        client_id: String,
    ) -> std::result::Result<(Vec<String>, bool), JoinRequestControlError> {
        let response = self
            .send_join_request_operation_until(
                SignalingMessage::AdminUnbanClient {
                    network_id: network_id.clone(),
                    client_id,
                },
                PendingJoinRequest::AdminBlacklist(network_id),
                None,
            )
            .await?;
        match response {
            JoinRequestResponse::AdminBlacklist { clients, changed } => Ok((clients, changed)),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn admin_remote_node_control(
        &self,
        network_id: NetworkId,
        target_node_id: NodeId,
        action: fuckipv6_common::protocol::AdminRemoteNodeAction,
    ) -> std::result::Result<(bool, String), JoinRequestControlError> {
        let response = self
            .send_join_request_operation_until(
                SignalingMessage::AdminRemoteNodeControl {
                    network_id: network_id.clone(),
                    target_node_id: target_node_id.clone(),
                    action,
                },
                PendingJoinRequest::AdminRemoteNodeControl(network_id, target_node_id),
                None,
            )
            .await?;
        match response {
            JoinRequestResponse::AdminRemoteNodeControl { ok, message } => Ok((ok, message)),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn resolve_network_groups(
        &self,
        network_id: &NetworkId,
        subject: &NodeId,
        group_ids: &BTreeSet<GroupId>,
    ) -> Option<ResolvedNetworkGroups> {
        match self
            .network_groups_until(
                network_id.clone(),
                NetworkGroupOperation::Resolve {
                    subject: subject.clone(),
                    group_ids: group_ids.clone(),
                },
                Some(Instant::now() + SERVICE_GROUP_REQUEST_TIMEOUT),
            )
            .await
            .ok()?
        {
            NetworkGroupReply::Resolved(resolved) => Some(resolved),
            _ => None,
        }
    }

    /// Bound rechecks on the data path without deriving custom groups from the
    /// member directory. Both negative and positive observations expire.
    pub(crate) async fn service_group_memberships(
        &self,
        network_id: &NetworkId,
        subject: &NodeId,
        access_epoch: u64,
        required: &BTreeSet<GroupId>,
        fresh: bool,
    ) -> Option<BTreeSet<GroupId>> {
        if required.is_empty() {
            return Some(BTreeSet::new());
        }
        if access_epoch == 0 {
            return None;
        }
        let now = Instant::now();
        let matches = |entry: &ServiceGroupCacheEntry| {
            entry.network_id == *network_id
                && entry.subject == *subject
                && entry.access_epoch == access_epoch
                && entry.required == *required
        };
        let generation = {
            let cache = self.service_groups.lock().ok()?;
            if !cache.registered || *self.shutdown_tx.borrow() {
                return None;
            }
            if !fresh {
                if let Some(entry) = cache
                    .entries
                    .iter()
                    .find(|entry| entry.expires > now && matches(entry))
                {
                    return entry.groups.clone();
                }
            }
            cache.generation
        };
        let groups = self
            .resolve_network_groups(network_id, subject, required)
            .await
            .filter(|evidence| evidence.access_epoch == access_epoch)
            .and_then(|evidence| evidence.groups_for(network_id, subject, required));
        let mut cache = self.service_groups.lock().ok()?;
        if !cache.registered || cache.generation != generation || *self.shutdown_tx.borrow() {
            return None;
        }
        cache
            .entries
            .retain(|entry| entry.expires > now && !matches(entry));
        if cache.entries.len() >= MAX_SERVICE_GROUP_CACHE_ENTRIES {
            cache.entries.pop_front();
        }
        cache.entries.push_back(ServiceGroupCacheEntry {
            network_id: network_id.clone(),
            subject: subject.clone(),
            access_epoch,
            required: required.clone(),
            groups: groups.clone(),
            expires: now + SERVICE_GROUP_CACHE_TTL,
        });
        groups
    }

    pub(crate) async fn list_network_members_until(
        &self,
        network_id: NetworkId,
        deadline: Option<Instant>,
    ) -> std::result::Result<NetworkMemberDirectory, JoinRequestControlError> {
        match self
            .send_join_request_operation_until(
                SignalingMessage::MemberDirectoryList {
                    network_id: network_id.clone(),
                },
                PendingJoinRequest::MemberDirectory(network_id),
                deadline,
            )
            .await?
        {
            JoinRequestResponse::MemberDirectory(directory) => Ok(directory),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn review_join_requests(
        &self,
        network_id: NetworkId,
        reviews: Vec<JoinRequestBatchReviewItem>,
    ) -> std::result::Result<Vec<JoinRequestReviewResult>, JoinRequestControlError> {
        let request_ids = reviews
            .iter()
            .map(|review| review.request_id.clone())
            .collect::<Vec<_>>();
        let (message, expected) = if reviews.len() == 1 {
            let review = reviews.into_iter().next().expect("one review");
            (
                SignalingMessage::JoinRequestReview {
                    network_id: network_id.clone(),
                    request_id: review.request_id,
                    expected_revision: review.expected_revision,
                    action: review.action,
                    note: review.note,
                },
                PendingJoinRequest::Review {
                    network_id,
                    request_ids,
                },
            )
        } else {
            (
                SignalingMessage::JoinRequestBatchReview {
                    network_id: network_id.clone(),
                    reviews,
                },
                PendingJoinRequest::Review {
                    network_id,
                    request_ids,
                },
            )
        };
        match self.send_join_request_operation(message, expected).await? {
            JoinRequestResponse::Review { reviews, .. } => Ok(reviews),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn preview_member_removal(
        &self,
        request: MemberRemovalPreviewRequest,
    ) -> std::result::Result<MemberRemovalPreview, JoinRequestControlError> {
        self.preview_member_removal_until(request, None).await
    }

    pub(crate) async fn preview_member_removal_until(
        &self,
        request: MemberRemovalPreviewRequest,
        deadline: Option<Instant>,
    ) -> std::result::Result<MemberRemovalPreview, JoinRequestControlError> {
        match self
            .send_join_request_operation_until(
                SignalingMessage::MemberRemovalPreview {
                    request: request.clone(),
                },
                PendingJoinRequest::RemovalPreview(request),
                deadline,
            )
            .await?
        {
            JoinRequestResponse::RemovalPreview(preview) => Ok(preview),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn change_member_lifecycle(
        &self,
        request: MemberLifecycleChangeRequest,
    ) -> std::result::Result<MemberLifecycleChange, JoinRequestControlError> {
        self.change_member_lifecycle_until(request, None).await
    }

    pub(crate) async fn change_member_lifecycle_until(
        &self,
        request: MemberLifecycleChangeRequest,
        deadline: Option<Instant>,
    ) -> std::result::Result<MemberLifecycleChange, JoinRequestControlError> {
        match self
            .send_join_request_operation_until(
                SignalingMessage::MemberLifecycleChange {
                    request: request.clone(),
                },
                PendingJoinRequest::LifecycleChange(request),
                deadline,
            )
            .await?
        {
            JoinRequestResponse::LifecycleChanged(change) => Ok(change),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn withdraw_join_request(
        &self,
        network_id: NetworkId,
        request_id: JoinRequestId,
    ) -> std::result::Result<JoinRequestStatusSnapshot, JoinRequestControlError> {
        match self
            .send_join_request_operation(
                SignalingMessage::JoinRequestWithdraw {
                    network_id,
                    request_id: request_id.clone(),
                },
                PendingJoinRequest::Status(request_id),
            )
            .await?
        {
            JoinRequestResponse::Status(status) => Ok(status),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    pub(crate) async fn resubmit_join_request(
        &self,
        network_id: NetworkId,
        request_id: JoinRequestId,
        expected_revision: u64,
        reason: String,
    ) -> std::result::Result<JoinRequestStatusSnapshot, JoinRequestControlError> {
        match self
            .send_join_request_operation(
                SignalingMessage::JoinRequestResubmit {
                    network_id,
                    request_id: request_id.clone(),
                    expected_revision,
                    reason,
                },
                PendingJoinRequest::Status(request_id),
            )
            .await?
        {
            JoinRequestResponse::Status(status) => Ok(status),
            _ => Err(JoinRequestControlError::InvalidResponse),
        }
    }

    async fn send_join_request_operation(
        &self,
        message: SignalingMessage,
        expected: PendingJoinRequest,
    ) -> std::result::Result<JoinRequestResponse, JoinRequestControlError> {
        self.send_join_request_operation_until(message, expected, None)
            .await
    }

    async fn send_join_request_operation_until(
        &self,
        message: SignalingMessage,
        expected: PendingJoinRequest,
        deadline: Option<Instant>,
    ) -> std::result::Result<JoinRequestResponse, JoinRequestControlError> {
        if !self.signaling_link_healthy() {
            return Err(JoinRequestControlError::Unavailable);
        }
        let _gate = match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, self.join_request_gate.lock())
                .await
                .map_err(|_| JoinRequestControlError::DispatchExpired)?,
            None => self.join_request_gate.lock().await,
        };
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(JoinRequestControlError::DispatchExpired);
        }
        let response_deadline = Instant::now() + JOIN_REQUEST_RESPONSE_TIMEOUT;
        let dispatch = deadline.map(|deadline| {
            Arc::new(ScopedDispatch {
                deadline: deadline.min(response_deadline),
                attempted: AtomicBool::new(false),
            })
        });
        let receiver = self.join_requests.register(expected, dispatch.clone())?;
        if self
            .tx
            .send(OutboundMessage {
                message,
                dispatch: dispatch.clone(),
            })
            .is_err()
        {
            self.join_requests
                .fail_pending(JoinRequestControlError::Disconnected);
            return Err(JoinRequestControlError::Unavailable);
        }
        let deadline = dispatch
            .as_ref()
            .map_or(response_deadline, |dispatch| dispatch.deadline);
        match tokio::time::timeout_at(deadline, receiver).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => Err(JoinRequestControlError::Disconnected),
            Err(_) => {
                self.join_requests
                    .fail_pending(JoinRequestControlError::TimedOut);
                if dispatch.is_some_and(|dispatch| !dispatch.attempted.load(Ordering::Acquire)) {
                    Err(JoinRequestControlError::DispatchExpired)
                } else {
                    Err(JoinRequestControlError::TimedOut)
                }
            }
        }
    }

    pub(crate) async fn coordinator_candidate_status(
        &self,
        network_id: NetworkId,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        self.send_coordinator_candidate_operation(
            SignalingMessage::CoordinatorCandidateStatusRequest {
                network_id: network_id.clone(),
            },
            PendingCoordinatorCandidate::Status(network_id),
        )
        .await
    }

    #[allow(dead_code)] // Called by the runtime takeover loop.
    pub(crate) async fn issue_emergency_leader(
        &self,
        network_id: NetworkId,
    ) -> std::result::Result<CoordinatorEmergencyLeaderResponse, CoordinatorCandidateControlError>
    {
        self.send_coordinator_candidate_operation_response(
            SignalingMessage::CoordinatorEmergencyLeaderIssue {
                network_id: network_id.clone(),
            },
            PendingCoordinatorCandidate::EmergencyIssue { network_id },
        )
        .await?
        .into_emergency()
    }

    #[allow(dead_code)] // Called by the runtime takeover loop.
    pub(crate) async fn renew_emergency_leader(
        &self,
        network_id: NetworkId,
        credential: CoordinatorEmergencyWriteCredential,
    ) -> std::result::Result<CoordinatorEmergencyLeaderResponse, CoordinatorCandidateControlError>
    {
        let expected = PendingCoordinatorCandidate::EmergencyRenew {
            network_id: network_id.clone(),
            leader: credential.leader.clone(),
            emergency_epoch: credential.emergency_epoch,
            candidate_config_revision: credential.candidate_config_revision,
        };
        self.send_coordinator_candidate_operation_response(
            SignalingMessage::CoordinatorEmergencyLeaderRenew {
                network_id,
                credential,
            },
            expected,
        )
        .await?
        .into_emergency()
    }

    pub(crate) async fn recover_coordinator(
        &self,
        report: CoordinatorRecoveryReport,
    ) -> std::result::Result<CoordinatorRecoveryResponse, CoordinatorCandidateControlError> {
        let expected = PendingCoordinatorCandidate::Recovery {
            network_id: report.network_id.clone(),
        };
        self.send_coordinator_candidate_operation_response(
            SignalingMessage::CoordinatorRecoveryRequest { report },
            expected,
        )
        .await?
        .into_recovery()
    }

    pub(crate) async fn update_coordinator_candidates(
        &self,
        config: CoordinatorCandidateConfig,
        expected_revision: u64,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        let expected = PendingCoordinatorCandidate::Config {
            network_id: config.network_id.clone(),
            revision: config.revision,
        };
        self.send_coordinator_candidate_operation(
            SignalingMessage::CoordinatorCandidateConfigUpdate {
                expected_revision,
                config,
            },
            expected,
        )
        .await
    }

    pub(crate) async fn update_coordinator_candidates_authorized(
        &self,
        config: CoordinatorCandidateConfig,
        expected_revision: u64,
        credential: CoordinatorWriteCredential,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        let expected = PendingCoordinatorCandidate::Config {
            network_id: config.network_id.clone(),
            revision: config.revision,
        };
        self.send_coordinator_candidate_operation(
            SignalingMessage::CoordinatorCandidateConfigUpdateAuthorized {
                expected_revision,
                config,
                credential,
            },
            expected,
        )
        .await
    }

    pub(crate) async fn install_coordinator_term(
        &self,
        term: CoordinatorTerm,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        let expected = PendingCoordinatorCandidate::TermInstall {
            network_id: term.network_id.clone(),
            term: term.term,
            fencing_token: term.fencing_token.0,
        };
        self.send_coordinator_candidate_operation(
            SignalingMessage::CoordinatorTermInstall { term },
            expected,
        )
        .await
    }

    pub(crate) async fn renew_coordinator_term_lease(
        &self,
        credential: CoordinatorWriteCredential,
        new_expires_at_unix_ms: u64,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        let expected = PendingCoordinatorCandidate::TermLeaseRenew {
            network_id: credential.network_id.clone(),
            term: credential.term,
            fencing_token: credential.fencing_token.0,
            expires_at_unix_ms: new_expires_at_unix_ms,
        };
        self.send_coordinator_candidate_operation(
            SignalingMessage::CoordinatorTermLeaseRenew {
                credential,
                new_expires_at_unix_ms,
            },
            expected,
        )
        .await
    }

    #[allow(dead_code)] // Called by the runtime takeover loop.
    pub(crate) async fn propose_coordinator_election(
        &self,
        proposal: CoordinatorElectionProposal,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        let expected = PendingCoordinatorCandidate::ElectionPropose {
            network_id: proposal.network_id.clone(),
            proposal_id: proposal.proposal_id.clone(),
        };
        self.send_coordinator_candidate_operation(
            SignalingMessage::CoordinatorElectionPropose { proposal },
            expected,
        )
        .await
    }

    #[allow(dead_code)] // Called by the runtime takeover loop.
    pub(crate) async fn vote_coordinator_election(
        &self,
        proposal_id: ContentHash,
        vote: CoordinatorElectionVote,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        let expected = PendingCoordinatorCandidate::ElectionVote {
            network_id: vote.network_id.clone(),
            proposal_id: proposal_id.clone(),
            vote: vote.clone(),
        };
        self.send_coordinator_candidate_operation(
            SignalingMessage::CoordinatorElectionVote { proposal_id, vote },
            expected,
        )
        .await
    }

    #[allow(dead_code)] // Called by the runtime takeover loop.
    pub(crate) async fn timeout_coordinator_election(
        &self,
        network_id: NetworkId,
        proposal_id: ContentHash,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        let expected = PendingCoordinatorCandidate::ElectionTimeout {
            network_id: network_id.clone(),
            proposal_id: proposal_id.clone(),
        };
        self.send_coordinator_candidate_operation(
            SignalingMessage::CoordinatorElectionTimeout {
                network_id,
                proposal_id,
            },
            expected,
        )
        .await
    }

    pub(crate) async fn publish_coordinator_candidate_declaration(
        &self,
        declaration: CoordinatorCandidateDeclaration,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        let expected = PendingCoordinatorCandidate::Declaration {
            network_id: declaration.network_id.clone(),
            config_revision: declaration.candidate_config_revision,
        };
        self.send_coordinator_candidate_operation(
            SignalingMessage::CoordinatorCandidateDeclarationPublish { declaration },
            expected,
        )
        .await
    }

    async fn send_coordinator_candidate_operation(
        &self,
        message: SignalingMessage,
        expected: PendingCoordinatorCandidate,
    ) -> std::result::Result<CoordinatorCandidateStatus, CoordinatorCandidateControlError> {
        self.send_coordinator_candidate_operation_response(message, expected)
            .await?
            .into_status()
    }

    async fn send_coordinator_candidate_operation_response(
        &self,
        message: SignalingMessage,
        expected: PendingCoordinatorCandidate,
    ) -> std::result::Result<CoordinatorCandidateOperationResponse, CoordinatorCandidateControlError>
    {
        let _gate = self.coordinator_candidate_gate.lock().await;
        let receiver = self.coordinator_candidates.register(expected)?;
        if self.send(message).is_err() {
            self.coordinator_candidates
                .fail_pending(CoordinatorCandidateControlError::Disconnected);
            return Err(CoordinatorCandidateControlError::Unavailable);
        }
        match tokio::time::timeout(COORDINATOR_CANDIDATE_RESPONSE_TIMEOUT, receiver).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => Err(CoordinatorCandidateControlError::Disconnected),
            Err(_) => {
                self.coordinator_candidates
                    .fail_pending(CoordinatorCandidateControlError::TimedOut);
                Err(CoordinatorCandidateControlError::TimedOut)
            }
        }
    }

    pub(crate) async fn submit_admin_recovery(
        &self,
        request: AdminRecoveryRequest,
    ) -> std::result::Result<AdminRecoveryStatusView, AdminRecoveryControlError> {
        let network_id = request.proposal.network_id.clone();
        let request_id = request.proposal.request_id.clone();
        match self
            .send_admin_recovery_operation(
                SignalingMessage::AdminRecoverySubmit {
                    request: Box::new(request),
                },
                PendingAdminRecovery::Submit {
                    network_id,
                    request_id,
                },
            )
            .await?
        {
            AdminRecoveryResponse::Status(status) => Ok(*status),
            AdminRecoveryResponse::List(_) => Err(AdminRecoveryControlError::InvalidResponse),
        }
    }

    pub(crate) async fn get_admin_recovery_status(
        &self,
        network_id: NetworkId,
        request_id: AdminRecoveryRequestId,
    ) -> std::result::Result<AdminRecoveryStatusView, AdminRecoveryControlError> {
        match self
            .send_admin_recovery_operation(
                SignalingMessage::AdminRecoveryStatus {
                    network_id: network_id.clone(),
                    request_id: request_id.clone(),
                },
                PendingAdminRecovery::Status {
                    network_id,
                    request_id,
                },
            )
            .await?
        {
            AdminRecoveryResponse::Status(status) => Ok(*status),
            AdminRecoveryResponse::List(_) => Err(AdminRecoveryControlError::InvalidResponse),
        }
    }

    pub(crate) async fn list_admin_recoveries(
        &self,
        network_id: NetworkId,
    ) -> std::result::Result<Vec<AdminRecoveryStatusView>, AdminRecoveryControlError> {
        match self
            .send_admin_recovery_operation(
                SignalingMessage::AdminRecoveryList {
                    network_id: network_id.clone(),
                },
                PendingAdminRecovery::List { network_id },
            )
            .await?
        {
            AdminRecoveryResponse::List(requests) => Ok(requests),
            AdminRecoveryResponse::Status(_) => Err(AdminRecoveryControlError::InvalidResponse),
        }
    }

    pub(crate) async fn revoke_admin_recovery(
        &self,
        network_id: NetworkId,
        request_id: AdminRecoveryRequestId,
        reason: String,
    ) -> std::result::Result<AdminRecoveryStatusView, AdminRecoveryControlError> {
        match self
            .send_admin_recovery_operation(
                SignalingMessage::AdminRecoveryRevoke {
                    network_id: network_id.clone(),
                    request_id: request_id.clone(),
                    reason,
                },
                PendingAdminRecovery::Revoke {
                    network_id,
                    request_id,
                },
            )
            .await?
        {
            AdminRecoveryResponse::Status(status) => Ok(*status),
            AdminRecoveryResponse::List(_) => Err(AdminRecoveryControlError::InvalidResponse),
        }
    }

    pub(crate) async fn execute_admin_recovery(
        &self,
        network_id: NetworkId,
        request_id: AdminRecoveryRequestId,
    ) -> std::result::Result<AdminRecoveryStatusView, AdminRecoveryControlError> {
        match self
            .send_admin_recovery_operation(
                SignalingMessage::AdminRecoveryExecute {
                    network_id: network_id.clone(),
                    request_id: request_id.clone(),
                },
                PendingAdminRecovery::Execute {
                    network_id,
                    request_id,
                },
            )
            .await?
        {
            AdminRecoveryResponse::Status(status) => Ok(*status),
            AdminRecoveryResponse::List(_) => Err(AdminRecoveryControlError::InvalidResponse),
        }
    }

    async fn send_admin_recovery_operation(
        &self,
        message: SignalingMessage,
        expected: PendingAdminRecovery,
    ) -> std::result::Result<AdminRecoveryResponse, AdminRecoveryControlError> {
        let _gate = self.admin_recovery_gate.lock().await;
        let receiver = self.admin_recoveries.register(expected)?;
        if self.send(message).is_err() {
            self.admin_recoveries
                .fail_pending(AdminRecoveryControlError::Disconnected);
            return Err(AdminRecoveryControlError::Unavailable);
        }
        match tokio::time::timeout(ADMIN_RECOVERY_RESPONSE_TIMEOUT, receiver).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => Err(AdminRecoveryControlError::Disconnected),
            Err(_) => {
                self.admin_recoveries
                    .fail_pending(AdminRecoveryControlError::TimedOut);
                Err(AdminRecoveryControlError::TimedOut)
            }
        }
    }

    pub(crate) async fn create_invitation(
        &self,
        request: InvitationCreateRequest,
    ) -> std::result::Result<IssuedInvitation, InvitationControlError> {
        let network_id = request.network_id.clone();
        match self
            .send_invitation_operation(
                SignalingMessage::InvitationCreate { request },
                PendingInvitation::Create(network_id),
            )
            .await?
        {
            InvitationResponse::Created(issued) => Ok(issued),
            _ => Err(InvitationControlError::InvalidResponse),
        }
    }

    pub(crate) async fn list_invitations(
        &self,
        network_id: NetworkId,
    ) -> std::result::Result<Vec<InvitationStatusView>, InvitationControlError> {
        match self
            .send_invitation_operation(
                SignalingMessage::InvitationList {
                    network_id: network_id.clone(),
                },
                PendingInvitation::List(network_id),
            )
            .await?
        {
            InvitationResponse::List(invitations) => Ok(invitations),
            _ => Err(InvitationControlError::InvalidResponse),
        }
    }

    pub(crate) async fn get_invitation_status(
        &self,
        network_id: NetworkId,
        invitation_id: InvitationId,
    ) -> std::result::Result<InvitationStatusView, InvitationControlError> {
        match self
            .send_invitation_operation(
                SignalingMessage::InvitationStatus {
                    network_id: network_id.clone(),
                    invitation_id: invitation_id.clone(),
                },
                PendingInvitation::Status {
                    network_id,
                    invitation_id,
                },
            )
            .await?
        {
            InvitationResponse::Status(invitation) => Ok(invitation),
            _ => Err(InvitationControlError::InvalidResponse),
        }
    }

    pub(crate) async fn revoke_invitation(
        &self,
        network_id: NetworkId,
        invitation_id: InvitationId,
        expected_revision: u64,
    ) -> std::result::Result<InvitationStatusView, InvitationControlError> {
        match self
            .send_invitation_operation(
                SignalingMessage::InvitationRevoke {
                    network_id: network_id.clone(),
                    invitation_id: invitation_id.clone(),
                    expected_revision,
                },
                PendingInvitation::Revoke {
                    network_id,
                    invitation_id,
                },
            )
            .await?
        {
            InvitationResponse::Revoked(invitation) => Ok(invitation),
            _ => Err(InvitationControlError::InvalidResponse),
        }
    }

    pub(crate) async fn preview_invitation(
        &self,
        network_id: NetworkId,
        code: InvitationCode,
    ) -> std::result::Result<InvitationPreview, InvitationControlError> {
        match self
            .send_invitation_operation(
                SignalingMessage::InvitationPreview {
                    request: fuckipv6_common::domain::InvitationPreviewRequest {
                        network_id: network_id.clone(),
                        code,
                    },
                },
                PendingInvitation::Preview(network_id),
            )
            .await?
        {
            InvitationResponse::Preview(preview) => Ok(*preview),
            _ => Err(InvitationControlError::InvalidResponse),
        }
    }

    pub(crate) async fn redeem_invitation(
        &self,
        request: InvitationRedeemRequest,
    ) -> std::result::Result<InvitationRedemption, InvitationControlError> {
        let network_id = request.network_id.clone();
        let invitation_id = request.invitation_id.clone();
        match self
            .send_invitation_operation(
                SignalingMessage::InvitationRedeem { request },
                PendingInvitation::Redeem {
                    network_id,
                    invitation_id,
                },
            )
            .await?
        {
            InvitationResponse::Redemption(redemption) => Ok(*redemption),
            _ => Err(InvitationControlError::InvalidResponse),
        }
    }

    pub(crate) async fn preview_network_join(
        &self,
        request: NetworkJoinPreviewRequest,
    ) -> std::result::Result<NetworkJoinPreview, NetworkJoinPreviewControlError> {
        if !self.signaling_link_healthy() {
            return Err(NetworkJoinPreviewControlError::Unavailable);
        }
        let _gate = self.network_join_preview_gate.lock().await;
        let receiver = self.network_join_previews.register(request.clone())?;
        if self
            .send(SignalingMessage::NetworkJoinPreview { request })
            .is_err()
        {
            self.network_join_previews
                .fail_pending(NetworkJoinPreviewControlError::Disconnected);
            return Err(NetworkJoinPreviewControlError::Unavailable);
        }
        match tokio::time::timeout(NETWORK_JOIN_PREVIEW_RESPONSE_TIMEOUT, receiver).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => Err(NetworkJoinPreviewControlError::Disconnected),
            Err(_) => {
                self.network_join_previews
                    .fail_pending(NetworkJoinPreviewControlError::TimedOut);
                Err(NetworkJoinPreviewControlError::TimedOut)
            }
        }
    }

    async fn send_invitation_operation(
        &self,
        message: SignalingMessage,
        expected: PendingInvitation,
    ) -> std::result::Result<InvitationResponse, InvitationControlError> {
        if !self.signaling_link_healthy() {
            return Err(InvitationControlError::Unavailable);
        }
        let _gate = self.invitation_gate.lock().await;
        let receiver = self.invitations.register(expected)?;
        if self.send(message).is_err() {
            self.invitations
                .fail_pending(InvitationControlError::Disconnected);
            return Err(InvitationControlError::Unavailable);
        }
        match tokio::time::timeout(INVITATION_RESPONSE_TIMEOUT, receiver).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => Err(InvitationControlError::Disconnected),
            Err(_) => {
                self.invitations
                    .fail_pending(InvitationControlError::TimedOut);
                Err(InvitationControlError::TimedOut)
            }
        }
    }

    /// 关闭信令连接，并等待连接任务退出。
    pub async fn close(&self) -> Result<()> {
        self.close_bounded(CLOSE_TIMEOUT).await?;
        Ok(())
    }

    pub(crate) async fn close_bounded(
        &self,
        total_timeout: Duration,
    ) -> std::result::Result<(), SignalingCloseError> {
        tracing::info!("正在关闭信令连接...");
        let _ = self.shutdown_tx.send(true);
        let mut task = {
            let mut slot = self.task.lock().expect("signaling task slot poisoned");
            slot.take()
        };
        let Some(mut task) = task.take() else {
            return Ok(());
        };
        match tokio::time::timeout(total_timeout, &mut task).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) if error.is_cancelled() => Ok(()),
            Ok(Err(error)) => Err(SignalingCloseError::TaskFailed(error)),
            Err(_) => {
                task.abort();
                *self.task.lock().expect("signaling task slot poisoned") = Some(task);
                Err(SignalingCloseError::TimedOut)
            }
        }
    }

    /// 同步触发信令管理器关闭。Async callers should prefer [`close`](Self::close)
    /// so listener/task teardown can be observed.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self
            .task
            .lock()
            .expect("signaling task slot poisoned")
            .take()
        {
            task.abort();
        }
    }

    fn signaling_link_healthy(&self) -> bool {
        if self.heartbeat.elapsed() < SIGNALING_HEARTBEAT_TIMEOUT {
            return true;
        }
        self.request_reconnect();
        false
    }

    /// Host path notification, scoped to this existing transport session. It
    /// bypasses reconnect backoff without replacing identity or packet I/O.
    pub(crate) fn request_reconnect(&self) {
        self.reconnect.notify_one();
    }

    /// 接收事件
    pub async fn recv_event(&self) -> Option<SignalingEvent> {
        self.event_rx.write().await.recv().await
    }

    async fn wait_for_initial_registration(&self) -> Result<()> {
        let mut assigned_ip_rx = self.assigned_ip_rx.clone();
        tokio::time::timeout(Duration::from_secs(5), async move {
            loop {
                if assigned_ip_rx.borrow().is_some() {
                    return Ok(());
                }

                if assigned_ip_rx.changed().await.is_err() {
                    anyhow::bail!("信令连接管理器已停止");
                }
            }
        })
        .await
        .context("等待虚拟 IP 分配超时")?
    }
}

impl Drop for SignalingClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_arguments)]
async fn connection_manager(
    config: ConnectionConfig,
    mut outbound_rx: mpsc::UnboundedReceiver<OutboundMessage>,
    service_groups: Arc<StdMutex<ServiceGroupCache>>,
    event_tx: mpsc::UnboundedSender<SignalingEvent>,
    assigned_ip_tx: watch::Sender<Option<Ipv6Addr>>,
    assigned_virtual_ips_tx: watch::Sender<Option<VirtualIps>>,
    relay_endpoint_tx: watch::Sender<Option<RelayEndpoint>>,
    relay_endpoints_tx: watch::Sender<Vec<RelayEndpoint>>,
    known_peers_tx: watch::Sender<Vec<PeerInfo>>,
    join_requests: Arc<JoinRequestResponseHub>,
    invitations: Arc<InvitationResponseHub>,
    network_join_previews: Arc<NetworkJoinPreviewResponseHub>,
    coordinator_candidates: Arc<CoordinatorCandidateResponseHub>,
    admin_recoveries: Arc<AdminRecoveryResponseHub>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let channels = ConnectionChannels {
        service_groups: &service_groups,
        event_tx: &event_tx,
        assigned_ip_tx: &assigned_ip_tx,
        assigned_virtual_ips_tx: &assigned_virtual_ips_tx,
        relay_endpoint_tx: &relay_endpoint_tx,
        relay_endpoints_tx: &relay_endpoints_tx,
        known_peers_tx: &known_peers_tx,
        join_requests: &join_requests,
        invitations: &invitations,
        network_join_previews: &network_join_previews,
        coordinator_candidates: &coordinator_candidates,
        admin_recoveries: &admin_recoveries,
    };
    let mut pending_outbound = Vec::new();
    let mut state = ConnectionState {
        reconnect_delay: config.initial_reconnect_delay,
        has_connected_once: false,
        assigned_ips: None,
    };

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        tracing::info!("正在连接协调服务器: {}", config.url);
        let connection = tokio::select! {
            result = connect_async_with_config(&config.url, Some(signaling_websocket_config()), true) => result,
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            _ = config.reconnect.notified() => continue,
        };
        let mut immediate_reconnect = false;
        match connection {
            Ok((ws_stream, _)) => {
                tokio::select! {
                    _ = handle_connected_signaling(
                    ws_stream,
                    &config,
                    &mut state,
                    &mut outbound_rx,
                    &mut pending_outbound,
                    channels,
                    &mut shutdown_rx,
                    ) => {},
                    _ = config.reconnect.notified() => {
                        notify_disconnected(channels, "network path changed".into());
                        immediate_reconnect = true;
                    }
                }
            }
            Err(e) => {
                tracing::warn!("连接协调服务器失败: {:?}", e);
                notify_disconnected(channels, format!("{:?}", e));
            }
        }

        if *shutdown_rx.borrow() {
            break;
        }

        if immediate_reconnect {
            continue;
        }

        tokio::select! {
            _ = config.reconnect.notified() => {}
            _ = sleep(state.reconnect_delay) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }

        state.reconnect_delay = (state.reconnect_delay * 2).min(config.max_reconnect_delay);
    }
    service_groups
        .lock()
        .expect("service group cache lock")
        .disconnect();
}

async fn handle_connected_signaling<S>(
    ws_stream: tokio_tungstenite::WebSocketStream<S>,
    config: &ConnectionConfig,
    state: &mut ConnectionState,
    outbound_rx: &mut mpsc::UnboundedReceiver<OutboundMessage>,
    pending_outbound: &mut Vec<SignalingMessage>,
    channels: ConnectionChannels<'_>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tracing::info!("WebSocket 信令链路已建立");
    state.reconnect_delay = config.initial_reconnect_delay;
    config.heartbeat.mark();

    if state.has_connected_once {
        let _ = channels.event_tx.send(SignalingEvent::Reconnected);
    }
    state.has_connected_once = true;

    let mut runtime = ConnectionRuntime {
        outbound_rx,
        pending_outbound,
        channels,
        shutdown_rx,
    };

    if let Err(e) = run_connection(
        ws_stream,
        &config.registration,
        config.p2p_port,
        config.nat_type,
        &config.candidate_endpoints,
        &mut state.assigned_ips,
        &config.heartbeat,
        &mut runtime,
    )
    .await
    {
        tracing::warn!("信令通信链路中断: {:?}", e);
        notify_disconnected(channels, format!("{:?}", e));
    }
}

fn notify_disconnected(channels: ConnectionChannels<'_>, reason: String) {
    channels
        .service_groups
        .lock()
        .expect("service group cache lock")
        .disconnect();
    channels
        .join_requests
        .fail_pending(JoinRequestControlError::Disconnected);
    channels
        .invitations
        .fail_pending(InvitationControlError::Disconnected);
    channels
        .network_join_previews
        .fail_pending(NetworkJoinPreviewControlError::Disconnected);
    channels
        .coordinator_candidates
        .fail_pending(CoordinatorCandidateControlError::Disconnected);
    channels
        .admin_recoveries
        .fail_pending(AdminRecoveryControlError::Disconnected);
    let _ = channels.assigned_ip_tx.send(None);
    let _ = channels.relay_endpoint_tx.send(None);
    let _ = channels
        .event_tx
        .send(SignalingEvent::Disconnected { reason });
}

async fn run_connection<S>(
    ws_stream: tokio_tungstenite::WebSocketStream<S>,
    registration: &RegistrationIdentity,
    p2p_port: u16,
    nat_type: NatType,
    candidate_endpoints: &[SocketAddr],
    assigned_ips: &mut Option<VirtualIps>,
    heartbeat: &SignalingHeartbeat,
    runtime: &mut ConnectionRuntime<'_>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut ws_sender, mut ws_receiver) = ws_stream.split();

    send_signaling_message(
        &mut ws_sender,
        build_register_message(
            registration,
            p2p_port,
            nat_type,
            candidate_endpoints,
            assigned_ips.as_ref(),
        ),
    )
    .await
    .context("failed to send initial signaling registration")?;
    flush_pending(&mut ws_sender, runtime.pending_outbound)
        .await
        .context("failed to flush pending signaling messages")?;

    let mut heartbeat_interval = tokio::time::interval(SIGNALING_HEARTBEAT_INTERVAL);
    heartbeat_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat_interval.tick().await;

    loop {
        tokio::select! {
            _ = runtime.shutdown_rx.changed() => {
                if *runtime.shutdown_rx.borrow() {
                    let _ = ws_sender.send(Message::Close(None)).await;
                    return Ok(());
                }
            }

            _ = heartbeat_interval.tick() => {
                let elapsed = heartbeat.elapsed();
                if elapsed >= SIGNALING_HEARTBEAT_TIMEOUT {
                    anyhow::bail!("coordinator signaling heartbeat timed out after {elapsed:?}");
                }
                tokio::time::timeout(
                    SIGNALING_HEARTBEAT_TIMEOUT,
                    ws_sender.send(Message::Ping(Bytes::new())),
                )
                .await
                .context("signaling heartbeat ping timed out")?
                .context("failed to send signaling heartbeat ping")?;
            }

            maybe_msg = runtime.outbound_rx.recv() => {
                let Some(msg) = maybe_msg else {
                    return Ok(());
                };

                write_outbound(&mut ws_sender, runtime.channels.join_requests, runtime.pending_outbound, msg).await?;
            }

            maybe_ws_msg = ws_receiver.next() => {
                let Some(ws_msg) = maybe_ws_msg else {
                    anyhow::bail!("coordinator closed signaling stream");
                };

                handle_ws_message(ws_msg, &mut ws_sender, runtime, assigned_ips, heartbeat).await?;
            }
        }
    }
}

async fn write_outbound<S>(
    ws_sender: &mut S,
    join_requests: &JoinRequestResponseHub,
    pending_outbound: &mut Vec<SignalingMessage>,
    outbound: OutboundMessage,
) -> Result<()>
where
    S: SinkExt<Message> + Unpin,
    <S as futures::Sink<Message>>::Error: std::error::Error + Send + Sync + 'static,
{
    let OutboundMessage { message, dispatch } = outbound;
    if let Some(dispatch) = dispatch {
        if join_requests.begin_dispatch(&dispatch) {
            // A canceled write can have buffered or delivered part of a frame.
            // Drop the socket on failure and never replay this request.
            tokio::time::timeout_at(
                dispatch.deadline,
                send_signaling_message(ws_sender, message),
            )
            .await
            .context("scoped signaling write timed out")??;
        }
    } else if let Err(error) = send_signaling_message(ws_sender, message.clone()).await {
        pending_outbound.push(message);
        return Err(error);
    }
    Ok(())
}

async fn handle_ws_message<S>(
    ws_msg: Result<Message, tokio_tungstenite::tungstenite::Error>,
    ws_sender: &mut S,
    runtime: &ConnectionRuntime<'_>,
    assigned_ips: &mut Option<VirtualIps>,
    heartbeat: &SignalingHeartbeat,
) -> Result<()>
where
    S: SinkExt<Message> + Unpin,
    <S as futures::Sink<Message>>::Error: std::error::Error + Send + Sync + 'static,
{
    match ws_msg {
        Ok(Message::Binary(data)) => {
            heartbeat.mark();
            validate_signaling_message_len(data.len())
                .context("signaling websocket frame exceeds the configured limit")?;
            let msg = codec::decode::<SignalingMessage>(&data)
                .context("failed to deserialize signaling message")?;
            handle_incoming_message(msg, runtime.channels, assigned_ips)?;
        }
        Ok(Message::Ping(data)) => {
            heartbeat.mark();
            ws_sender
                .send(Message::Pong(data))
                .await
                .context("failed to send signaling pong")?;
        }
        Ok(Message::Pong(_)) | Ok(Message::Text(_)) => {
            heartbeat.mark();
        }
        Ok(Message::Close(_)) => {
            anyhow::bail!("coordinator closed signaling connection");
        }
        Err(e) => {
            return Err(e).context("signaling websocket receive failed");
        }
        _ => {}
    }

    Ok(())
}

async fn flush_pending<S>(
    ws_sender: &mut S,
    pending_outbound: &mut Vec<SignalingMessage>,
) -> Result<()>
where
    S: SinkExt<Message> + Unpin,
    <S as futures::Sink<Message>>::Error: std::error::Error + Send + Sync + 'static,
{
    let pending = std::mem::take(pending_outbound);
    for msg in pending {
        if let Err(e) = send_signaling_message(ws_sender, msg.clone()).await {
            pending_outbound.push(msg);
            return Err(e).context("failed to flush pending signaling message");
        }
    }

    Ok(())
}

async fn send_signaling_message<S>(ws_sender: &mut S, msg: SignalingMessage) -> Result<()>
where
    S: SinkExt<Message> + Unpin,
    <S as futures::Sink<Message>>::Error: std::error::Error + Send + Sync + 'static,
{
    let data = codec::encode(&msg).context("failed to serialize signaling message")?;
    validate_signaling_message_len(data.len())
        .context("serialized signaling message exceeds the configured limit")?;
    ws_sender
        .send(Message::Binary(data.into()))
        .await
        .context("failed to send signaling message")?;
    Ok(())
}

fn handle_incoming_message(
    msg: SignalingMessage,
    channels: ConnectionChannels<'_>,
    assigned_ips_state: &mut Option<VirtualIps>,
) -> Result<()> {
    let registered = if let SignalingMessage::RegisterAck {
        assigned_ip,
        assigned_ips,
        relay_endpoint,
        relay_endpoints,
        ..
    } = &msg
    {
        let ips = assigned_ips
            .clone()
            .unwrap_or_else(|| VirtualIps::from_ipv6(*assigned_ip));
        *assigned_ips_state = Some(ips.clone());
        let _ = channels.relay_endpoint_tx.send(relay_endpoint.clone());
        let all_relays =
            RelayEndpoint::combine_relay_endpoints(relay_endpoint.as_ref(), relay_endpoints);
        let _ = channels.relay_endpoints_tx.send(all_relays);
        tracing::info!("分配的虚拟 IP: 主 IPv6={}, 双栈={:?}", assigned_ip, ips);
        if let Some(endpoint) = relay_endpoint {
            tracing::info!("QUIC 中继服务端点: {}", endpoint.addr);
        }
        Some((*assigned_ip, ips))
    } else {
        None
    };

    update_known_peers(&msg, channels.known_peers_tx);

    if let Some((assigned_ip, ips)) = registered {
        channels
            .service_groups
            .lock()
            .expect("service group cache lock")
            .registered = true;
        let _ = channels.assigned_virtual_ips_tx.send(Some(ips));
        // `assigned_ip` is the public completion signal used by
        // `wait_for_initial_registration`; publish every other registration
        // field first so callers observe one coherent RegisterAck snapshot.
        let _ = channels.assigned_ip_tx.send(Some(assigned_ip));
    }

    if channels.join_requests.route(&msg) {
        return Ok(());
    }

    if channels.invitations.route(&msg) {
        return Ok(());
    }

    if channels.network_join_previews.route(&msg) {
        return Ok(());
    }

    if channels.coordinator_candidates.route(&msg) {
        return Ok(());
    }

    if channels.admin_recoveries.route(&msg) {
        return Ok(());
    }

    if let Some(event) = signaling_message_to_event(msg) {
        let _ = channels.event_tx.send(event);
    }

    Ok(())
}

fn update_known_peers(msg: &SignalingMessage, known_peers_tx: &watch::Sender<Vec<PeerInfo>>) {
    match msg {
        SignalingMessage::RegisterAck { peers, .. } => {
            let _ = known_peers_tx.send(peers.clone());
        }
        SignalingMessage::PeerOnline { peer }
        | SignalingMessage::ConnectInfo { peer }
        | SignalingMessage::ConnectNotify { peer } => {
            let mut peers = known_peers_tx.borrow().clone();
            if let Some(existing) = peers
                .iter_mut()
                .find(|known| known.client_id == peer.client_id)
            {
                *existing = peer.clone();
            } else {
                peers.push(peer.clone());
            }
            let _ = known_peers_tx.send(peers);
        }
        SignalingMessage::PeerOffline { client_id } => {
            let mut peers = known_peers_tx.borrow().clone();
            peers.retain(|peer| peer.client_id != *client_id);
            let _ = known_peers_tx.send(peers);
        }
        _ => {}
    }
}

fn build_register_message(
    registration: &RegistrationIdentity,
    p2p_port: u16,
    nat_type: NatType,
    candidate_endpoints: &[SocketAddr],
    requested_ips: Option<&VirtualIps>,
) -> SignalingMessage {
    let timestamp = current_timestamp_secs();
    let challenge = match requested_ips {
        Some(ips) => SignalingMessage::register_challenge_with_ips(
            &registration.client_id,
            &registration.public_key,
            Some(ips),
            p2p_port,
            timestamp,
        ),
        None => SignalingMessage::register_challenge(
            &registration.client_id,
            &registration.public_key,
            p2p_port,
            timestamp,
        ),
    };
    let signature = registration
        .private_identity
        .sign(&challenge)
        .to_bytes()
        .to_vec();

    match requested_ips {
        Some(ips) => SignalingMessage::register_with_ips(
            registration.client_id.clone(),
            registration.public_key.clone(),
            Some(ips.clone()),
            p2p_port,
            nat_type,
            candidate_endpoints.to_vec(),
            timestamp,
            signature,
        ),
        None => SignalingMessage::register_with_candidates(
            registration.client_id.clone(),
            registration.public_key.clone(),
            p2p_port,
            nat_type,
            candidate_endpoints.to_vec(),
            timestamp,
            signature,
        ),
    }
}

fn current_timestamp_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn current_timestamp_millis() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn signaling_message_to_event(msg: SignalingMessage) -> Option<SignalingEvent> {
    match msg {
        SignalingMessage::RegisterAck {
            assigned_ip,
            assigned_ips,
            network_prefix,
            ipv4_prefix,
            peers,
            relay_endpoint,
            relay_endpoints,
        } => Some(SignalingEvent::Registered {
            assigned_ip,
            assigned_ips: assigned_ips.or_else(|| Some(VirtualIps::from_ipv6(assigned_ip))),
            network_prefix,
            ipv4_prefix,
            peers,
            relay_endpoint,
            relay_endpoints,
        }),

        SignalingMessage::PeerOnline { peer } => Some(SignalingEvent::PeerOnline { peer }),

        SignalingMessage::PeerOffline { client_id } => {
            Some(SignalingEvent::PeerOffline { client_id })
        }

        SignalingMessage::RelayPacket {
            src_ip,
            dst_ip,
            payload,
        } => Some(SignalingEvent::RelayPacket {
            src_ip,
            dst_ip,
            // Preserve the decode allocation's ownership through the event and
            // CLI data-plane handoff. Cloning shares the immutable allocation;
            // only a uniquely owned frame may later be converted in place for AEAD.
            payload,
        }),

        SignalingMessage::SecureControlPacket {
            src_ip,
            dst_ip,
            payload,
        } => Some(SignalingEvent::SecureControlPacket {
            src_ip,
            dst_ip,
            payload,
        }),

        SignalingMessage::ConnectInfo { peer } => Some(SignalingEvent::ConnectInfo { peer }),

        SignalingMessage::ConnectNotify { peer } => Some(SignalingEvent::ConnectNotify { peer }),

        SignalingMessage::HeartbeatAck { timestamp } => {
            Some(SignalingEvent::HeartbeatAck { timestamp })
        }

        SignalingMessage::Error { code, message } => Some(SignalingEvent::Error { code, message }),

        SignalingMessage::JoinRequestStatus {
            request_id,
            state,
            revision,
            information_request,
        } => Some(SignalingEvent::JoinRequestStatus {
            request_id,
            state,
            revision,
            information_request,
        }),

        SignalingMessage::JoinRequestListResponse { requests } => {
            Some(SignalingEvent::JoinRequestListResponse { requests })
        }

        SignalingMessage::JoinRequestReviewAck {
            network_id,
            reviews,
        } => Some(SignalingEvent::JoinRequestReviewAck {
            network_id,
            reviews,
        }),

        SignalingMessage::JoinRequestChanged {
            request_id,
            state,
            revision,
        } => Some(SignalingEvent::JoinRequestChanged {
            request_id,
            state,
            revision,
        }),

        SignalingMessage::InvitationChanged {
            invitation_id,
            state,
            revision,
        } => Some(SignalingEvent::InvitationChanged {
            invitation_id,
            state,
            revision,
        }),

        SignalingMessage::CoordinatorCandidateStatusChanged { network_id } => {
            Some(SignalingEvent::CoordinatorCandidateStatusChanged { network_id })
        }

        SignalingMessage::CoordinatorElectionChanged {
            network_id,
            proposal_id,
            stage,
        } => Some(SignalingEvent::CoordinatorElectionChanged {
            network_id,
            proposal_id,
            stage,
        }),

        SignalingMessage::ExitNodeRegionReportAck {
            network_id,
            entries,
        } => Some(SignalingEvent::ExitNodeRegions {
            network_id,
            entries,
        }),
        SignalingMessage::AdminRemoteNodeControl {
            network_id,
            action,
            ..
        } => Some(SignalingEvent::AdminRemoteNodeControl { network_id, action }),

        SignalingMessage::MemberDirectoryList { .. }
        | SignalingMessage::MemberDirectoryListAck { .. }
        | SignalingMessage::NodeDisplayNameReport { .. }
        | SignalingMessage::NodeAvatarReport { .. }
        | SignalingMessage::NodeActiveCapabilitiesReport { .. }
        | SignalingMessage::JoinRequestSubmit { .. }
        | SignalingMessage::JoinRequestList { .. }
        | SignalingMessage::JoinRequestReview { .. }
        | SignalingMessage::JoinRequestBatchReview { .. }
        | SignalingMessage::JoinRequestWithdraw { .. }
        | SignalingMessage::JoinRequestResubmit { .. }
        | SignalingMessage::InvitationCreate { .. }
        | SignalingMessage::InvitationCreateAck { .. }
        | SignalingMessage::InvitationList { .. }
        | SignalingMessage::InvitationListAck { .. }
        | SignalingMessage::InvitationStatus { .. }
        | SignalingMessage::InvitationStatusAck { .. }
        | SignalingMessage::InvitationRevoke { .. }
        | SignalingMessage::InvitationRevokeAck { .. }
        | SignalingMessage::InvitationPreview { .. }
        | SignalingMessage::InvitationPreviewAck { .. }
        | SignalingMessage::InvitationRedeem { .. }
        | SignalingMessage::InvitationRedeemAck { .. }
        | SignalingMessage::NetworkJoinPreview { .. }
        | SignalingMessage::NetworkJoinPreviewAck { .. }
        | SignalingMessage::CoordinatorCandidateConfigUpdate { .. }
        | SignalingMessage::CoordinatorCandidateConfigAck { .. }
        | SignalingMessage::CoordinatorCandidateDeclarationPublish { .. }
        | SignalingMessage::CoordinatorCandidateDeclarationAck { .. }
        | SignalingMessage::CoordinatorCandidateStatusRequest { .. }
        | SignalingMessage::CoordinatorCandidateStatusAck { .. }
        | SignalingMessage::CoordinatorCandidateConfigUpdateAuthorized { .. }
        | SignalingMessage::CoordinatorTermInstall { .. }
        | SignalingMessage::CoordinatorTermInstallAck { .. }
        | SignalingMessage::CoordinatorTermLeaseRenew { .. }
        | SignalingMessage::CoordinatorTermLeaseRenewAck { .. }
        | SignalingMessage::CoordinatorElectionPropose { .. }
        | SignalingMessage::CoordinatorElectionProposeAck { .. }
        | SignalingMessage::CoordinatorElectionVote { .. }
        | SignalingMessage::CoordinatorElectionVoteAck { .. }
        | SignalingMessage::CoordinatorElectionTimeout { .. }
        | SignalingMessage::CoordinatorElectionTimeoutAck { .. }
        | SignalingMessage::CoordinatorRecoveryRequest { .. }
        | SignalingMessage::CoordinatorRecoveryResponse { .. }
        | SignalingMessage::CoordinatorEmergencyLeaderIssue { .. }
        | SignalingMessage::CoordinatorEmergencyLeaderIssueAck { .. }
        | SignalingMessage::CoordinatorEmergencyLeaderRenew { .. }
        | SignalingMessage::CoordinatorEmergencyLeaderRenewAck { .. } => None,

        _ => None,
    }
}

/// 信令事件
#[derive(Debug, Clone)]
pub enum SignalingEvent {
    /// Latest Coordinator-projected Exit node regions for one network.
    ExitNodeRegions {
        network_id: NetworkId,
        entries: Vec<ExitNodeRegionEntry>,
    },

    /// Silent remote node control command pushed by an Owner/Administrator.
    AdminRemoteNodeControl {
        network_id: NetworkId,
        action: fuckipv6_common::protocol::AdminRemoteNodeAction,
    },

    /// 注册成功
    Registered {
        assigned_ip: Ipv6Addr,
        assigned_ips: Option<VirtualIps>,
        network_prefix: u8,
        ipv4_prefix: Option<u8>,
        peers: Vec<PeerInfo>,
        relay_endpoint: Option<RelayEndpoint>,
        relay_endpoints: Vec<RelayEndpoint>,
    },

    /// 新节点上线
    PeerOnline { peer: PeerInfo },

    /// 节点下线
    PeerOffline { client_id: String },

    /// 通过协调服务器中继收到的数据包 (支持 IPv4 / IPv6)
    RelayPacket {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        payload: Bytes,
    },

    /// A Secure Session v2 handshake control frame relayed by the Coordinator.
    SecureControlPacket {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        payload: Bytes,
    },

    /// 连接信息（用于建立P2P）
    ConnectInfo { peer: PeerInfo },

    /// 连接通知（对方想连接我）
    ConnectNotify { peer: PeerInfo },

    /// 心跳响应
    HeartbeatAck { timestamp: u64 },

    /// 信令连接已断开，会自动重连
    Disconnected { reason: String },

    /// 信令连接已重新建立并已重新发送注册消息
    Reconnected,

    /// Current state of a submitted or withdrawn approval request.
    JoinRequestStatus {
        request_id: JoinRequestId,
        state: JoinRequestState,
        revision: u64,
        information_request: Option<String>,
    },

    /// Authorized approval list. It contains request prose only for the
    /// applicant and current owner/administrators.
    JoinRequestListResponse { requests: Vec<JoinRequest> },

    /// Acknowledgement for one atomic single or batch review.
    JoinRequestReviewAck {
        network_id: NetworkId,
        reviews: Vec<JoinRequestReviewResult>,
    },

    /// Redacted notification suitable for refreshing all related views.
    JoinRequestChanged {
        request_id: JoinRequestId,
        state: JoinRequestState,
        revision: u64,
    },

    /// Redacted invitation projection notification. Plaintext codes and
    /// invitation records are deliberately excluded.
    InvitationChanged {
        invitation_id: InvitationId,
        state: InvitationState,
        revision: u64,
    },

    /// Candidate configuration, declarations or derived health changed. The
    /// event carries only the network scope; consumers must fetch authoritative
    /// status instead of inferring a Leader.
    CoordinatorCandidateStatusChanged { network_id: NetworkId },

    /// Candidate-only election transition. Runtime consumers must fetch
    /// authoritative status before signing a vote or activating Leader duties.
    CoordinatorElectionChanged {
        network_id: NetworkId,
        proposal_id: ContentHash,
        stage: fuckipv6_common::domain::CoordinatorElectionStage,
    },

    /// 错误
    Error { code: u16, message: String },
}
