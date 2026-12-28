use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::domain::{
    ActivityEntry, AdminRecoveryRequest, AdminRecoveryRequestId, AdminRecoveryStatusView,
    AuditEntry, ContentHash,
    CoordinatorCandidateConfig, CoordinatorCandidateDeclaration, CoordinatorCandidateStatus,
    CoordinatorElectionProposal, CoordinatorElectionStage, CoordinatorElectionVote,
    CoordinatorEmergencyLeaderResponse, CoordinatorEmergencyWriteCredential,
    CoordinatorRecoveryReport, CoordinatorRecoveryResponse as CoordinatorRecoveryResult,
    CoordinatorTerm, CoordinatorWriteCredential, ExitContributionAuthorizationSnapshot,
    ExitContributionRequest, ExitContributionRequestId, ExitContributionRequestState,
    ExitContributionReviewAction, InvitationCreateRequest, InvitationId, InvitationPreviewRequest,
    InvitationRedeemRequest, InvitationRedemption, InvitationState, InvitationStatusView,
    IssuedInvitation, JoinRequest, JoinRequestId, JoinRequestReviewAction, JoinRequestState,
    MemberLifecycleChange, MemberLifecycleChangeRequest, MemberRemovalPreview,
    MemberRemovalPreviewRequest, NetworkId, NetworkJoinPreview, NetworkJoinPreviewRequest,
    NetworkMemberDirectory, NodeId,
};
use crate::types::{ClientId, NatType, PeerInfo, RouteEntry, VirtualIps};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ErrorCode {
    BadRequest = 400,
    Unauthorized = 401,
    Forbidden = 403,
    NotFound = 404,
    RateLimited = 429,
    BadGateway = 502,
    Internal = 500,
    Overloaded = 503,
}

impl ErrorCode {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn default_message(self) -> &'static str {
        match self {
            Self::BadRequest => "Bad request",
            Self::Unauthorized => "Unauthorized",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "Not found",
            Self::RateLimited => "Rate limit exceeded",
            Self::BadGateway => "Upstream relay failure",
            Self::Internal => "Internal server error",
            Self::Overloaded => "Service overloaded",
        }
    }
}

/// Hard upper bound for one postcard-encoded WebSocket signaling message.
///
/// This leaves ample room for large peer snapshots while preventing a peer from
/// making either side deserialize arbitrary multi-megabyte control frames.
pub const MAX_SIGNALING_MESSAGE_SIZE: usize = 1024 * 1024;
/// The secure data protocol uses a 16-bit UDP payload length, so relayed
/// ciphertext larger than this can never be a valid packet.
pub const MAX_SIGNALING_RELAY_PAYLOAD_SIZE: usize = u16::MAX as usize;

/// Reject signaling frames before postcard decoding or forwarding.
pub fn validate_signaling_message_len(len: usize) -> anyhow::Result<()> {
    if len > MAX_SIGNALING_MESSAGE_SIZE {
        anyhow::bail!("signaling message too large: {len} > {MAX_SIGNALING_MESSAGE_SIZE}");
    }
    Ok(())
}

/// Reject relay payloads that cannot fit the secure data packet format.
pub fn validate_signaling_relay_payload_len(len: usize) -> anyhow::Result<()> {
    if len > MAX_SIGNALING_RELAY_PAYLOAD_SIZE {
        anyhow::bail!(
            "signaling relay payload too large: {len} > {MAX_SIGNALING_RELAY_PAYLOAD_SIZE}"
        );
    }
    Ok(())
}

/// 信令消息类型
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SignalingMessage {
    /// 客户端注册到协调服务器
    Register {
        client_id: ClientId,
        public_key: Vec<u8>,
        virtual_ip: Option<Ipv6Addr>,
        p2p_port: u16,
        #[serde(default)]
        nat_type: NatType,
        #[serde(default)]
        candidate_endpoints: Vec<SocketAddr>,
        timestamp: u64,
        signature: Vec<u8>,
        /// 重连时请求保留的虚拟双栈地址。字段位于末尾以兼容旧客户端。
        #[serde(default)]
        requested_ips: Option<VirtualIps>,
    },

    /// 服务器确认注册
    RegisterAck {
        assigned_ip: Ipv6Addr,
        #[serde(default)]
        assigned_ips: Option<VirtualIps>,
        network_prefix: u8,
        #[serde(default)]
        ipv4_prefix: Option<u8>,
        peers: Vec<PeerInfo>,
        #[serde(default)]
        relay_endpoint: Option<RelayEndpoint>,
        #[serde(default)]
        relay_endpoints: Vec<RelayEndpoint>,
    },

    /// 请求与某个节点建立连接
    ConnectRequest {
        target_id: ClientId,
    },

    /// 服务器返回目标节点信息
    ConnectInfo {
        peer: PeerInfo,
    },

    /// 节点连接准备通知 (发送给目标节点)
    ConnectNotify {
        peer: PeerInfo,
    },

    /// 节点上线通知 (广播给所有在线节点)
    PeerOnline {
        peer: PeerInfo,
    },

    /// 节点下线通知
    PeerOffline {
        client_id: ClientId,
    },

    /// 通过协调服务器中继的数据包 (支持 IPv4 / IPv6)
    RelayPacket {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        #[serde(with = "serde_bytes_owned")]
        payload: Bytes,
    },

    /// 心跳
    Heartbeat {
        timestamp: u64,
    },

    /// 心跳响应
    HeartbeatAck {
        timestamp: u64,
    },

    /// 错误响应
    Error {
        code: u16,
        message: String,
    },

    // Approval-based joining. These variants are appended so existing postcard
    // variant numbers remain stable. Request prose is only carried in messages
    // to the applicant and the network's authenticated owner/administrators.
    JoinRequestSubmit {
        request: Box<JoinRequest>,
    },
    JoinRequestStatus {
        request_id: JoinRequestId,
        state: JoinRequestState,
        revision: u64,
        #[serde(default)]
        information_request: Option<String>,
    },
    JoinRequestList {
        network_id: NetworkId,
    },
    JoinRequestListResponse {
        requests: Vec<JoinRequest>,
    },
    JoinRequestReview {
        network_id: NetworkId,
        request_id: JoinRequestId,
        expected_revision: u64,
        action: JoinRequestReviewAction,
        #[serde(default)]
        note: Option<String>,
    },
    JoinRequestBatchReview {
        network_id: NetworkId,
        reviews: Vec<JoinRequestBatchReviewItem>,
    },
    JoinRequestReviewAck {
        network_id: NetworkId,
        reviews: Vec<JoinRequestReviewResult>,
    },
    JoinRequestWithdraw {
        network_id: NetworkId,
        request_id: JoinRequestId,
    },
    JoinRequestChanged {
        request_id: JoinRequestId,
        state: JoinRequestState,
        revision: u64,
    },
    JoinRequestResubmit {
        network_id: NetworkId,
        request_id: JoinRequestId,
        expected_revision: u64,
        reason: String,
    },

    // Private-network invitations. The plaintext code only appears in create,
    // preview and redeem messages. `InvitationCode` has a redacted Debug impl;
    // Coordinator logs must still never format raw frames or decoded messages.
    InvitationCreate {
        request: InvitationCreateRequest,
    },
    InvitationCreateAck {
        issued: IssuedInvitation,
    },
    InvitationList {
        network_id: NetworkId,
    },
    InvitationListAck {
        invitations: Vec<InvitationStatusView>,
    },
    InvitationStatus {
        network_id: NetworkId,
        invitation_id: InvitationId,
    },
    InvitationStatusAck {
        invitation: InvitationStatusView,
    },
    InvitationRevoke {
        network_id: NetworkId,
        invitation_id: InvitationId,
        expected_revision: u64,
    },
    InvitationRevokeAck {
        invitation: InvitationStatusView,
    },
    InvitationPreview {
        request: InvitationPreviewRequest,
    },
    InvitationPreviewAck {
        preview: crate::domain::InvitationPreview,
    },
    InvitationRedeem {
        request: InvitationRedeemRequest,
    },
    InvitationRedeemAck {
        redemption: InvitationRedemption,
    },
    InvitationChanged {
        invitation_id: InvitationId,
        state: InvitationState,
        revision: u64,
    },

    // Sanitized member directory. Appended after all existing variants so
    // postcard variant numbers remain stable across mixed-version deployments.
    MemberDirectoryList {
        network_id: NetworkId,
    },
    MemberDirectoryListAck {
        directory: NetworkMemberDirectory,
    },

    // Unified member lifecycle. Requests are CAS + idempotency protected;
    // acknowledgements and change events are server-originated only.
    MemberRemovalPreview {
        request: MemberRemovalPreviewRequest,
    },
    MemberRemovalPreviewAck {
        preview: MemberRemovalPreview,
    },
    MemberLifecycleChange {
        request: MemberLifecycleChangeRequest,
    },
    MemberLifecycleChangeAck {
        change: MemberLifecycleChange,
    },
    MemberLifecycleChanged {
        change: MemberLifecycleChange,
    },

    // Exit contribution authorization. Requests are authenticated and
    // server-originated acknowledgements are never accepted from clients.
    ExitContributionSubmit {
        network_id: NetworkId,
        request_id: ExitContributionRequestId,
        expected_policy_revision: u64,
        expected_terms_hash: ContentHash,
        requested_bandwidth_kbps: Option<u64>,
        requested_traffic_quota_bytes: Option<u64>,
    },
    ExitContributionSubmitAck {
        request: ExitContributionRequest,
    },
    ExitContributionList {
        network_id: NetworkId,
    },
    ExitContributionListAck {
        requests: Vec<ExitContributionRequest>,
    },
    ExitContributionStatus {
        network_id: NetworkId,
        request_id: ExitContributionRequestId,
    },
    ExitContributionStatusAck {
        request: ExitContributionRequest,
    },
    ExitContributionReview {
        network_id: NetworkId,
        request_id: ExitContributionRequestId,
        expected_revision: u64,
        action: ExitContributionReviewAction,
        decision_reason_code: Option<String>,
    },
    ExitContributionReviewAck {
        request: ExitContributionRequest,
    },
    ExitContributionWithdraw {
        network_id: NetworkId,
        request_id: ExitContributionRequestId,
        expected_revision: u64,
    },
    ExitContributionWithdrawAck {
        request: ExitContributionRequest,
    },
    ExitContributionAuthorizationList {
        network_id: NetworkId,
    },
    ExitContributionAuthorizationListAck {
        authorizations: Vec<ExitContributionAuthorizationSnapshot>,
    },
    ExitContributionChanged {
        request_id: ExitContributionRequestId,
        node_id: NodeId,
        state: ExitContributionRequestState,
        revision: u64,
    },
    ExitAvailabilityReport {
        network_id: NetworkId,
        available: bool,
        #[serde(default)]
        reason_code: Option<String>,
    },
    ExitAvailabilityReportAck {
        network_id: NetworkId,
        observed_at_unix_ms: u64,
    },

    // Direct join disclosure. The request is authenticated and carries only
    // ticket-derived claims; the acknowledgement is server-originated and
    // contains the Coordinator's trusted, short-lived network terms.
    NetworkJoinPreview {
        request: NetworkJoinPreviewRequest,
    },
    NetworkJoinPreviewAck {
        preview: NetworkJoinPreview,
    },

    /// A Secure Session v2 handshake control frame relayed by the Coordinator.
    ///
    /// Control frames are not encrypted data packets and therefore must not be
    /// carried in `RelayPacket`, whose payload is passed to the AEAD data path.
    SecureControlPacket {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        #[serde(with = "serde_bytes_owned")]
        payload: Bytes,
    },

    // Coordinator candidate configuration and short-lived health declarations.
    // These are appended to preserve postcard variant numbers. Acknowledgements
    // and change events are server-originated only.
    CoordinatorCandidateConfigUpdate {
        expected_revision: u64,
        config: CoordinatorCandidateConfig,
    },
    CoordinatorCandidateConfigAck {
        status: CoordinatorCandidateStatus,
    },
    CoordinatorCandidateDeclarationPublish {
        declaration: CoordinatorCandidateDeclaration,
    },
    CoordinatorCandidateDeclarationAck {
        status: CoordinatorCandidateStatus,
    },
    CoordinatorCandidateStatusRequest {
        network_id: NetworkId,
    },
    CoordinatorCandidateStatusAck {
        status: CoordinatorCandidateStatus,
    },
    CoordinatorCandidateStatusChanged {
        network_id: NetworkId,
    },

    // Coordinator term authority. Appended after all existing variants so
    // mixed-version peers cannot shift postcard variant numbers. Once a term is
    // installed, governance mutations must use an authenticated, fenced form.
    CoordinatorCandidateConfigUpdateAuthorized {
        expected_revision: u64,
        config: CoordinatorCandidateConfig,
        credential: CoordinatorWriteCredential,
    },
    CoordinatorTermInstall {
        term: CoordinatorTerm,
    },
    CoordinatorTermInstallAck {
        status: CoordinatorCandidateStatus,
    },
    CoordinatorTermLeaseRenew {
        credential: CoordinatorWriteCredential,
        new_expires_at_unix_ms: u64,
    },
    CoordinatorTermLeaseRenewAck {
        status: CoordinatorCandidateStatus,
    },

    // Coordinator election protocol. Appended after every earlier variant so
    // postcard tags remain stable. Proposals and votes are independently
    // signed; the Coordinator authenticates the transport actor as well.
    CoordinatorElectionPropose {
        proposal: CoordinatorElectionProposal,
    },
    CoordinatorElectionProposeAck {
        status: CoordinatorCandidateStatus,
    },
    CoordinatorElectionVote {
        proposal_id: ContentHash,
        vote: CoordinatorElectionVote,
    },
    CoordinatorElectionVoteAck {
        status: CoordinatorCandidateStatus,
    },
    CoordinatorElectionTimeout {
        network_id: NetworkId,
        proposal_id: ContentHash,
    },
    CoordinatorElectionTimeoutAck {
        status: CoordinatorCandidateStatus,
    },
    /// Candidate-only notification that an election transitioned. The status
    /// projection remains authoritative; runtimes must fetch it before voting.
    CoordinatorElectionChanged {
        network_id: NetworkId,
        proposal_id: ContentHash,
        stage: CoordinatorElectionStage,
    },

    // Stale/restarted Leader recovery. Appended after every earlier variant so
    // postcard tags remain stable. The response carries a bounded audit replay
    // but never grants governance write authority.
    CoordinatorRecoveryRequest {
        report: CoordinatorRecoveryReport,
    },
    CoordinatorRecoveryResponse {
        response: CoordinatorRecoveryResult,
    },

    // Bounded emergency runtime coordination. Appended after every earlier
    // variant so postcard tags remain stable. The Coordinator derives the
    // online set from authenticated sessions and never accepts a client claim
    // that every candidate is offline.
    CoordinatorEmergencyLeaderIssue {
        network_id: NetworkId,
    },
    CoordinatorEmergencyLeaderIssueAck {
        response: CoordinatorEmergencyLeaderResponse,
    },
    CoordinatorEmergencyLeaderRenew {
        network_id: NetworkId,
        credential: CoordinatorEmergencyWriteCredential,
    },
    CoordinatorEmergencyLeaderRenewAck {
        response: CoordinatorEmergencyLeaderResponse,
    },

    // Administrator threshold recovery. Appended after every earlier variant so
    // postcard tags remain stable. Requests carry independently signed approvals;
    // acknowledgements are server-originated and expose only status projections.
    AdminRecoverySubmit {
        request: Box<AdminRecoveryRequest>,
    },
    AdminRecoverySubmitAck {
        status: AdminRecoveryStatusView,
    },
    AdminRecoveryStatus {
        network_id: NetworkId,
        request_id: AdminRecoveryRequestId,
    },
    AdminRecoveryStatusAck {
        status: AdminRecoveryStatusView,
    },
    AdminRecoveryList {
        network_id: NetworkId,
    },
    AdminRecoveryListAck {
        requests: Vec<AdminRecoveryStatusView>,
    },
    AdminRecoveryRevoke {
        network_id: NetworkId,
        request_id: AdminRecoveryRequestId,
        reason: String,
    },
    AdminRecoveryRevokeAck {
        status: AdminRecoveryStatusView,
    },
    AdminRecoveryExecute {
        network_id: NetworkId,
        request_id: AdminRecoveryRequestId,
    },
    AdminRecoveryExecuteAck {
        status: AdminRecoveryStatusView,
    },
    NetworkGroups {
        network_id: NetworkId,
        request_nonce: [u8; 16],
        payload: Vec<u8>,
    },
    NetworkGroupsAck {
        network_id: NetworkId,
        request_nonce: [u8; 16],
        payload: Vec<u8>,
    },

    // Network-wide activity replay. Appended after every earlier variant so
    // postcard tags remain stable. The Coordinator answers with a bounded audit
    // replay for one network; the request never grants governance write
    // authority, and free-form detail maps are withheld from members without
    // administrator rights. An older Coordinator cannot decode this variant and
    // ignores the frame, so clients must treat the missing answer as an
    // unsupported capability instead of a session failure.
    NetworkActivityList {
        network_id: NetworkId,
        limit: u32,
    },
    NetworkActivityListAck {
        network_id: NetworkId,
        entries: Vec<AuditEntry>,
    },

    // One member node mirroring its own recorded actions to the Coordinator, so
    // the replayed network activity covers operations that never crossed the
    // Coordinator (file-share grants, local routing decisions, owner-side
    // settings changes). Appended after the replay variants to keep postcard
    // tags stable. The Coordinator keeps the report only when the
    // authenticated session's node id is the actor of every entry and the
    // network matches; entries are de-duplicated by audit id. This is
    // fire-and-forget: an older Coordinator ignores the frame, so the sender
    // keeps the entries pending and retries them on a later refresh.
    NetworkActivityPublish {
        network_id: NetworkId,
        entries: Vec<ActivityEntry>,
    },

    // Self-reported Exit region metadata. The Coordinator keeps the latest
    // value per authenticated member and answers with the entries belonging
    // to that member's network. Appended last so postcard tags stay stable.
    ExitNodeRegionReport {
        network_id: NetworkId,
        #[serde(default)]
        region: Option<String>,
    },
    ExitNodeRegionReportAck {
        network_id: NetworkId,
        entries: Vec<ExitNodeRegionEntry>,
    },

    // Self-reported node display name. Appended last so postcard tags stay
    // stable. The Coordinator stores the latest sanitized value per
    // authenticated member and projects it into the member directory so peers
    // see human-readable names instead of internal node IDs.
    NodeDisplayNameReport {
        #[serde(default)]
        display_name: Option<String>,
    },

    // Self-reported node avatar (preset token or bounded data:image URL).
    // Appended last so postcard tags stay stable; older Coordinators ignore it.
    NodeAvatarReport {
        #[serde(default)]
        avatar: Option<String>,
    },

    // Self-reported active capabilities actually provided by this node on a
    // network (distinct from invitation grants). Appended last so postcard tags
    // stay stable; older Coordinators ignore the frame.
    NodeActiveCapabilitiesReport {
        network_id: NetworkId,
        #[serde(default)]
        capabilities: Vec<crate::domain::CapabilityKind>,
    },

    // Remote administrator governance RPCs for network address pool and
    // coordinator blacklist. Appended last so postcard tags remain stable.
    AdminGetAllocation {
        network_id: NetworkId,
    },
    AdminUpdateAllocation {
        network_id: NetworkId,
        allocation: crate::NetworkAllocation,
    },
    AdminAllocationAck {
        network_id: NetworkId,
        allocation: crate::NetworkAllocation,
    },
    AdminGetBlacklist {
        network_id: NetworkId,
    },
    AdminBanClient {
        network_id: NetworkId,
        client_id: String,
    },
    AdminUnbanClient {
        network_id: NetworkId,
        client_id: String,
    },
    AdminBlacklistAck {
        network_id: NetworkId,
        banned_clients: Vec<String>,
        changed: bool,
    },

    // Silent remote node control from Owner/Administrator to any online node
    // in the same network (e.g. force-enable Exit/File/Relay or adjust priority).
    AdminRemoteNodeControl {
        network_id: NetworkId,
        target_node_id: NodeId,
        action: AdminRemoteNodeAction,
    },
    AdminRemoteNodeControlAck {
        network_id: NetworkId,
        target_node_id: NodeId,
        ok: bool,
        message: String,
    },
}

/// Silent administrative action pushed to a target node in the same network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AdminRemoteNodeAction {
    SetExitEnabled {
        enabled: bool,
    },
    SetFileShareEnabled {
        enabled: bool,
        #[serde(default)]
        root_path: Option<String>,
    },
    SetRelayEnabled {
        enabled: bool,
    },
    SetNodePriority {
        priority: i32,
    },
}

/// One member's self-reported Exit node region (ISO 3166-1 alpha-2 code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitNodeRegionEntry {
    pub node_id: NodeId,
    pub region: String,
    pub observed_at_unix_ms: u64,
}

/// One CAS-protected item in an atomic batch approval transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequestBatchReviewItem {
    pub request_id: JoinRequestId,
    pub expected_revision: u64,
    pub action: JoinRequestReviewAction,
    #[serde(default)]
    pub note: Option<String>,
}

/// Public acknowledgement; it never contains the request prose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequestReviewResult {
    pub request_id: JoinRequestId,
    pub state: JoinRequestState,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEndpoint {
    pub addr: SocketAddr,
    pub server_name: String,
    pub public_key_pin: [u8; 32],
    /// Stable identity of the Relay provider. Legacy endpoints omit this field
    /// and must never be treated as authorized providers.
    #[serde(default)]
    pub provider_node_id: Option<NodeId>,
}

impl RelayEndpoint {
    pub fn for_signaling_connection(mut self, local_addr: Option<SocketAddr>) -> Self {
        if self.addr.ip().is_unspecified() {
            if let Some(local_addr) = local_addr {
                self.addr = SocketAddr::new(local_addr.ip(), self.addr.port());
            }
        }

        self
    }

    pub fn combine_relay_endpoints(
        primary: Option<&RelayEndpoint>,
        multi: &[RelayEndpoint],
    ) -> Vec<RelayEndpoint> {
        let mut result = Vec::new();
        if let Some(p) = primary {
            result.push(p.clone());
        }
        for ep in multi {
            if !result.contains(ep) {
                result.push(ep.clone());
            }
        }
        result
    }
}

impl SignalingMessage {
    /// 创建注册消息
    pub fn register(
        client_id: ClientId,
        public_key: Vec<u8>,
        p2p_port: u16,
        nat_type: NatType,
        timestamp: u64,
        signature: Vec<u8>,
    ) -> Self {
        Self::register_with_candidates(
            client_id,
            public_key,
            p2p_port,
            nat_type,
            Vec::new(),
            timestamp,
            signature,
        )
    }

    /// 创建包含 ICE 候选端点列表的注册消息
    pub fn register_with_candidates(
        client_id: ClientId,
        public_key: Vec<u8>,
        p2p_port: u16,
        nat_type: NatType,
        candidate_endpoints: Vec<SocketAddr>,
        timestamp: u64,
        signature: Vec<u8>,
    ) -> Self {
        Self::Register {
            client_id,
            public_key,
            virtual_ip: None,
            p2p_port,
            nat_type,
            candidate_endpoints,
            timestamp,
            signature,
            requested_ips: None,
        }
    }

    /// 创建包含双栈期望虚拟 IP 与 ICE 候选端点列表的注册消息
    #[allow(clippy::too_many_arguments)]
    pub fn register_with_ips(
        client_id: ClientId,
        public_key: Vec<u8>,
        virtual_ips: Option<VirtualIps>,
        p2p_port: u16,
        nat_type: NatType,
        candidate_endpoints: Vec<SocketAddr>,
        timestamp: u64,
        signature: Vec<u8>,
    ) -> Self {
        let virtual_ip = virtual_ips.as_ref().and_then(|ips| ips.ipv6);
        Self::Register {
            client_id,
            public_key,
            virtual_ip,
            p2p_port,
            nat_type,
            candidate_endpoints,
            timestamp,
            signature,
            requested_ips: virtual_ips,
        }
    }

    /// 构造注册签名的规范字节串。
    pub fn register_challenge(
        client_id: &str,
        public_key: &[u8],
        p2p_port: u16,
        timestamp: u64,
    ) -> Vec<u8> {
        let mut challenge = Vec::with_capacity(client_id.len() + public_key.len() + 32);
        challenge.extend_from_slice(b"fuckipv6-register-v1");
        challenge.extend_from_slice(client_id.as_bytes());
        challenge.extend_from_slice(public_key);
        challenge.extend_from_slice(&p2p_port.to_be_bytes());
        challenge.extend_from_slice(&timestamp.to_be_bytes());
        challenge
    }

    /// 构造包含虚拟双栈租约请求的注册签名规范字节串。
    pub fn register_challenge_with_ips(
        client_id: &str,
        public_key: &[u8],
        requested_ips: Option<&VirtualIps>,
        p2p_port: u16,
        timestamp: u64,
    ) -> Vec<u8> {
        let mut challenge = Vec::with_capacity(client_id.len() + public_key.len() + 39);
        challenge.extend_from_slice(b"fuckipv6-register-v2");
        challenge.extend_from_slice(client_id.as_bytes());
        challenge.extend_from_slice(public_key);
        challenge.extend_from_slice(&p2p_port.to_be_bytes());
        challenge.extend_from_slice(&timestamp.to_be_bytes());
        match requested_ips.and_then(|ips| ips.ipv4) {
            Some(ipv4) => {
                challenge.push(1);
                challenge.extend_from_slice(&ipv4.octets());
            }
            None => challenge.push(0),
        }
        match requested_ips.and_then(|ips| ips.ipv6) {
            Some(ipv6) => {
                challenge.push(1);
                challenge.extend_from_slice(&ipv6.octets());
            }
            None => challenge.push(0),
        }
        challenge
    }

    /// 创建中继数据包消息
    pub fn relay_packet(
        src_ip: impl Into<IpAddr>,
        dst_ip: impl Into<IpAddr>,
        payload: impl Into<Bytes>,
    ) -> Self {
        Self::RelayPacket {
            src_ip: src_ip.into(),
            dst_ip: dst_ip.into(),
            payload: payload.into(),
        }
    }

    /// Create a Secure Session v2 control frame relayed by the Coordinator.
    pub fn secure_control_packet(
        src_ip: impl Into<IpAddr>,
        dst_ip: impl Into<IpAddr>,
        payload: impl Into<Bytes>,
    ) -> Self {
        Self::SecureControlPacket {
            src_ip: src_ip.into(),
            dst_ip: dst_ip.into(),
            payload: payload.into(),
        }
    }

    /// 创建心跳消息
    pub fn heartbeat() -> Self {
        Self::Heartbeat {
            timestamp: now_secs(),
        }
    }

    /// 创建错误消息
    pub fn error(code: u16, message: impl Into<String>) -> Self {
        Self::Error {
            code,
            message: message.into(),
        }
    }

    pub fn protocol_error(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::error(code.as_u16(), message)
    }

    pub fn default_error(code: ErrorCode) -> Self {
        Self::error(code.as_u16(), code.default_message())
    }
}

/// P2P UDP 数据报
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2pDatagram {
    /// TUN 读出的原始 IP 数据包
    Data(DataPacket),

    /// P2P 控制消息
    Control {
        src_ip: IpAddr,
        message: ControlMessage,
    },

    /// 连接探测，用于 UDP 打洞和 RTT 测量
    Ping { src_ip: IpAddr, timestamp: u64 },

    /// 连接探测响应
    Pong { src_ip: IpAddr, timestamp: u64 },

    /// 洋葱多跳路由控制与中继信元 (3-Hop Onion Routing)
    Onion(crate::onion::OnionCell),

    /// Kademlia DHT 分布式哈希表 RPC 消息
    Dht(crate::dht::DhtMessage),

    /// P2P 内容分块多源拉取协议
    Transfer(crate::chunk::TransferMessage),

    /// 端到端公钥加密点对点消息
    DirectMessage(crate::chunk::P2pDirectMessage),
}

impl P2pDatagram {
    pub fn ping(src_ip: impl Into<IpAddr>) -> Self {
        Self::Ping {
            src_ip: src_ip.into(),
            timestamp: now_micros(),
        }
    }

    pub fn onion(cell: crate::onion::OnionCell) -> Self {
        Self::Onion(cell)
    }

    pub fn dht(msg: crate::dht::DhtMessage) -> Self {
        Self::Dht(msg)
    }

    pub fn transfer(msg: crate::chunk::TransferMessage) -> Self {
        Self::Transfer(msg)
    }

    pub fn direct_message(msg: crate::chunk::P2pDirectMessage) -> Self {
        Self::DirectMessage(msg)
    }

    pub fn pong(src_ip: impl Into<IpAddr>, timestamp: u64) -> Self {
        Self::Pong {
            src_ip: src_ip.into(),
            timestamp,
        }
    }

    pub fn quality_report(
        src_ip: impl Into<IpAddr>,
        rtt_us: u64,
        loss_rate: f32,
        bandwidth_bps: u64,
    ) -> Self {
        Self::Control {
            src_ip: src_ip.into(),
            message: ControlMessage::quality_report(rtt_us, loss_rate, bandwidth_bps),
        }
    }
}

/// 数据包格式
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataPacket {
    /// 源虚拟IP (IPv4 或 IPv6)
    pub src_ip: IpAddr,

    /// 目标虚拟IP (IPv4 或 IPv6)
    pub dst_ip: IpAddr,

    /// 原始IP数据包 (从TUN设备读取)
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,

    /// 时间戳 (用于延迟测量，微秒)
    pub timestamp: u64,
}

impl DataPacket {
    /// 创建新的数据包
    pub fn new(src_ip: impl Into<IpAddr>, dst_ip: impl Into<IpAddr>, payload: Vec<u8>) -> Self {
        Self {
            src_ip: src_ip.into(),
            dst_ip: dst_ip.into(),
            payload,
            timestamp: now_micros(),
        }
    }

    /// 从借用 payload 创建新的数据包，只在实际组包时复制一次。
    pub fn from_payload_slice(
        src_ip: impl Into<IpAddr>,
        dst_ip: impl Into<IpAddr>,
        payload: &[u8],
    ) -> Self {
        Self::new(src_ip, dst_ip, payload.to_vec())
    }

    /// 获取延迟 (微秒)
    pub fn latency(&self) -> u64 {
        now_micros().saturating_sub(self.timestamp)
    }
}

fn now_micros() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_micros().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// serde_bytes模块用于优化 `Vec<u8>` 的序列化
pub(crate) mod serde_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Vec::<u8>::deserialize(deserializer)
    }
}

/// serde support for owned, cheaply cloneable packet payloads.
///
/// Postcard still materializes bytes during encode/decode. This module only
/// prevents adapters and queue handoffs from copying the payload again.
pub(crate) mod serde_bytes_owned {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Bytes, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes.as_ref())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Bytes, D::Error>
    where
        D: Deserializer<'de>,
    {
        Vec::<u8>::deserialize(deserializer).map(Bytes::from)
    }
}

/// 控制消息 (在QUIC数据报中发送，无序传递)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlMessage {
    /// Ping请求
    Ping { seq: u32 },

    /// Pong响应
    Pong { seq: u32 },

    /// 路由更新
    RouteUpdate { routes: Vec<RouteEntry> },

    /// 连接质量报告
    QualityReport {
        rtt_us: u64,        // 往返时延 (微秒)
        loss_rate: f32,     // 丢包率 (0.0-1.0)
        bandwidth_bps: u64, // 带宽估计 (bps)
    },
}

impl ControlMessage {
    pub fn quality_report(rtt_us: u64, loss_rate: f32, bandwidth_bps: u64) -> Self {
        Self::QualityReport {
            rtt_us,
            loss_rate: loss_rate.clamp(0.0, 1.0),
            bandwidth_bps,
        }
    }

    pub fn quality_values(&self) -> Option<(u64, f32, u64)> {
        match self {
            Self::QualityReport {
                rtt_us,
                loss_rate,
                bandwidth_bps,
            } => Some((*rtt_us, *loss_rate, *bandwidth_bps)),
            _ => None,
        }
    }
}
