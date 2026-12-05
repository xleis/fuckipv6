use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::domain::{
    AdminRecoveryRequest, AdminRecoveryRequestId, AdminRecoveryStatusView, ContentHash,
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

#[cfg(test)]
mod tests {
    use crate::Identity;

    use super::*;

    #[test]
    fn test_signaling_message_serialization() -> anyhow::Result<()> {
        let identity = Identity::generate()?;
        let client_id = identity.client_id().to_string();
        let public_key = identity.public_key();
        let p2p_port = 51820;
        let timestamp = 123;
        let challenge =
            SignalingMessage::register_challenge(&client_id, &public_key, p2p_port, timestamp);
        let signature = identity.sign(&challenge).to_bytes().to_vec();
        let msg = SignalingMessage::register(
            client_id,
            public_key,
            p2p_port,
            NatType::Restricted,
            timestamp,
            signature,
        );

        let serialized = crate::codec::encode(&msg)?;
        let deserialized: SignalingMessage = crate::codec::decode(&serialized)?;

        match deserialized {
            SignalingMessage::Register {
                client_id,
                nat_type,
                ..
            } => {
                assert!(!client_id.is_empty());
                assert_eq!(nat_type, NatType::Restricted);
            }
            _ => panic!("Wrong message type"),
        }
        Ok(())
    }

    #[test]
    fn virtual_ips_roundtrip_supports_partial_stacks() -> anyhow::Result<()> {
        let values = [
            VirtualIps::from_ipv6("fd00::42".parse()?),
            VirtualIps::from_ipv4("10.8.0.42".parse()?),
            VirtualIps::dual_stack("10.8.0.42".parse()?, "fd00::42".parse()?),
        ];
        for value in values {
            let encoded = crate::codec::encode(&value)?;
            let decoded: VirtualIps = crate::codec::decode(&encoded)?;
            assert_eq!(decoded, value);
        }
        Ok(())
    }

    #[test]
    fn registration_lease_request_is_bound_to_signature() -> anyhow::Result<()> {
        let identity = Identity::generate()?;
        let client_id = identity.client_id().to_string();
        let public_key = identity.public_key();
        let requested_ips = VirtualIps::dual_stack("10.8.0.42".parse()?, "fd00:1234::42".parse()?);
        let challenge = SignalingMessage::register_challenge_with_ips(
            &client_id,
            &public_key,
            Some(&requested_ips),
            51820,
            123,
        );
        let signature = identity.sign(&challenge).to_bytes().to_vec();

        assert!(Identity::verify(&public_key, &challenge, &signature));

        let changed_ipv4 = VirtualIps::dual_stack(
            "10.8.0.43".parse()?,
            requested_ips.ipv6.expect("IPv6 request should exist"),
        );
        let tampered_ipv4 = SignalingMessage::register_challenge_with_ips(
            &client_id,
            &public_key,
            Some(&changed_ipv4),
            51820,
            123,
        );
        assert!(!Identity::verify(&public_key, &tampered_ipv4, &signature));

        let changed_ipv6 = VirtualIps::dual_stack(
            requested_ips.ipv4.expect("IPv4 request should exist"),
            "fd00:1234::43".parse()?,
        );
        let tampered_ipv6 = SignalingMessage::register_challenge_with_ips(
            &client_id,
            &public_key,
            Some(&changed_ipv6),
            51820,
            123,
        );
        assert!(!Identity::verify(&public_key, &tampered_ipv6, &signature));

        let message = SignalingMessage::register_with_ips(
            client_id,
            public_key,
            Some(requested_ips.clone()),
            51820,
            NatType::Restricted,
            Vec::new(),
            123,
            signature,
        );
        let encoded = crate::codec::encode(&message)?;
        let decoded: SignalingMessage = crate::codec::decode(&encoded)?;
        let SignalingMessage::Register {
            virtual_ip,
            requested_ips: decoded_request,
            ..
        } = decoded
        else {
            panic!("expected register message");
        };
        assert_eq!(decoded_request, Some(requested_ips.clone()));
        assert_eq!(virtual_ip, requested_ips.ipv6);
        Ok(())
    }

    #[test]
    fn signaling_boundaries_reject_oversized_and_padded_relay_frames() -> anyhow::Result<()> {
        validate_signaling_message_len(MAX_SIGNALING_MESSAGE_SIZE)?;
        assert!(validate_signaling_message_len(MAX_SIGNALING_MESSAGE_SIZE + 1).is_err());
        validate_signaling_relay_payload_len(MAX_SIGNALING_RELAY_PAYLOAD_SIZE)?;
        assert!(
            validate_signaling_relay_payload_len(MAX_SIGNALING_RELAY_PAYLOAD_SIZE + 1).is_err()
        );

        let message = SignalingMessage::relay_packet(
            "fd00::1".parse::<Ipv6Addr>()?,
            "fd00::2".parse::<Ipv6Addr>()?,
            Bytes::from_static(b"authenticated ciphertext"),
        );
        let mut padded = crate::codec::encode(&message)?;
        padded.push(0);
        assert!(
            crate::codec::decode::<SignalingMessage>(&padded).is_err(),
            "postcard must reject trailing or padding bytes"
        );
        Ok(())
    }

    #[test]
    fn test_data_packet_latency() {
        let packet = DataPacket::new(
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
            vec![1, 2, 3],
        );

        std::thread::sleep(std::time::Duration::from_millis(10));
        let latency = packet.latency();
        assert!(latency >= 10_000); // 至少10ms = 10000us
    }

    #[test]
    fn test_quality_report_serialization() -> anyhow::Result<()> {
        let src_ip = Ipv6Addr::LOCALHOST;
        let datagram = P2pDatagram::quality_report(src_ip, 12_000, 1.5, 50_000);

        let serialized = crate::codec::encode(&datagram)?;
        let decoded: P2pDatagram = crate::codec::decode(&serialized)?;

        match decoded {
            P2pDatagram::Control {
                src_ip: got_ip,
                message,
            } => {
                assert_eq!(got_ip, src_ip);
                assert_eq!(message.quality_values(), Some((12_000, 1.0, 50_000)));
            }
            other => panic!("unexpected datagram: {:?}", other),
        }
        Ok(())
    }

    #[test]
    fn relay_endpoint_rewrites_unspecified_address_for_signaling_peer() -> anyhow::Result<()> {
        let endpoint = RelayEndpoint {
            addr: "0.0.0.0:6667".parse()?,
            server_name: "fuckipv6.local".to_string(),
            public_key_pin: [7; 32],
            provider_node_id: Some(NodeId::from_public_key(b"relay-provider")),
        };

        let rewritten = endpoint.for_signaling_connection(Some("203.0.113.10:6666".parse()?));
        assert_eq!(rewritten.addr, "203.0.113.10:6667".parse()?);
        Ok(())
    }

    #[test]
    fn legacy_relay_endpoint_without_provider_identity_is_not_trusted() -> anyhow::Result<()> {
        let endpoint: RelayEndpoint = serde_json::from_value(serde_json::json!({
            "addr": "127.0.0.1:6667",
            "server_name": "fuckipv6.local",
            "public_key_pin": [7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                               7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]
        }))?;
        assert_eq!(endpoint.provider_node_id, None);
        Ok(())
    }

    fn assert_signaling_round_trip(message: SignalingMessage) -> anyhow::Result<SignalingMessage> {
        let encoded = crate::codec::encode(&message)?;
        crate::codec::decode(&encoded)
    }

    #[test]
    fn optional_signaling_envelope_fields_are_postcard_safe() -> anyhow::Result<()> {
        let network_id = NetworkId::from_public_key(b"network");
        let request_id = JoinRequestId::from_public_key(b"join-request");

        let decoded = assert_signaling_round_trip(SignalingMessage::JoinRequestStatus {
            request_id: request_id.clone(),
            state: JoinRequestState::NeedsInformation,
            revision: 2,
            information_request: None,
        })?;
        assert!(matches!(
            decoded,
            SignalingMessage::JoinRequestStatus {
                information_request: None,
                ..
            }
        ));

        let decoded = assert_signaling_round_trip(SignalingMessage::JoinRequestReview {
            network_id: network_id.clone(),
            request_id: request_id.clone(),
            expected_revision: 2,
            action: JoinRequestReviewAction::Approve,
            note: None,
        })?;
        assert!(matches!(
            decoded,
            SignalingMessage::JoinRequestReview { note: None, .. }
        ));

        let decoded = assert_signaling_round_trip(SignalingMessage::JoinRequestBatchReview {
            network_id: network_id.clone(),
            reviews: vec![JoinRequestBatchReviewItem {
                request_id: request_id.clone(),
                expected_revision: 2,
                action: JoinRequestReviewAction::Reject,
                note: None,
            }],
        })?;
        let SignalingMessage::JoinRequestBatchReview { reviews, .. } = decoded else {
            panic!("expected batch review");
        };
        assert_eq!(reviews.len(), 1);
        assert!(reviews[0].note.is_none());

        let decoded = assert_signaling_round_trip(SignalingMessage::ExitAvailabilityReport {
            network_id,
            available: true,
            reason_code: None,
        })?;
        assert!(matches!(
            decoded,
            SignalingMessage::ExitAvailabilityReport {
                available: true,
                reason_code: None,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn nested_join_request_optional_fields_are_postcard_safe() -> anyhow::Result<()> {
        use crate::domain::{
            ExitContributionMode, ExitContributionObligation, ExitContributionScope,
            JoinApplicantProfile, JoinRequestGrantPreview, MembershipRole, MembershipTerms,
        };

        let request = JoinRequest {
            schema_version: 1,
            request_id: JoinRequestId::from_public_key(b"join-request"),
            network_id: NetworkId::from_public_key(b"network"),
            applicant: JoinApplicantProfile {
                node_id: NodeId::from_public_key(b"applicant"),
                display_name: None,
                public_key_fingerprint: "fingerprint".into(),
            },
            reason: None,
            reason_visibility: Default::default(),
            state: JoinRequestState::Pending,
            revision: 1,
            terms: MembershipTerms {
                network_policy_revision: 1,
                privacy_policy_revision: 1,
                exit_contribution: ExitContributionObligation::NotRequired,
                exit_contribution_scope: ExitContributionScope::NotApplicable,
                exit_contribution_mode: ExitContributionMode::Disabled,
                member_limit: None,
            },
            grant_preview: JoinRequestGrantPreview {
                role: MembershipRole::Member,
                capabilities: Vec::new(),
                exit_contribution: ExitContributionObligation::NotRequired,
                exit_contribution_scope: ExitContributionScope::NotApplicable,
                exit_contribution_mode: ExitContributionMode::Disabled,
                file_access: false,
                grants_data_plane_access: false,
            },
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            expires_at_unix_ms: 2,
            reason_retention_until_unix_ms: None,
            reviewer_node_id: None,
            decided_at_unix_ms: None,
            information_request: None,
            approved_at_unix_ms: None,
        };

        let decoded = assert_signaling_round_trip(SignalingMessage::JoinRequestListResponse {
            requests: vec![request.clone()],
        })?;
        let SignalingMessage::JoinRequestListResponse { requests } = decoded else {
            panic!("expected join request list");
        };
        assert_eq!(requests, vec![request]);
        Ok(())
    }

    #[test]
    fn nested_member_directory_optional_fields_are_postcard_safe() -> anyhow::Result<()> {
        use crate::domain::{
            ExitContributionAvailability, MemberLifecycleStatus, MembershipRole, NetworkMember,
            NetworkMemberDirectory, NetworkMemberGroup, NetworkMemberObservationSource,
            NetworkMemberOnlineState, NetworkMemberPresence, NetworkMemberStatus,
        };

        let directory = NetworkMemberDirectory {
            network_id: NetworkId::from_public_key(b"network"),
            generated_at_unix_ms: 1,
            viewer_role: MembershipRole::Member,
            can_manage_members: false,
            exit_selection_policy: Default::default(),
            exit_selection_policy_revision: 0,
            network_revision: 1,
            capability_declarations: Vec::new(),
            members: vec![NetworkMember {
                node_id: NodeId::from_public_key(b"member"),
                display_name: None,
                identity_fingerprint: None,
                role: MembershipRole::Member,
                groups: vec![NetworkMemberGroup::Member],
                capabilities: None,
                status: NetworkMemberStatus::Approved,
                lifecycle_state: MemberLifecycleStatus::Approved,
                revision: 1,
                access_epoch: 1,
                available_actions: Vec::new(),
                presence: NetworkMemberPresence {
                    state: NetworkMemberOnlineState::Unknown,
                    source: NetworkMemberObservationSource::NotObserved,
                    observed_at_unix_ms: None,
                },
                exit_availability: ExitContributionAvailability {
                    state: crate::domain::ExitAvailabilityState::Unknown,
                    source: crate::domain::ExitAvailabilitySource::NotObserved,
                    observed_at_unix_ms: None,
                    declared_available: None,
                    reason_code: None,
                },
                joined_at_unix_ms: None,
            }],
        };

        let decoded = assert_signaling_round_trip(SignalingMessage::MemberDirectoryListAck {
            directory: directory.clone(),
        })?;
        let SignalingMessage::MemberDirectoryListAck { directory: decoded } = decoded else {
            panic!("expected member directory");
        };
        assert_eq!(decoded, directory);
        Ok(())
    }

    #[test]
    fn nested_invitation_and_exit_request_optional_fields_are_postcard_safe() -> anyhow::Result<()>
    {
        use crate::domain::{
            ContentHash, ExitContributionRequest, ExitContributionRequestId, InvitationCode,
            InvitationRecord, InvitationRedeemRequest, InvitationStatusView, MembershipRole,
        };

        let record = InvitationRecord::new(
            crate::domain::InvitationId::from_public_key(b"invitation"),
            NetworkId::from_public_key(b"network"),
            NodeId::from_public_key(b"owner"),
            MembershipRole::Member,
            Vec::new(),
            1,
            1,
            100,
        )?;
        let status = InvitationStatusView::new(record, 2);
        let decoded = assert_signaling_round_trip(SignalingMessage::InvitationStatusAck {
            invitation: status.clone(),
        })?;
        let SignalingMessage::InvitationStatusAck { invitation } = decoded else {
            panic!("expected invitation status");
        };
        assert_eq!(invitation, status);

        let redeem = InvitationRedeemRequest {
            network_id: NetworkId::from_public_key(b"network"),
            code: InvitationCode::generate()?,
            invitation_id: crate::domain::InvitationId::from_public_key(b"invitation"),
            expected_invitation_revision: 1,
            preview_digest: ContentHash::from_bytes(b"preview"),
            terms_hash: ContentHash::from_bytes(b"terms"),
            acknowledged_at_unix_ms: 2,
            exit_contribution_acknowledged: None,
        };
        let decoded = assert_signaling_round_trip(SignalingMessage::InvitationRedeem {
            request: redeem.clone(),
        })?;
        let SignalingMessage::InvitationRedeem { request } = decoded else {
            panic!("expected invitation redeem");
        };
        assert_eq!(request, redeem);

        let request = ExitContributionRequest::submit(
            ExitContributionRequestId::from_public_key(b"exit-request"),
            NetworkId::from_public_key(b"network"),
            NodeId::from_public_key(b"exit"),
            1,
            ContentHash::from_bytes(b"terms"),
            None,
            None,
            1,
        )?;
        let decoded = assert_signaling_round_trip(SignalingMessage::ExitContributionStatusAck {
            request: request.clone(),
        })?;
        let SignalingMessage::ExitContributionStatusAck { request: decoded } = decoded else {
            panic!("expected exit contribution status");
        };
        assert_eq!(decoded, request);
        Ok(())
    }

    #[test]
    fn administrator_recovery_messages_are_postcard_safe() -> anyhow::Result<()> {
        use crate::domain::{
            AdminRecoveryProposal, AdminRecoveryReason, AdminRecoveryRevocationPlan,
            AdminRecoveryState, AdminRecoveryTarget, CapabilityKind, ExitContributionMode,
            ExitContributionObligation, ExitContributionScope, ExitSelectionPolicy,
            NetworkCreateProfile, NetworkJoinMode, NetworkVisibility, NodeId, PublicKey, Signature,
        };

        let network_identity = Identity::generate()?;
        let owner_identity = Identity::generate()?;
        let owner = NodeId::from_public_key(&owner_identity.public_key());
        let network = crate::domain::NetworkRecord::create_owned(
            NetworkCreateProfile {
                name: "Recovery".into(),
                purpose: "Administrator recovery protocol test".into(),
                icon: "network".into(),
                language: "zh-CN".into(),
                region: "ZZ".into(),
                tags: Vec::new(),
                capability_declarations: vec![CapabilityKind::File],
                visibility: NetworkVisibility::Private,
                join_mode: NetworkJoinMode::ApprovalRequired,
                exit_contribution: ExitContributionObligation::default(),
                exit_contribution_scope: ExitContributionScope::default(),
                exit_contribution_mode: ExitContributionMode::default(),
                exit_selection_policy: ExitSelectionPolicy::default(),
            },
            PublicKey::from_bytes(network_identity.public_key_bytes()),
            owner.clone(),
            1_000,
        )?;
        let network_id = network.network_id.clone();
        let replacement = NodeId::from_public_key(b"replacement-owner");
        let proposal = AdminRecoveryProposal::new(
            &network,
            AdminRecoveryTarget::replace_authorities(&network, replacement.clone(), Vec::new()),
            owner.clone(),
            AdminRecoveryReason::DisasterRecovery,
            "postcard-recovery",
            1_100,
            1_200,
            AdminRecoveryRevocationPlan::default(),
        )?;
        let request = AdminRecoveryRequest::with_approvals(
            proposal.clone(),
            vec![crate::domain::AdminRecoveryApproval {
                signer: owner,
                signer_public_key: PublicKey::from_bytes(owner_identity.public_key_bytes()),
                signed_at_unix_ms: 1_110,
                signature: Signature::from_bytes([7; 64]),
            }],
        );
        let request_id = proposal.request_id.clone();
        let status =
            AdminRecoveryStatusView::new(&request, &network, AdminRecoveryState::Pending, 1_120);
        let messages = vec![
            SignalingMessage::AdminRecoverySubmit {
                request: Box::new(request),
            },
            SignalingMessage::AdminRecoverySubmitAck {
                status: status.clone(),
            },
            SignalingMessage::AdminRecoveryStatus {
                network_id: network_id.clone(),
                request_id: request_id.clone(),
            },
            SignalingMessage::AdminRecoveryStatusAck {
                status: status.clone(),
            },
            SignalingMessage::AdminRecoveryList {
                network_id: network_id.clone(),
            },
            SignalingMessage::AdminRecoveryListAck {
                requests: vec![status.clone()],
            },
            SignalingMessage::AdminRecoveryRevoke {
                network_id: network_id.clone(),
                request_id: request_id.clone(),
                reason: "operator cancelled the recovery".into(),
            },
            SignalingMessage::AdminRecoveryRevokeAck {
                status: status.clone(),
            },
            SignalingMessage::AdminRecoveryExecute {
                network_id,
                request_id,
            },
            SignalingMessage::AdminRecoveryExecuteAck { status },
        ];
        for message in messages {
            let encoded = crate::codec::encode(&message)?;
            let decoded = crate::codec::decode::<SignalingMessage>(&encoded)?;
            assert_eq!(crate::codec::encode(&decoded)?, encoded);
        }
        Ok(())
    }

    #[test]
    fn coordinator_candidate_messages_are_postcard_safe() -> anyhow::Result<()> {
        use crate::domain::{
            CoordinatorAuthority, CoordinatorCandidate, CoordinatorCandidateConfigState,
            CoordinatorCandidateStatus, CoordinatorElectionProposal, CoordinatorElectionStage,
            CoordinatorElectionVote, CoordinatorEmergencyLeaderResponse, CoordinatorEmergencyState,
            CoordinatorEmergencyWriteCredential, CoordinatorPhase, CoordinatorRecoveryReport,
            CoordinatorRecoveryResponse, CoordinatorRecoveryRole, CoordinatorRecoveryStage,
            CoordinatorRecoveryStatus, CoordinatorTerm, CoordinatorWriteCredential, FencingToken,
        };

        let identity = crate::Identity::generate()?;
        let network_id = NetworkId::from_public_key(b"network");
        let candidate_id = NodeId::from_public_key(&identity.public_key());
        let config = CoordinatorCandidateConfig::signed(
            network_id.clone(),
            1,
            vec![CoordinatorCandidate {
                node_id: candidate_id.clone(),
                priority: 10,
            }],
            100,
            200,
            &identity,
        )?;
        let decoded =
            assert_signaling_round_trip(SignalingMessage::CoordinatorCandidateConfigUpdate {
                expected_revision: 0,
                config: config.clone(),
            })?;
        let SignalingMessage::CoordinatorCandidateConfigUpdate {
            expected_revision,
            config: decoded,
        } = decoded
        else {
            panic!("expected coordinator candidate config update");
        };
        assert_eq!(expected_revision, 0);
        assert_eq!(decoded, config);

        let declaration = CoordinatorCandidateDeclaration::signed(
            network_id.clone(),
            1,
            crate::domain::CoordinatorPublicReachability {
                public_endpoint: Some("198.51.100.8:443".parse()?),
                reachable_via_relay: true,
            },
            crate::domain::CoordinatorCandidateResources {
                cpu_cores: 4,
                memory_bytes: 512 * 1024 * 1024,
                max_connections: 1_000,
            },
            crate::domain::CoordinatorCandidateWillingness::Willing,
            100,
            200,
            &identity,
        )?;
        let decoded = assert_signaling_round_trip(
            SignalingMessage::CoordinatorCandidateDeclarationPublish {
                declaration: declaration.clone(),
            },
        )?;
        let SignalingMessage::CoordinatorCandidateDeclarationPublish {
            declaration: decoded,
        } = decoded
        else {
            panic!("expected coordinator candidate declaration");
        };
        assert_eq!(decoded, declaration);

        let proposal = CoordinatorElectionProposal::signed(
            network_id.clone(),
            1,
            1,
            vec![candidate_id.clone()],
            100,
            200,
            &identity,
        )?;
        let decoded = assert_signaling_round_trip(SignalingMessage::CoordinatorElectionPropose {
            proposal: proposal.clone(),
        })?;
        let SignalingMessage::CoordinatorElectionPropose {
            proposal: decoded_proposal,
        } = decoded
        else {
            panic!("expected coordinator election proposal");
        };
        assert_eq!(decoded_proposal, proposal);

        let election_vote = CoordinatorElectionVote::signed(
            network_id.clone(),
            1,
            1,
            candidate_id.clone(),
            vec![candidate_id.clone()],
            100,
            200,
            &identity,
        )?;
        let decoded = assert_signaling_round_trip(SignalingMessage::CoordinatorElectionVote {
            proposal_id: proposal.proposal_id.clone(),
            vote: election_vote.clone(),
        })?;
        let SignalingMessage::CoordinatorElectionVote {
            proposal_id,
            vote: decoded_vote,
        } = decoded
        else {
            panic!("expected coordinator election vote");
        };
        assert_eq!(proposal_id, proposal.proposal_id);
        assert_eq!(decoded_vote, election_vote);

        let decoded = assert_signaling_round_trip(SignalingMessage::CoordinatorElectionTimeout {
            network_id: network_id.clone(),
            proposal_id: proposal.proposal_id.clone(),
        })?;
        let SignalingMessage::CoordinatorElectionTimeout {
            network_id: decoded_network_id,
            proposal_id: decoded_proposal_id,
        } = decoded
        else {
            panic!("expected coordinator election timeout");
        };
        assert_eq!(decoded_network_id, network_id);
        assert_eq!(decoded_proposal_id, proposal.proposal_id);

        let decoded = assert_signaling_round_trip(SignalingMessage::CoordinatorElectionChanged {
            network_id: network_id.clone(),
            proposal_id: proposal.proposal_id.clone(),
            stage: CoordinatorElectionStage::Voting,
        })?;
        let SignalingMessage::CoordinatorElectionChanged {
            network_id: decoded_network_id,
            proposal_id: decoded_proposal_id,
            stage,
        } = decoded
        else {
            panic!("expected coordinator election changed notification");
        };
        assert_eq!(decoded_network_id, network_id);
        assert_eq!(decoded_proposal_id, proposal.proposal_id);
        assert_eq!(stage, CoordinatorElectionStage::Voting);

        let vote = CoordinatorElectionVote::signed(
            network_id.clone(),
            1,
            1,
            candidate_id.clone(),
            vec![candidate_id.clone()],
            100,
            200,
            &identity,
        )?;
        let term = CoordinatorTerm {
            network_id: network_id.clone(),
            term: 1,
            leader: candidate_id.clone(),
            candidate_group: vec![candidate_id.clone()],
            candidate_config_revision: 1,
            majority_proof: vec![candidate_id.clone()],
            majority_votes: vec![vote],
            authority: CoordinatorAuthority::Full,
            phase: CoordinatorPhase::Stable,
            fencing_token: FencingToken(1),
            issued_at_unix_ms: 100,
            expires_at_unix_ms: 200,
        };
        let credential = CoordinatorWriteCredential {
            network_id: network_id.clone(),
            term: term.term,
            leader: candidate_id.clone(),
            fencing_token: term.fencing_token,
        };

        let decoded = assert_signaling_round_trip(
            SignalingMessage::CoordinatorCandidateConfigUpdateAuthorized {
                expected_revision: 1,
                config: config.clone(),
                credential: credential.clone(),
            },
        )?;
        let SignalingMessage::CoordinatorCandidateConfigUpdateAuthorized {
            expected_revision,
            config: decoded_config,
            credential: decoded_credential,
        } = decoded
        else {
            panic!("expected authorized coordinator candidate config update");
        };
        assert_eq!(expected_revision, 1);
        assert_eq!(decoded_config, config);
        assert_eq!(decoded_credential, credential);

        let decoded = assert_signaling_round_trip(SignalingMessage::CoordinatorTermInstall {
            term: term.clone(),
        })?;
        let SignalingMessage::CoordinatorTermInstall { term: decoded } = decoded else {
            panic!("expected coordinator term install");
        };
        assert_eq!(decoded, term);

        let decoded = assert_signaling_round_trip(SignalingMessage::CoordinatorTermLeaseRenew {
            credential: credential.clone(),
            new_expires_at_unix_ms: 180,
        })?;
        let SignalingMessage::CoordinatorTermLeaseRenew {
            credential: decoded_credential,
            new_expires_at_unix_ms,
        } = decoded
        else {
            panic!("expected coordinator term lease renewal");
        };
        assert_eq!(decoded_credential, credential);
        assert_eq!(new_expires_at_unix_ms, 180);

        let report = CoordinatorRecoveryReport {
            network_id: network_id.clone(),
            observed_term: Some(1),
            observed_fencing_token: Some(FencingToken(1)),
            observed_leader: Some(candidate_id.clone()),
            observed_candidate_config_revision: Some(1),
            observed_audit_sequence: 3,
        };
        let decoded = assert_signaling_round_trip(SignalingMessage::CoordinatorRecoveryRequest {
            report: report.clone(),
        })
        .map_err(|error| anyhow::anyhow!("recovery request round trip failed: {error:#}"))?;
        let SignalingMessage::CoordinatorRecoveryRequest { report: decoded } = decoded else {
            panic!("expected coordinator recovery request");
        };
        assert_eq!(decoded, report);

        let status = CoordinatorCandidateStatus {
            network_id: network_id.clone(),
            generated_at_unix_ms: 150,
            config_state: CoordinatorCandidateConfigState::Current,
            config: Some(config),
            candidates: vec![],
            current_leader: Some(candidate_id.clone()),
            latest_term: Some(term.clone()),
            lease: Default::default(),
            control_plane: Default::default(),
            emergency: CoordinatorEmergencyState::None,
            emergency_leader: None,
            latest_election: None,
        };
        let recovery = CoordinatorRecoveryStatus {
            network_id: network_id.clone(),
            stage: CoordinatorRecoveryStage::ReadOnly,
            role: CoordinatorRecoveryRole::Candidate,
            governance_writable: false,
            health_checks_allowed: true,
            data_plane_allowed: true,
            authoritative_term: term.term,
            authoritative_fencing_token: term.fencing_token,
            authoritative_leader: term.leader.clone(),
            authoritative_candidate_config_revision: term.candidate_config_revision,
            authoritative_audit_sequence: 3,
            reason_code: "coordinator.recovery.stale_old_leader".into(),
        };
        let response = CoordinatorRecoveryResponse {
            status: status.clone(),
            recovery,
            audit_entries: vec![],
        };
        let encoded = crate::codec::encode(&status.lease)?;
        let _: crate::domain::CoordinatorLeaseStatus = crate::codec::decode(&encoded)
            .map_err(|error| anyhow::anyhow!("lease status round trip failed: {error:#}"))?;
        let encoded = crate::codec::encode(&status.control_plane)?;
        let _: crate::domain::CoordinatorControlPlaneStatus = crate::codec::decode(&encoded)
            .map_err(|error| anyhow::anyhow!("control plane round trip failed: {error:#}"))?;
        let encoded = crate::codec::encode(&status)?;
        let _: CoordinatorCandidateStatus = crate::codec::decode(&encoded)
            .map_err(|error| anyhow::anyhow!("candidate status round trip failed: {error:#}"))?;
        assert_signaling_round_trip(SignalingMessage::CoordinatorCandidateStatusAck {
            status: status.clone(),
        })
        .map_err(|error| anyhow::anyhow!("candidate status ack round trip failed: {error:#}"))?;
        let decoded = assert_signaling_round_trip(SignalingMessage::CoordinatorRecoveryResponse {
            response: response.clone(),
        })
        .map_err(|error| anyhow::anyhow!("recovery response round trip failed: {error:#}"))?;
        let SignalingMessage::CoordinatorRecoveryResponse { response: decoded } = decoded else {
            panic!("expected coordinator recovery response");
        };
        assert_eq!(decoded, response);

        let credential = CoordinatorEmergencyWriteCredential {
            network_id: network_id.clone(),
            leader: candidate_id.clone(),
            emergency_epoch: 1,
            candidate_config_revision: 1,
        };
        let decoded =
            assert_signaling_round_trip(SignalingMessage::CoordinatorEmergencyLeaderIssue {
                network_id: network_id.clone(),
            })
            .map_err(|error| anyhow::anyhow!("emergency issue round trip failed: {error:#}"))?;
        let SignalingMessage::CoordinatorEmergencyLeaderIssue {
            network_id: decoded_network_id,
        } = decoded
        else {
            panic!("expected emergency leader issue");
        };
        assert_eq!(decoded_network_id, network_id);

        let response = CoordinatorEmergencyLeaderResponse {
            status,
            renewed: false,
        };
        let decoded =
            assert_signaling_round_trip(SignalingMessage::CoordinatorEmergencyLeaderIssueAck {
                response: response.clone(),
            })
            .map_err(|error| anyhow::anyhow!("emergency issue ack round trip failed: {error:#}"))?;
        let SignalingMessage::CoordinatorEmergencyLeaderIssueAck { response: decoded } = decoded
        else {
            panic!("expected emergency leader issue ack");
        };
        assert_eq!(decoded, response);

        let decoded =
            assert_signaling_round_trip(SignalingMessage::CoordinatorEmergencyLeaderRenew {
                network_id: network_id.clone(),
                credential: credential.clone(),
            })
            .map_err(|error| anyhow::anyhow!("emergency renew round trip failed: {error:#}"))?;
        let SignalingMessage::CoordinatorEmergencyLeaderRenew {
            network_id: decoded_network_id,
            credential: decoded_credential,
        } = decoded
        else {
            panic!("expected emergency leader renew");
        };
        assert_eq!(decoded_network_id, network_id);
        assert_eq!(decoded_credential, credential);

        let response = CoordinatorEmergencyLeaderResponse {
            status: response.status,
            renewed: true,
        };
        let decoded =
            assert_signaling_round_trip(SignalingMessage::CoordinatorEmergencyLeaderRenewAck {
                response: response.clone(),
            })
            .map_err(|error| anyhow::anyhow!("emergency renew ack round trip failed: {error:#}"))?;
        let SignalingMessage::CoordinatorEmergencyLeaderRenewAck { response: decoded } = decoded
        else {
            panic!("expected emergency leader renew ack");
        };
        assert_eq!(decoded, response);
        Ok(())
    }

    #[test]
    fn signaling_error_uses_named_error_codes() {
        let error = SignalingMessage::default_error(ErrorCode::NotFound);
        match error {
            SignalingMessage::Error { code, message } => {
                assert_eq!(code, 404);
                assert_eq!(message, "Not found");
            }
            other => panic!("unexpected message: {:?}", other),
        }
    }
}
