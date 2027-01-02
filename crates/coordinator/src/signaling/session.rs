use anyhow::{anyhow, bail, Context, Result};
use fuckipv6_common::domain::{NetworkMemberPresence, NetworkRecord, NodeId};
use fuckipv6_common::{
    codec, BlacklistConfig, ClientId, Identity, NatType, NetworkAllocation, NetworkMode, PeerInfo,
    QuicClientCertificateAuthorizer, SignalingMessage, VirtualIps,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, Mutex as TokioMutex, RwLock};
use tokio_tungstenite::tungstenite::Message;

use super::blacklist::SharedBlacklistStore;
use super::revocation::NetworkAuthorizationDirectory;

const DATA_PLANE_MEMBERSHIP_CACHE_TTL: Duration = Duration::from_millis(250);
const REGISTER_REPLAY_WINDOW: Duration = Duration::from_secs(300);
const MAX_REGISTER_REPLAY_ENTRIES: usize = 4096;
const SIGNALING_RELAY_DISCONNECT_CHANNEL_CAPACITY: usize = 256;
const SIGNALING_RELAY_GLOBAL_BPS: u64 = 16 * 1024 * 1024;
const SIGNALING_RELAY_PER_CLIENT_BPS: u64 = 2 * 1024 * 1024;
const SIGNALING_RELAY_BURST_BYTES: u64 = 256 * 1024;

/// 客户端会话
pub struct ClientSession {
    pub peer_info: PeerInfo,
    pub tx: mpsc::UnboundedSender<Message>,
    pub relay_tx: Option<mpsc::Sender<Message>>,
    pub local_addr: Option<SocketAddr>,
    pub peer_addr: Option<SocketAddr>,
    pub connected_at: Instant,
    pub last_heartbeat: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalingRelayForwardOutcome {
    Forwarded,
    DestinationNotFound,
    DestinationSelf,
    DestinationForbidden,
    QueueFull,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SessionDisconnectOutcome {
    pub disconnected: usize,
    pub preserved: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayTrafficConnection {
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub bytes: u64,
    pub last_seen_unix_ms: u64,
}

/// 会话管理器
pub struct SessionManager {
    sessions: Arc<RwLock<HashMap<ClientId, ClientSession>>>,
    ip_allocator: Arc<RwLock<IpAllocator>>,
    leases: Arc<RwLock<HashMap<ClientId, VirtualIps>>>,
    traffic: Arc<TrafficCounters>,
    relay_connections: StdMutex<HashMap<(IpAddr, IpAddr), RelayTrafficConnection>>,
    blacklist: Arc<RwLock<BlacklistConfig>>,
    blacklist_store: StdRwLock<Option<SharedBlacklistStore>>,
    blacklist_write_lock: TokioMutex<()>,
    authorization_directory: StdRwLock<Option<Arc<NetworkAuthorizationDirectory>>>,
    registration_authorization_gate: Arc<RwLock<()>>,
    certificate_allowlist: Arc<StdRwLock<HashMap<ClientId, [u8; 32]>>>,
    data_plane_membership: Arc<StdRwLock<Option<Arc<DataPlaneMembershipAuthority>>>>,
    member_observations: Arc<StdRwLock<HashMap<NodeId, NetworkMemberPresence>>>,
    member_display_names: Arc<StdRwLock<HashMap<NodeId, String>>>,
    member_avatars: Arc<StdRwLock<HashMap<NodeId, String>>>,
    member_active_capabilities: Arc<
        StdRwLock<
            HashMap<
                (fuckipv6_common::domain::NetworkId, NodeId),
                Vec<fuckipv6_common::domain::CapabilityKind>,
            >,
        >,
    >,
    relay_disconnect_tx: broadcast::Sender<ClientId>,
    recent_register_signatures: StdMutex<HashMap<[u8; 32], (ClientId, Instant)>>,
    signaling_relay_rate: StdMutex<SignalingRelayRateLimiter>,
}

#[derive(Debug, Default)]
struct SignalingRelayRateLimiter {
    global: Option<SimpleRateBucket>,
    per_client: HashMap<ClientId, SimpleRateBucket>,
}

#[derive(Debug)]
struct SimpleRateBucket {
    tokens: u64,
    last_refill: Instant,
    rate_bps: u64,
    burst_bytes: u64,
}

impl SimpleRateBucket {
    fn new(rate_bps: u64, burst_bytes: u64) -> Self {
        let burst = burst_bytes.max(rate_bps);
        Self {
            tokens: burst,
            last_refill: Instant::now(),
            rate_bps: rate_bps.max(1),
            burst_bytes: burst,
        }
    }

    fn consume(&mut self, bytes: u64) -> bool {
        let now = Instant::now();
        let elapsed_ns = now.saturating_duration_since(self.last_refill).as_nanos();
        if elapsed_ns > 0 {
            let add = elapsed_ns
                .saturating_mul(u128::from(self.rate_bps))
                / 1_000_000_000;
            if add > 0 {
                self.last_refill = now;
                let add_u64 = u64::try_from(add).unwrap_or(u64::MAX);
                self.tokens = self.tokens.saturating_add(add_u64).min(self.burst_bytes);
            }
        }
        if self.tokens < bytes {
            return false;
        }
        self.tokens -= bytes;
        true
    }
}

impl SignalingRelayRateLimiter {
    fn allow(&mut self, client_id: &str, bytes: usize) -> bool {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        if self.per_client.len() > 4096 {
            let cutoff = Instant::now() - Duration::from_secs(60);
            self.per_client.retain(|_, b| b.last_refill >= cutoff);
        }
        let global = self.global.get_or_insert_with(|| {
            SimpleRateBucket::new(SIGNALING_RELAY_GLOBAL_BPS, SIGNALING_RELAY_BURST_BYTES * 4)
        });
        let client = self
            .per_client
            .entry(client_id.to_string())
            .or_insert_with(|| {
                SimpleRateBucket::new(SIGNALING_RELAY_PER_CLIENT_BPS, SIGNALING_RELAY_BURST_BYTES)
            });
        if !client.consume(bytes) {
            return false;
        }
        global.consume(bytes)
    }
}

/// Short-TTL in-memory cache over the Coordinator-owned roster so broadcasts
/// and data-plane packets do not perform blocking disk I/O per peer/packet
/// while holding session locks. Explicit `invalidate()` clears the cache
/// immediately on every local membership mutation.
#[derive(Debug)]
struct DataPlaneMembershipAuthority {
    path: PathBuf,
    cache: StdMutex<Option<(Instant, BTreeSet<NodeId>)>>,
}

impl DataPlaneMembershipAuthority {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: StdMutex::new(None),
        }
    }

    fn invalidate(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            *guard = None;
        }
    }

    fn is_member(&self, public_key: &[u8]) -> Result<bool> {
        let node_id = NodeId::from_public_key(public_key);
        let now = Instant::now();
        if let Ok(guard) = self.cache.lock() {
            if let Some((loaded_at, members)) = guard.as_ref() {
                if now.saturating_duration_since(*loaded_at) < DATA_PLANE_MEMBERSHIP_CACHE_TTL {
                    return Ok(members.contains(&node_id));
                }
            }
        }
        let members = self.load_members()?;
        let contains = members.contains(&node_id);
        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some((Instant::now(), members));
        }
        Ok(contains)
    }

    fn load_members(&self) -> Result<std::collections::BTreeSet<NodeId>> {
        let content = std::fs::read(&self.path)
            .with_context(|| format!("无法读取数据面成员名册: {}", self.path.display()))?;
        let record: NetworkRecord = serde_json::from_slice(&content)
            .with_context(|| format!("无法解析数据面成员名册: {}", self.path.display()))?;
        record.validate().context("数据面成员名册校验失败")?;
        Ok(record.members.into_iter().collect())
    }
}

#[derive(Debug, Clone)]
struct SessionClientCertificateAuthorizer {
    allowlist: Arc<StdRwLock<HashMap<ClientId, [u8; 32]>>>,
    data_plane_membership: Arc<StdRwLock<Option<Arc<DataPlaneMembershipAuthority>>>>,
}

impl QuicClientCertificateAuthorizer for SessionClientCertificateAuthorizer {
    fn is_authorized(&self, public_key: &[u8; 32]) -> bool {
        let allowlisted = self
            .allowlist
            .read()
            .map(|allowlist| {
                allowlist
                    .values()
                    .any(|authorized| authorized == public_key)
            })
            .unwrap_or(false);
        if !allowlisted {
            return false;
        }
        let membership = self
            .data_plane_membership
            .read()
            .ok()
            .and_then(|membership| membership.clone());
        match membership {
            Some(membership) => membership.is_member(public_key).unwrap_or_else(|error| {
                tracing::error!("数据面成员名册查询失败，拒绝 QUIC 证书: {error:#}");
                false
            }),
            None => true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CoordinatorSnapshot {
    pub online_clients: usize,
    pub peers: Vec<PeerSnapshot>,
    pub traffic: TrafficSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerSnapshot {
    pub client_id: ClientId,
    pub virtual_ip: Ipv6Addr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_ipv4: Option<Ipv4Addr>,
    pub endpoints: Vec<SocketAddr>,
    pub nat_type: String,
    pub connected_secs: u64,
    pub idle_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct TrafficSnapshot {
    pub uptime_secs: u64,
    pub signaling_rx_messages: u64,
    pub signaling_rx_bytes: u64,
    pub signaling_tx_messages: u64,
    pub signaling_tx_bytes: u64,
    pub relay_packets: u64,
    pub relay_payload_bytes: u64,
    pub relay_errors: u64,
}

struct TrafficCounters {
    started_at: Instant,
    signaling_rx_messages: AtomicU64,
    signaling_rx_bytes: AtomicU64,
    signaling_tx_messages: AtomicU64,
    signaling_tx_bytes: AtomicU64,
    relay_packets: AtomicU64,
    relay_payload_bytes: AtomicU64,
    relay_errors: AtomicU64,
}

struct RegistrationInput {
    client_id: ClientId,
    public_key: Vec<u8>,
    endpoint: SocketAddr,
    candidate_endpoints: Vec<SocketAddr>,
    nat_type: NatType,
    requested_ips: Option<VirtualIps>,
    tx: mpsc::UnboundedSender<Message>,
    relay_tx: Option<mpsc::Sender<Message>>,
    local_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    now: Instant,
    is_auxiliary_control: bool,
}

struct RegistrationResult {
    peer_info: PeerInfo,
    is_reconnect: bool,
    is_auxiliary_control: bool,
}

impl TrafficCounters {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            signaling_rx_messages: AtomicU64::new(0),
            signaling_rx_bytes: AtomicU64::new(0),
            signaling_tx_messages: AtomicU64::new(0),
            signaling_tx_bytes: AtomicU64::new(0),
            relay_packets: AtomicU64::new(0),
            relay_payload_bytes: AtomicU64::new(0),
            relay_errors: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            uptime_secs: self.started_at.elapsed().as_secs(),
            signaling_rx_messages: self.signaling_rx_messages.load(Ordering::Relaxed),
            signaling_rx_bytes: self.signaling_rx_bytes.load(Ordering::Relaxed),
            signaling_tx_messages: self.signaling_tx_messages.load(Ordering::Relaxed),
            signaling_tx_bytes: self.signaling_tx_bytes.load(Ordering::Relaxed),
            relay_packets: self.relay_packets.load(Ordering::Relaxed),
            relay_payload_bytes: self.relay_payload_bytes.load(Ordering::Relaxed),
            relay_errors: self.relay_errors.load(Ordering::Relaxed),
        }
    }

    fn record_signaling_rx(&self, bytes: usize) {
        self.signaling_rx_messages.fetch_add(1, Ordering::Relaxed);
        self.signaling_rx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn record_signaling_tx(&self, bytes: usize) {
        self.record_signaling_tx_many(1, bytes as u64);
    }

    fn record_signaling_tx_many(&self, messages: u64, bytes_per_message: u64) {
        self.signaling_tx_messages
            .fetch_add(messages, Ordering::Relaxed);
        self.signaling_tx_bytes.fetch_add(
            messages.saturating_mul(bytes_per_message),
            Ordering::Relaxed,
        );
    }

    fn record_relay_forward(&self, payload_bytes: usize) {
        self.relay_packets.fetch_add(1, Ordering::Relaxed);
        self.relay_payload_bytes
            .fetch_add(payload_bytes as u64, Ordering::Relaxed);
    }

    fn record_relay_error(&self) {
        self.relay_errors.fetch_add(1, Ordering::Relaxed);
    }
}

fn consolidate_endpoints(primary: SocketAddr, candidates: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut endpoints = vec![primary];
    for ep in candidates {
        if !endpoints.contains(ep) {
            endpoints.push(*ep);
        }
    }
    endpoints
}

fn refresh_session(session: &mut ClientSession, input: RegistrationInput) {
    if !session.tx.same_channel(&input.tx) {
        let _ = session.tx.send(Message::Close(None));
    }
    session.peer_info.public_key = input.public_key;
    session.peer_info.endpoints = consolidate_endpoints(input.endpoint, &input.candidate_endpoints);
    session.peer_info.nat_type = input.nat_type;
    session.tx = input.tx;
    session.relay_tx = input.relay_tx;
    session.local_addr = input.local_addr;
    session.peer_addr = input.peer_addr;
    session.last_heartbeat = input.now;
}

fn unix_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn build_client_session(input: &RegistrationInput, virtual_ips: VirtualIps) -> ClientSession {
    let virtual_ip = virtual_ips.primary_ipv6();
    let peer_info = PeerInfo {
        client_id: input.client_id.clone(),
        virtual_ip,
        virtual_ips,
        public_key: input.public_key.clone(),
        endpoints: consolidate_endpoints(input.endpoint, &input.candidate_endpoints),
        nat_type: input.nat_type,
    };

    ClientSession {
        peer_info,
        tx: input.tx.clone(),
        relay_tx: input.relay_tx.clone(),
        local_addr: input.local_addr,
        peer_addr: input.peer_addr,
        connected_at: input.now,
        last_heartbeat: input.now,
    }
}

impl SessionManager {
    /// 创建新的会话管理器
    pub fn new(ip_pool: &str) -> Result<Self> {
        let ip_allocator = IpAllocator::new(ip_pool)?;
        let (relay_disconnect_tx, _) =
            broadcast::channel(SIGNALING_RELAY_DISCONNECT_CHANNEL_CAPACITY);

        Ok(Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            ip_allocator: Arc::new(RwLock::new(ip_allocator)),
            leases: Arc::new(RwLock::new(HashMap::new())),
            traffic: Arc::new(TrafficCounters::new()),
            relay_connections: StdMutex::new(HashMap::new()),
            blacklist: Arc::new(RwLock::new(BlacklistConfig::default())),
            blacklist_store: StdRwLock::new(None),
            blacklist_write_lock: TokioMutex::new(()),
            authorization_directory: StdRwLock::new(None),
            registration_authorization_gate: Arc::new(RwLock::new(())),
            certificate_allowlist: Arc::new(StdRwLock::new(HashMap::new())),
            data_plane_membership: Arc::new(StdRwLock::new(None)),
            member_observations: Arc::new(StdRwLock::new(HashMap::new())),
            member_display_names: Arc::new(StdRwLock::new(HashMap::new())),
            member_avatars: Arc::new(StdRwLock::new(HashMap::new())),
            member_active_capabilities: Arc::new(StdRwLock::new(HashMap::new())),
            relay_disconnect_tx,
            recent_register_signatures: StdMutex::new(HashMap::new()),
            signaling_relay_rate: StdMutex::new(SignalingRelayRateLimiter::default()),
        })
    }

    /// 使用完整网络分配配置创建会话管理器
    pub fn new_with_allocation(alloc: &NetworkAllocation) -> Result<Self> {
        Self::new_with_allocation_and_blacklist(alloc, BlacklistConfig::default())
    }

    /// 使用网络分配配置和初始黑名单配置创建会话管理器
    pub fn new_with_allocation_and_blacklist(
        alloc: &NetworkAllocation,
        blacklist: BlacklistConfig,
    ) -> Result<Self> {
        let ip_allocator = IpAllocator::new_with_allocation(alloc)?;
        let (relay_disconnect_tx, _) =
            broadcast::channel(SIGNALING_RELAY_DISCONNECT_CHANNEL_CAPACITY);

        Ok(Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            ip_allocator: Arc::new(RwLock::new(ip_allocator)),
            leases: Arc::new(RwLock::new(HashMap::new())),
            traffic: Arc::new(TrafficCounters::new()),
            relay_connections: StdMutex::new(HashMap::new()),
            blacklist: Arc::new(RwLock::new(blacklist)),
            blacklist_store: StdRwLock::new(None),
            blacklist_write_lock: TokioMutex::new(()),
            authorization_directory: StdRwLock::new(None),
            registration_authorization_gate: Arc::new(RwLock::new(())),
            certificate_allowlist: Arc::new(StdRwLock::new(HashMap::new())),
            data_plane_membership: Arc::new(StdRwLock::new(None)),
            member_observations: Arc::new(StdRwLock::new(HashMap::new())),
            member_display_names: Arc::new(StdRwLock::new(HashMap::new())),
            member_avatars: Arc::new(StdRwLock::new(HashMap::new())),
            member_active_capabilities: Arc::new(StdRwLock::new(HashMap::new())),
            relay_disconnect_tx,
            recent_register_signatures: StdMutex::new(HashMap::new()),
            signaling_relay_rate: StdMutex::new(SignalingRelayRateLimiter::default()),
        })
    }

    pub fn subscribe_relay_disconnects(&self) -> broadcast::Receiver<ClientId> {
        self.relay_disconnect_tx.subscribe()
    }

    pub fn invalidate_membership_cache(&self) {
        if let Ok(guard) = self.data_plane_membership.read() {
            if let Some(authority) = guard.as_ref() {
                authority.invalidate();
            }
        }
    }

    pub fn allow_signaling_relay_rate(&self, client_id: &str, bytes: usize) -> bool {
        self.signaling_relay_rate
            .lock()
            .map(|mut limiter| limiter.allow(client_id, bytes))
            .unwrap_or(true)
    }

    /// Reject replayed `Register` signatures while preserving compatibility for
    /// legitimate rapid reconnects after a session has already gone offline.
    pub async fn check_and_record_register_replay(
        &self,
        client_id: &str,
        signature: &[u8],
    ) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(client_id.as_bytes());
        hasher.update(&[0]);
        hasher.update(signature);
        let digest: [u8; 32] = hasher.finalize().into();

        let has_active_session = self.sessions.read().await.contains_key(client_id);
        let now = Instant::now();
        let Ok(mut seen) = self.recent_register_signatures.lock() else {
            return true;
        };
        if seen.len() >= MAX_REGISTER_REPLAY_ENTRIES {
            seen.retain(|_, (_, recorded_at)| {
                now.saturating_duration_since(*recorded_at) <= REGISTER_REPLAY_WINDOW
            });
            if seen.len() >= MAX_REGISTER_REPLAY_ENTRIES {
                seen.clear();
            }
        }
        if let Some((prev_id, recorded_at)) = seen.get(&digest) {
            if now.saturating_duration_since(*recorded_at) <= REGISTER_REPLAY_WINDOW
                && prev_id == client_id
                && has_active_session
            {
                return false;
            }
        }
        seen.insert(digest, (client_id.to_string(), now));
        true
    }

    /// 返回可在同步 TLS 回调中查询的客户端证书公钥授权器。
    ///
    /// allowlist 只包含当前完成签名注册的在线节点；空集合默认拒绝。授权器
    /// 持有独立的同步锁视图，不在 TLS 回调中等待 Tokio 异步会话锁。
    pub fn client_certificate_authorizer(&self) -> Arc<dyn QuicClientCertificateAuthorizer> {
        Arc::new(SessionClientCertificateAuthorizer {
            allowlist: self.certificate_allowlist.clone(),
            data_plane_membership: self.data_plane_membership.clone(),
        })
    }

    /// Attach the Coordinator-owned network record that is authoritative for
    /// data-plane membership. Signalling registration stays available to
    /// pending applicants, but QUIC certificates, relay packets and topology
    /// broadcasts are gated on a live member lookup.
    pub fn attach_data_plane_membership(&self, path: impl Into<PathBuf>) -> Result<()> {
        let authority = Arc::new(DataPlaneMembershipAuthority::new(path.into()));
        *self
            .data_plane_membership
            .write()
            .map_err(|_| anyhow!("数据面成员名册锁已损坏"))? = Some(authority);
        Ok(())
    }

    /// Check a node's current data-plane membership from its authenticated
    /// public key. Before a roster is attached, legacy standalone Coordinators
    /// retain their registration-only authorization behavior.
    pub fn is_data_plane_member(&self, public_key: &[u8]) -> Result<bool> {
        let membership = self
            .data_plane_membership
            .read()
            .map_err(|_| anyhow!("数据面成员名册锁已损坏"))?
            .clone();
        match membership {
            Some(membership) => membership.is_member(public_key),
            None => Ok(true),
        }
    }

    fn session_is_data_plane_member(&self, session: &ClientSession) -> bool {
        self.is_data_plane_member(&session.peer_info.public_key)
            .unwrap_or_else(|error| {
                tracing::error!(
                    "数据面成员名册查询失败，按非成员处理 {}: {error:#}",
                    session.peer_info.client_id
                );
                false
            })
    }

    fn set_client_certificate_authorization(&self, client_id: &ClientId, public_key: &[u8]) {
        let public_key = <[u8; 32]>::try_from(public_key).ok();
        match self.certificate_allowlist.write() {
            Ok(mut allowlist) => match public_key {
                Some(public_key) => {
                    allowlist.insert(client_id.clone(), public_key);
                }
                None => {
                    allowlist.remove(client_id);
                }
            },
            Err(_) => tracing::error!(
                "客户端证书 allowlist 锁已损坏，后续 QUIC 握手将失败关闭: {client_id}"
            ),
        }
    }

    fn revoke_client_certificate_authorization(&self, client_id: &ClientId) {
        if let Ok(mut allowlist) = self.certificate_allowlist.write() {
            allowlist.remove(client_id);
        }
    }

    /// 检查客户端 ID 或公钥是否在黑名单中
    pub async fn is_blacklisted(&self, client_id: &str, public_key: &[u8]) -> bool {
        let fingerprint = fuckipv6_common::Identity::public_key_fingerprint(public_key);
        self.blacklist
            .read()
            .await
            .is_banned(client_id, &fingerprint)
    }

    /// 挂载持久化存储，并以磁盘配置作为启动时的权威黑名单状态。
    ///
    /// 加载失败时保持当前内存状态不变；加载成功后，已在线且匹配黑名单的会话
    /// 会走正常注销路径释放租约、撤销证书授权并广播离线事件。
    pub async fn attach_blacklist_store(&self, store: SharedBlacklistStore) -> Result<()> {
        let load_store = store.clone();
        let blacklist = tokio::task::spawn_blocking(move || load_store.load())
            .await
            .context("等待持久黑名单加载任务失败")??;

        let authorization_directory = if store.supports_authorization_revocations() {
            let network_id = store.authorization_network_id()?;
            let directory = Arc::new(NetworkAuthorizationDirectory::new(
                network_id,
                store.clone(),
            )?);
            let probe_store = store.clone();
            tokio::task::spawn_blocking(move || probe_store.load_authorization_revocations())
                .await
                .context("等待授权撤销存储探测任务失败")??;
            Some(directory)
        } else {
            tracing::warn!("持久化存储不支持授权撤销，节点注册将保持失败关闭");
            None
        };

        let _authorization_guard = self.registration_authorization_gate.write().await;
        *self.blacklist.write().await = blacklist.clone();
        {
            let mut store_slot = self
                .blacklist_store
                .write()
                .map_err(|_| anyhow!("持久黑名单存储锁已损坏"))?;
            *store_slot = Some(store);
        }
        {
            let mut directory = self
                .authorization_directory
                .write()
                .map_err(|_| anyhow!("授权撤销目录锁已损坏"))?;
            *directory = authorization_directory;
        }

        self.disconnect_blacklisted_sessions(&blacklist).await;
        Ok(())
    }

    /// 查询当前网络是否已持久撤销该节点身份。
    ///
    /// 存储读取失败会原样返回错误；注册调用方必须失败关闭。
    pub async fn is_registration_revoked(
        &self,
        client_id: &str,
        public_key: &[u8],
    ) -> Result<bool> {
        let directory = self
            .authorization_directory
            .read()
            .map_err(|_| anyhow!("授权撤销目录锁已损坏"))?
            .clone();
        match directory {
            Some(directory) => directory.is_revoked(client_id, public_key).await,
            None => bail!("授权撤销存储尚未配置，拒绝节点注册"),
        }
    }

    /// 仅当挂载了授权撤销目录时执行查询；目录读取出错时同样失败关闭。
    pub async fn is_registration_revoked_if_configured(
        &self,
        client_id: &str,
        public_key: &[u8],
    ) -> Result<bool> {
        let directory = self
            .authorization_directory
            .read()
            .map_err(|_| anyhow!("授权撤销目录锁已损坏"))?
            .clone();
        match directory {
            Some(directory) => directory.is_revoked(client_id, public_key).await,
            None => Ok(false),
        }
    }

    /// 按节点 ID 查询当前在线会话使用的公钥。
    ///
    /// 公钥仅用于协调端内部的授权操作，不会通过 WebUI API 返回。
    pub(crate) async fn online_client_public_key(&self, client_id: &str) -> Option<Vec<u8>> {
        let client_id = client_id.trim();
        if client_id.is_empty() {
            return None;
        }
        self.sessions
            .read()
            .await
            .get(client_id)
            .map(|session| session.peer_info.public_key.clone())
    }

    /// 列出当前网络作用域内的持久授权撤销记录。
    #[allow(dead_code)]
    // Revocation governance API: these were reachable only through the coordinator
    // console that W0-03 removed. The capability stays (persistent revocation is a
    // security guarantee) but no surface calls it until the CLI or new UI wires it up.
    pub(crate) async fn list_authorization_revocations(
        &self,
    ) -> Result<Vec<fuckipv6_common::NetworkAuthorizationRevocation>> {
        let directory = self
            .authorization_directory
            .read()
            .map_err(|_| anyhow!("授权撤销目录锁已损坏"))?
            .clone()
            .ok_or_else(|| anyhow!("授权撤销目录尚未配置"))?;
        directory.list().await
    }

    /// 仅当节点在线时，按其 ID 解析当前公钥并持久撤销。
    ///
    /// 返回 `None` 表示该节点当前不在线；不会使用黑名单或仅凭节点 ID 伪造公钥。
    #[allow(dead_code)]
    // Revocation governance API: these were reachable only through the coordinator
    // console that W0-03 removed. The capability stays (persistent revocation is a
    // security guarantee) but no surface calls it until the CLI or new UI wires it up.
    pub(crate) async fn try_revoke_node_by_client_id(
        &self,
        client_id: &str,
    ) -> Result<Option<bool>> {
        let Some(public_key) = self.online_client_public_key(client_id).await else {
            return Ok(None);
        };
        self.try_revoke_node(client_id.trim(), &public_key)
            .await
            .map(Some)
    }

    /// 按节点 ID 解除持久授权撤销，在线和离线节点均受支持。
    ///
    /// 离线节点先从当前网络的既有撤销记录中确认节点 ID 存在。底层存储的
    /// `lift_authorization` 以节点 ID 或公钥指纹匹配，因此这里生成一个不会与
    /// 其他记录指纹冲突的内部探针，继续复用 `try_lift_revocation` 的授权门和
    /// 存储错误语义。返回 `None` 表示当前网络没有该节点的撤销记录。
    #[allow(dead_code)]
    // Revocation governance API: these were reachable only through the coordinator
    // console that W0-03 removed. The capability stays (persistent revocation is a
    // security guarantee) but no surface calls it until the CLI or new UI wires it up.
    pub(crate) async fn try_lift_revocation_by_client_id(
        &self,
        client_id: &str,
    ) -> Result<Option<bool>> {
        let client_id = client_id.trim();
        if client_id.is_empty() {
            return Ok(None);
        }

        let records = self.list_authorization_revocations().await?;
        if !records.iter().any(|record| record.client_id == client_id) {
            return Ok(None);
        }

        let public_key = match self.online_client_public_key(client_id).await {
            Some(public_key) => public_key,
            None => non_colliding_lift_probe(&records).to_vec(),
        };
        self.try_lift_revocation(client_id, &public_key)
            .await
            .map(Some)
    }

    async fn ensure_registration_authorized(
        &self,
        client_id: &str,
        public_key: &[u8],
    ) -> Result<()> {
        if self.is_registration_revoked(client_id, public_key).await? {
            bail!("节点身份已在当前网络中撤销");
        }
        Ok(())
    }

    /// 持久撤销节点，并在提交成功后立即断开该节点的现有会话。
    pub async fn try_revoke_node(&self, client_id: &str, public_key: &[u8]) -> Result<bool> {
        let _authorization_guard = self.registration_authorization_gate.write().await;
        let directory = self
            .authorization_directory
            .read()
            .map_err(|_| anyhow!("授权撤销目录锁已损坏"))?
            .clone()
            .ok_or_else(|| anyhow!("授权撤销目录尚未配置"))?;
        let changed = directory.revoke(client_id, public_key).await?;
        self.disconnect_revoked_sessions(client_id, public_key)
            .await;
        Ok(changed)
    }

    /// 从持久撤销目录移除节点；不会自动恢复已断开的会话。
    pub async fn try_lift_revocation(&self, client_id: &str, public_key: &[u8]) -> Result<bool> {
        let _authorization_guard = self.registration_authorization_gate.write().await;
        let directory = self
            .authorization_directory
            .read()
            .map_err(|_| anyhow!("授权撤销目录锁已损坏"))?
            .clone()
            .ok_or_else(|| anyhow!("授权撤销目录尚未配置"))?;
        directory.lift(client_id, public_key).await
    }

    async fn persist_blacklist_state(&self, blacklist: &BlacklistConfig) -> Result<()> {
        let store = self
            .blacklist_store
            .read()
            .map_err(|_| anyhow!("持久黑名单存储锁已损坏"))?
            .clone();
        if let Some(store) = store {
            let blacklist = blacklist.clone();
            tokio::task::spawn_blocking(move || store.save(&blacklist))
                .await
                .context("等待持久黑名单写入任务失败")??;
        }
        Ok(())
    }

    async fn disconnect_blacklisted_sessions(&self, blacklist: &BlacklistConfig) {
        let sessions_to_disconnect: Vec<(ClientId, mpsc::UnboundedSender<Message>)> = {
            let sessions = self.sessions.read().await;
            sessions
                .values()
                .filter(|session| {
                    let fingerprint = fuckipv6_common::Identity::public_key_fingerprint(
                        &session.peer_info.public_key,
                    );
                    blacklist.is_banned(&session.peer_info.client_id, &fingerprint)
                })
                .map(|session| (session.peer_info.client_id.clone(), session.tx.clone()))
                .collect()
        };

        for (client_id, tx) in sessions_to_disconnect {
            let _ = tx.send(Message::Close(None));
            self.unregister_client(&client_id).await;
            tracing::warn!("黑名单客户端已强制断开并踢出: {}", client_id);
        }
    }

    async fn disconnect_revoked_sessions(&self, client_id: &str, public_key: &[u8]) {
        let fingerprint = fuckipv6_common::Identity::public_key_fingerprint(public_key);
        let sessions_to_disconnect: Vec<(ClientId, mpsc::UnboundedSender<Message>)> = {
            let sessions = self.sessions.read().await;
            sessions
                .values()
                .filter(|session| {
                    session.peer_info.client_id == client_id
                        || fuckipv6_common::Identity::public_key_fingerprint(
                            &session.peer_info.public_key,
                        ) == fingerprint
                })
                .map(|session| (session.peer_info.client_id.clone(), session.tx.clone()))
                .collect()
        };

        for (client_id, tx) in sessions_to_disconnect {
            let _ = tx.send(Message::Close(None));
            self.unregister_client(&client_id).await;
            tracing::warn!("授权已撤销节点已强制断开并踢出: {}", client_id);
        }
    }

    /// 将客户端加入黑名单，持久化成功后才更新运行期状态并强制下线。
    ///
    /// 返回 `true` 表示新增了黑名单项；返回 `false` 表示该项已存在。
    /// 持久化失败时运行期黑名单和在线会话均保持不变。
    pub async fn try_ban_client(&self, client_id: String) -> Result<bool> {
        let target = client_id.trim();
        if target.is_empty() {
            bail!("客户端 ID 不能为空");
        }

        let _guard = self.blacklist_write_lock.lock().await;
        // Serialize blacklist mutation against concurrent registrations so a
        // newly banned client cannot race past the pre-check and stay online.
        let _auth_gate = self.registration_authorization_gate.write().await;
        let mut next = self.blacklist.read().await.clone();
        let changed = !next
            .banned_clients
            .iter()
            .any(|banned| banned.trim() == target);
        if changed {
            next.banned_clients.push(target.to_string());
            self.persist_blacklist_state(&next).await?;
        }

        *self.blacklist.write().await = next.clone();
        self.disconnect_blacklisted_sessions(&next).await;
        Ok(changed)
    }

    /// 将客户端加入黑名单，并强制下线如果当前在线。
    ///
    /// 无持久化存储时保持原有内存语义；持久化失败会记录错误且不修改运行期状态。
    pub async fn ban_client(&self, client_id: String) {
        if let Err(error) = self.try_ban_client(client_id).await {
            tracing::error!("封禁客户端失败，运行期状态未修改: {error:#}");
        }
    }

    /// 从黑名单移除客户端，持久化成功后才更新运行期状态。
    pub async fn try_unban_client(&self, client_id: &str) -> Result<bool> {
        let target = client_id.trim();
        if target.is_empty() {
            return Ok(false);
        }

        let _guard = self.blacklist_write_lock.lock().await;
        let mut next = self.blacklist.read().await.clone();
        let original_len = next.banned_clients.len();
        next.banned_clients.retain(|item| item.trim() != target);
        if next.banned_clients.len() == original_len {
            return Ok(false);
        }

        self.persist_blacklist_state(&next).await?;
        *self.blacklist.write().await = next;
        Ok(true)
    }

    /// 从黑名单移除客户端。
    ///
    /// 无持久化存储时保持原有内存语义；持久化失败会记录错误且不修改运行期状态。
    pub async fn unban_client(&self, client_id: &str) -> bool {
        match self.try_unban_client(client_id).await {
            Ok(removed) => removed,
            Err(error) => {
                tracing::error!("解封客户端失败，运行期状态未修改: {error:#}");
                false
            }
        }
    }

    /// 获取当前生效的黑名单列表
    pub async fn get_blacklist(&self) -> Vec<String> {
        self.blacklist.read().await.banned_clients.clone()
    }

    /// 获取当前网络分配配置
    pub async fn current_network_allocation(&self) -> NetworkAllocation {
        self.ip_allocator.read().await.allocation().clone()
    }

    /// 热更新网络分配配置
    pub async fn update_network_allocation(&self, alloc: NetworkAllocation) -> Result<()> {
        self.ip_allocator.write().await.update_allocation(&alloc)
    }

    /// 持久化网络作用域地址分配后再热更新运行期分配器。
    ///
    /// 修改的是整个网络的地址池：先经持久化存储原子替换磁盘上的协调端配置，
    /// 再热更新运行期分配器。运行期拒绝新分配时把磁盘配置回滚为旧值，避免
    /// 协调端重启后启用被拒绝的地址池；未挂载持久化存储时拒绝更新，防止
    /// 改动只停留在内存、在进程重启后丢失。
    pub async fn update_network_allocation_persisted(
        &self,
        allocation: NetworkAllocation,
    ) -> Result<()> {
        let store = self
            .blacklist_store
            .read()
            .map_err(|_| anyhow!("持久黑名单存储锁已损坏"))?
            .clone()
            .ok_or_else(|| anyhow!("协调端尚未挂载持久化存储，拒绝更新网络地址分配"))?;
        let previous = self.current_network_allocation().await;
        let next_allocation = allocation.clone();
        let persist_store = store.clone();
        tokio::task::spawn_blocking(move || {
            persist_store.save_network_allocation(&next_allocation)
        })
        .await
        .context("等待网络地址分配持久化任务失败")??;
        if let Err(runtime_error) = self.update_network_allocation(allocation).await {
            let rollback_result =
                tokio::task::spawn_blocking(move || store.save_network_allocation(&previous)).await;
            return Err(match rollback_result {
                Ok(Ok(())) => {
                    anyhow!("运行期拒绝地址分配，持久化配置已回滚: {runtime_error:#}")
                }
                Ok(Err(rollback_error)) => anyhow!(
                    "运行期拒绝地址分配，且持久化配置回滚失败: {runtime_error:#}; 回滚错误: {rollback_error:#}"
                ),
                Err(join_error) => anyhow!(
                    "运行期拒绝地址分配，且持久化配置回滚任务失败: {runtime_error:#}; 回滚任务错误: {join_error:#}"
                ),
            });
        }
        Ok(())
    }

    pub async fn ipv4_prefix(&self) -> u8 {
        self.ip_allocator.read().await.ipv4_prefix()
    }

    pub async fn ipv6_prefix(&self) -> u8 {
        self.ip_allocator.read().await.ipv6_prefix()
    }

    /// 注册新客户端
    pub async fn register_client(
        &self,
        client_id: ClientId,
        public_key: Vec<u8>,
        observed_addr: SocketAddr,
        p2p_port: u16,
        nat_type: NatType,
        tx: mpsc::UnboundedSender<Message>,
    ) -> Result<VirtualIps> {
        self.register_client_with_candidates(
            client_id,
            public_key,
            observed_addr,
            p2p_port,
            nat_type,
            Vec::new(),
            None,
            tx,
        )
        .await
    }

    /// 注册新客户端并包含 ICE 候选端点列表
    #[allow(clippy::too_many_arguments)]
    pub async fn register_client_with_candidates(
        &self,
        client_id: ClientId,
        public_key: Vec<u8>,
        observed_addr: SocketAddr,
        p2p_port: u16,
        nat_type: NatType,
        candidate_endpoints: Vec<SocketAddr>,
        requested_ips: Option<VirtualIps>,
        tx: mpsc::UnboundedSender<Message>,
    ) -> Result<VirtualIps> {
        self.register_client_with_candidates_and_transport(
            client_id,
            public_key,
            observed_addr,
            p2p_port,
            nat_type,
            candidate_endpoints,
            requested_ips,
            tx,
            None,
            None,
        )
        .await
    }

    /// 注册新客户端并原子写入传输元数据（有界中继队列与本地/对端地址）
    #[allow(clippy::too_many_arguments)]
    pub async fn register_client_with_candidates_and_transport(
        &self,
        client_id: ClientId,
        public_key: Vec<u8>,
        observed_addr: SocketAddr,
        p2p_port: u16,
        nat_type: NatType,
        candidate_endpoints: Vec<SocketAddr>,
        requested_ips: Option<VirtualIps>,
        tx: mpsc::UnboundedSender<Message>,
        relay_tx: Option<mpsc::Sender<Message>>,
        local_addr: Option<SocketAddr>,
    ) -> Result<VirtualIps> {
        tracing::debug!("开始注册客户端: {}", client_id);

        // 与撤销/封禁共享同一进程内读写门。注册释放该门之前，撤销或封禁不能提交并清理
        // allowlist；撤销/封禁先获得写门时，注册会在首次持久目录/黑名单查询处失败。
        let _authorization_guard = self.registration_authorization_gate.read().await;
        self.ensure_registration_authorized(&client_id, &public_key)
            .await?;
        if self.is_blacklisted(&client_id, &public_key).await {
            bail!("客户端已在黑名单中，拒绝注册: {client_id}");
        }

        let canonical_peer =
            SocketAddr::new(observed_addr.ip().to_canonical(), observed_addr.port());
        let input = RegistrationInput {
            client_id,
            public_key,
            endpoint: SocketAddr::new(canonical_peer.ip(), p2p_port),
            candidate_endpoints,
            nat_type,
            requested_ips,
            tx,
            relay_tx,
            local_addr,
            peer_addr: Some(canonical_peer),
            now: Instant::now(),
            // Invitation/approval commands use p2p_port=0 because they do not
            // participate in the data plane. They must be able to authenticate
            // with the same node identity without replacing the live session.
            is_auxiliary_control: p2p_port == 0,
        };
        let result = self.register_or_refresh_session(input).await?;

        // 撤销或黑名单变更可能发生在首次准入检查与插入之间。插入后再次复核，
        // 保证不会留下已在线但未授权/被封禁的会话。
        if let Err(error) = self
            .ensure_registration_authorized(
                &result.peer_info.client_id,
                &result.peer_info.public_key,
            )
            .await
        {
            if !result.is_auxiliary_control {
                self.unregister_client(&result.peer_info.client_id).await;
            }
            return Err(error);
        }
        if self
            .is_blacklisted(&result.peer_info.client_id, &result.peer_info.public_key)
            .await
        {
            if !result.is_auxiliary_control {
                self.unregister_client(&result.peer_info.client_id).await;
            }
            bail!(
                "客户端已在黑名单中，拒绝注册: {}",
                result.peer_info.client_id
            );
        }

        if !result.is_auxiliary_control {
            self.set_client_certificate_authorization(
                &result.peer_info.client_id,
                &result.peer_info.public_key,
            );
            let node_id = NodeId::from_public_key(&result.peer_info.public_key);
            if let Ok(mut observations) = self.member_observations.write() {
                observations.remove(&node_id);
            }
        }

        if result.is_auxiliary_control {
            tracing::info!(
                "辅助控制连接注册成功: {} (复用虚拟IP: {})",
                result.peer_info.client_id,
                result.peer_info.virtual_ip
            );
        } else if result.is_reconnect {
            tracing::info!(
                "客户端重新注册成功: {} (虚拟IP: {}, 双栈: {:?}, 真实地址: {})",
                result.peer_info.client_id,
                result.peer_info.virtual_ip,
                result.peer_info.virtual_ips,
                result.peer_info.endpoints[0]
            );
        } else {
            tracing::info!(
                "客户端注册成功: {} (虚拟IP: {}, 双栈: {:?}, 真实地址: {})",
                result.peer_info.client_id,
                result.peer_info.virtual_ip,
                result.peer_info.virtual_ips,
                result.peer_info.endpoints[0]
            );
        }

        if !result.is_auxiliary_control {
            // 重复注册来自同一 client_id 的新信令连接（旧连接尚未被判定失效）。
            // 对端此时仍持有旧 Secure Session，而重连节点会重建自己的会话状态，
            // 两边 epoch 会失配并让握手永久停在重试上。先广播离线让各节点撤销旧
            // 会话，再广播上线重建新的会话。Auxiliary control connections
            // neither change presence nor leak a duplicate PeerOnline notification.
            if result.is_reconnect {
                tracing::debug!("重复注册：先广播节点离线通知...");
                if let Err(err) = self
                    .broadcast_peer_offline(result.peer_info.client_id.clone())
                    .await
                {
                    tracing::warn!("广播节点离线通知失败: {err:#}");
                }
            }
            tracing::debug!("准备广播节点信息通知...");
            if let Err(err) = self.broadcast_peer_online(result.peer_info.clone()).await {
                tracing::warn!("广播节点信息通知失败: {err:#}");
            }
            tracing::debug!("广播完成");
        }

        Ok(result.peer_info.virtual_ips)
    }

    async fn register_or_refresh_session(
        &self,
        input: RegistrationInput,
    ) -> Result<RegistrationResult> {
        let mut sessions = self.sessions.write().await;
        if let Some(session) = sessions.get_mut(&input.client_id) {
            if input.is_auxiliary_control {
                tracing::info!(
                    "客户端 {} 建立辅助控制连接，保留现有数据面会话",
                    input.client_id
                );
                return Ok(RegistrationResult {
                    peer_info: session.peer_info.clone(),
                    is_reconnect: true,
                    is_auxiliary_control: true,
                });
            }
            tracing::warn!("客户端 {} 重复注册，更新现有会话", input.client_id);
            refresh_session(session, input);
            return Ok(RegistrationResult {
                peer_info: session.peer_info.clone(),
                is_reconnect: true,
                is_auxiliary_control: false,
            });
        }

        drop(sessions);
        self.insert_new_session(input).await
    }

    async fn insert_new_session(&self, input: RegistrationInput) -> Result<RegistrationResult> {
        tracing::debug!("准备分配虚拟IP...");
        let remembered = self.leases.read().await.get(&input.client_id).cloned();
        let requested = input.requested_ips.clone().or(remembered);
        let virtual_ips = self
            .ip_allocator
            .write()
            .await
            .allocate_preferred(requested.as_ref())?;
        tracing::debug!("虚拟IP分配成功: {:?}", virtual_ips);

        let session = build_client_session(&input, virtual_ips.clone());
        let is_auxiliary_control = input.is_auxiliary_control;
        let mut sessions = self.sessions.write().await;
        match sessions.entry(input.client_id.clone()) {
            Entry::Vacant(entry) => {
                let peer_info = session.peer_info.clone();
                entry.insert(session);
                self.leases
                    .write()
                    .await
                    .insert(input.client_id.clone(), virtual_ips.clone());
                Ok(RegistrationResult {
                    peer_info,
                    is_reconnect: false,
                    is_auxiliary_control,
                })
            }
            Entry::Occupied(mut entry) => {
                self.ip_allocator.write().await.release(&virtual_ips);
                let existing = entry.get_mut();
                if is_auxiliary_control {
                    return Ok(RegistrationResult {
                        peer_info: existing.peer_info.clone(),
                        is_reconnect: true,
                        is_auxiliary_control: true,
                    });
                }
                refresh_session(existing, input);
                Ok(RegistrationResult {
                    peer_info: existing.peer_info.clone(),
                    is_reconnect: true,
                    is_auxiliary_control: false,
                })
            }
        }
    }

    async fn unregister_client_where<F>(
        &self,
        client_id: &ClientId,
        send_close: bool,
        predicate: F,
    ) -> bool
    where
        F: FnOnce(&ClientSession) -> bool,
    {
        tracing::debug!("获取 sessions write 锁以原子注销客户端: {}", client_id);
        let removed = {
            let mut sessions = self.sessions.write().await;
            let matches = sessions.get(client_id).is_some_and(predicate);
            if !matches {
                None
            } else if let Some(session) = sessions.remove(client_id) {
                if send_close {
                    let _ = session.tx.send(Message::Close(None));
                }
                // Revoke certificate allowlist, release virtual IPs, and notify
                // active QUIC relay sessions while still holding `sessions.write()`
                // so a concurrent fast reconnect cannot be clobbered after unlock.
                self.revoke_client_certificate_authorization(client_id);
                self.ip_allocator
                    .write()
                    .await
                    .release(&session.peer_info.virtual_ips);
                let _ = self.relay_disconnect_tx.send(client_id.clone());
                Some(session)
            } else {
                None
            }
        };

        let Some(session) = removed else {
            return false;
        };

        let is_auxiliary_only = session
            .peer_info
            .endpoints
            .first()
            .is_some_and(|ep| ep.port() == 0);
        let was_data_plane_member = !is_auxiliary_only && self.session_is_data_plane_member(&session);
        if was_data_plane_member {
            let node_id = NodeId::from_public_key(&session.peer_info.public_key);
            if let Ok(mut observations) = self.member_observations.write() {
                observations.insert(node_id, NetworkMemberPresence::disconnected(unix_time_ms()));
            }
        }

        tracing::info!("客户端已注销: {}", client_id);

        // Only broadcast offline if the peer has not already re-registered in
        // the meantime, so a stale disconnect never erases an active session.
        if was_data_plane_member && !self.sessions.read().await.contains_key(client_id) {
            if let Err(err) = self.broadcast_peer_offline(client_id.clone()).await {
                tracing::warn!("广播节点下线通知失败: {err:#}");
            }
        }

        true
    }

    /// 注销客户端
    pub async fn unregister_client(&self, client_id: &ClientId) {
        self.unregister_client_where(client_id, false, |_| true).await;
    }

    pub async fn unregister_client_if_sender_matches(
        &self,
        client_id: &ClientId,
        tx: &mpsc::UnboundedSender<Message>,
    ) {
        if !self
            .unregister_client_where(client_id, false, |session| session.tx.same_channel(tx))
            .await
        {
            tracing::debug!("跳过旧连接注销，客户端已有更新会话: {}", client_id);
        }
    }

    /// Immediately close every signalling session for a lifecycle target.
    /// This is intentionally not a persistent authorization revocation: the
    /// lifecycle ledger remains the source of truth, so an UndoRemove followed
    /// by a fresh approval can safely establish a new access epoch.
    pub(crate) async fn disconnect_node_sessions(&self, target: &NodeId) -> usize {
        self.disconnect_sessions_for_nodes(&BTreeSet::from([target.clone()]))
            .await
    }

    /// Close every live signalling session whose authenticated identity is in
    /// the supplied set. Recovery uses the approved roster snapshot so pending
    /// applicants and unrelated local sessions are not disconnected.
    pub(crate) async fn disconnect_sessions_for_nodes(&self, targets: &BTreeSet<NodeId>) -> usize {
        self.disconnect_sessions_for_nodes_except(targets, None)
            .await
            .disconnected
    }

    /// Disconnect every matching session except the connection currently
    /// serving a recovery request. The caller must close that preserved
    /// connection only after queueing its acknowledgement, otherwise the
    /// client observes success as a bare WebSocket close.
    pub(crate) async fn disconnect_sessions_for_nodes_except(
        &self,
        targets: &BTreeSet<NodeId>,
        preserved_client_id: Option<&str>,
    ) -> SessionDisconnectOutcome {
        let sessions: Vec<(ClientId, mpsc::UnboundedSender<Message>)> = {
            let sessions = self.sessions.read().await;
            sessions
                .values()
                .filter(|session| {
                    targets.contains(&NodeId::from_public_key(&session.peer_info.public_key))
                })
                .map(|session| (session.peer_info.client_id.clone(), session.tx.clone()))
                .collect()
        };

        let mut outcome = SessionDisconnectOutcome::default();
        for (client_id, tx) in sessions {
            if preserved_client_id == Some(&client_id) {
                outcome.preserved += 1;
                continue;
            }
            let _ = tx.send(Message::Close(None));
            self.unregister_client(&client_id).await;
            outcome.disconnected += 1;
        }
        outcome
    }

    /// Close one authenticated signalling connection. Unlike authorization
    /// revocation, this only ends the current access epoch; the node may
    /// register again and pass the normal authorization checks.
    pub(crate) async fn disconnect_client_session(&self, client_id: &str) -> bool {
        let tx = {
            let sessions = self.sessions.read().await;
            sessions.get(client_id).map(|session| session.tx.clone())
        };
        let Some(tx) = tx else {
            return false;
        };
        let _ = tx.send(Message::Close(None));
        self.unregister_client(&client_id.to_string()).await;
        true
    }

    /// 获取所有在线的对等节点
    pub async fn get_all_peers(&self) -> Vec<PeerInfo> {
        self.sessions
            .read()
            .await
            .values()
            .map(|s| s.peer_info.clone())
            .collect()
    }

    /// Sanitized fingerprints derived from currently live data-plane
    /// sessions. Pending, rejected, withdrawn and expired applicants may keep a
    /// signalling session for approval messages but must never enter this map.
    /// Public-key bytes never leave this method.
    pub(crate) async fn member_identity_fingerprints(&self) -> BTreeMap<NodeId, String> {
        let sessions = self.sessions.read().await;
        sessions
            .values()
            .filter(|session| self.session_is_data_plane_member(session))
            .map(|session| {
                (
                    NodeId::from_public_key(&session.peer_info.public_key),
                    Identity::public_key_fingerprint(&session.peer_info.public_key),
                )
            })
            .collect()
    }

    /// Presence observations for the member directory. A disconnect is only
    /// recorded for a session that belonged to the current authoritative
    /// roster; approvals alone never create a presence claim.
    pub(crate) fn record_member_display_name(
        &self,
        node_id: NodeId,
        display_name: Option<String>,
    ) {
        let sanitized = display_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty() && name.chars().count() <= 80 && !name.chars().any(char::is_control))
            .map(str::to_owned);
        if let Ok(mut names) = self.member_display_names.write() {
            match sanitized {
                Some(name) => {
                    names.insert(node_id, name);
                }
                None => {
                    names.remove(&node_id);
                }
            }
        }
    }

    pub(crate) fn member_display_names(&self) -> BTreeMap<NodeId, String> {
        self.member_display_names
            .read()
            .map(|names| {
                names
                    .iter()
                    .map(|(node, name)| (node.clone(), name.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn record_member_avatar(&self, node_id: NodeId, avatar: Option<String>) {
        let sanitized = avatar
            .as_deref()
            .map(str::trim)
            .filter(|val| {
                !val.is_empty()
                    && val.chars().count() <= 400_000
                    && !val.chars().any(char::is_control)
            })
            .map(str::to_owned);
        if let Ok(mut avatars) = self.member_avatars.write() {
            match sanitized {
                Some(val) => {
                    avatars.insert(node_id, val);
                }
                None => {
                    avatars.remove(&node_id);
                }
            }
        }
    }

    pub(crate) fn member_avatars(&self) -> BTreeMap<NodeId, String> {
        self.member_avatars
            .read()
            .map(|avatars| {
                avatars
                    .iter()
                    .map(|(node, avatar)| (node.clone(), avatar.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn record_member_active_capabilities(
        &self,
        network_id: fuckipv6_common::domain::NetworkId,
        node_id: NodeId,
        capabilities: Vec<fuckipv6_common::domain::CapabilityKind>,
    ) {
        let mut deduped: Vec<fuckipv6_common::domain::CapabilityKind> = capabilities
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        deduped.truncate(4);
        if let Ok(mut map) = self.member_active_capabilities.write() {
            map.insert((network_id, node_id), deduped);
        }
    }

    pub(crate) fn member_active_capabilities(
        &self,
        network_id: &fuckipv6_common::domain::NetworkId,
    ) -> BTreeMap<NodeId, Vec<fuckipv6_common::domain::CapabilityKind>> {
        self.member_active_capabilities
            .read()
            .map(|map| {
                map.iter()
                    .filter(|((net, _), _)| net == network_id)
                    .map(|((_, node), caps)| (node.clone(), caps.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) async fn member_presence(
        &self,
        now_unix_ms: u64,
    ) -> BTreeMap<NodeId, NetworkMemberPresence> {
        let mut observations: BTreeMap<NodeId, NetworkMemberPresence> = self
            .member_observations
            .read()
            .map(|observations| {
                observations
                    .iter()
                    .map(|(node, presence)| (node.clone(), presence.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let sessions = self.sessions.read().await;
        for session in sessions
            .values()
            .filter(|session| self.session_is_data_plane_member(session))
        {
            observations.insert(
                NodeId::from_public_key(&session.peer_info.public_key),
                NetworkMemberPresence::live(now_unix_ms),
            );
        }
        observations
    }

    pub async fn get_data_plane_peers(&self) -> Vec<PeerInfo> {
        self.sessions
            .read()
            .await
            .values()
            .filter(|session| self.session_is_data_plane_member(session))
            .map(|session| session.peer_info.clone())
            .collect()
    }

    pub async fn snapshot(&self) -> CoordinatorSnapshot {
        let sessions = self.sessions.read().await;
        let mut peers: Vec<_> = sessions
            .values()
            .map(|session| {
                let default_net = "default".to_string();
                PeerSnapshot {
                    client_id: session.peer_info.client_id.clone(),
                    virtual_ip: session.peer_info.virtual_ip,
                    virtual_ipv4: session.peer_info.virtual_ips.ipv4,
                    endpoints: session.peer_info.endpoints.clone(),
                    nat_type: session.peer_info.nat_type.description().to_string(),
                    connected_secs: session.connected_at.elapsed().as_secs(),
                    idle_secs: session.last_heartbeat.elapsed().as_secs(),
                    network_name: Some(default_net.clone()),
                    networks: vec![default_net],
                }
            })
            .collect();

        peers.sort_by_key(|peer| peer.virtual_ip);

        CoordinatorSnapshot {
            online_clients: peers.len(),
            peers,
            traffic: self.traffic.snapshot(),
        }
    }

    pub fn record_signaling_rx(&self, bytes: usize) {
        self.traffic.record_signaling_rx(bytes);
    }

    pub fn record_signaling_tx(&self, bytes: usize) {
        self.traffic.record_signaling_tx(bytes);
    }

    pub fn record_relay_forward(&self, payload_bytes: usize) {
        self.traffic.record_relay_forward(payload_bytes);
    }

    pub fn record_relay_connection(&self, source: IpAddr, destination: IpAddr, bytes: usize) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let key = if source <= destination {
            (source, destination)
        } else {
            (destination, source)
        };
        let mut connections = self
            .relay_connections
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !connections.contains_key(&key) && connections.len() >= 1024 {
            if let Some(oldest) = connections
                .iter()
                .min_by_key(|(_, connection)| connection.last_seen_unix_ms)
                .map(|(key, _)| *key)
            {
                connections.remove(&oldest);
            }
        }
        let connection = connections.entry(key).or_insert(RelayTrafficConnection {
            source_ip: source,
            destination_ip: destination,
            bytes: 0,
            last_seen_unix_ms: now,
        });
        connection.bytes = connection.bytes.saturating_add(bytes as u64);
        connection.last_seen_unix_ms = now;
    }

    pub fn relay_traffic_connections(&self) -> Vec<RelayTrafficConnection> {
        let connections = self
            .relay_connections
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut result: Vec<_> = connections.values().cloned().collect();
        result.sort_by_key(|connection| std::cmp::Reverse(connection.last_seen_unix_ms));
        result
    }

    pub fn record_relay_error(&self) {
        self.traffic.record_relay_error();
    }

    pub async fn set_session_transport_metadata(
        &self,
        client_id: &ClientId,
        control_tx: &mpsc::UnboundedSender<Message>,
        relay_tx: mpsc::Sender<Message>,
        local_addr: Option<SocketAddr>,
    ) {
        if let Some(session) = self.sessions.write().await.get_mut(client_id) {
            // Do not let an auxiliary control connection overwrite the live
            // data-plane session's relay queue or signaling socket address.
            if session.tx.same_channel(control_tx) {
                session.relay_tx = Some(relay_tx);
                session.local_addr = local_addr;
            }
        }
    }

    pub async fn set_session_local_addr(
        &self,
        client_id: &ClientId,
        local_addr: Option<SocketAddr>,
    ) {
        if let Some(session) = self.sessions.write().await.get_mut(client_id) {
            session.local_addr = local_addr;
        }
    }

    /// Push the latest QUIC relay endpoints to every online data-plane member,
    /// resolving unspecified bind addresses against each member's signaling
    /// socket address.
    pub async fn broadcast_relay_endpoints(
        &self,
        primary: Option<fuckipv6_common::RelayEndpoint>,
        additional: Vec<fuckipv6_common::RelayEndpoint>,
    ) {
        let sessions = self.sessions.read().await;
        for session in sessions.values() {
            if !self.session_is_data_plane_member(session) {
                continue;
            }
            let local_addr = session.local_addr;
            let peer_addr = session.peer_addr;
            let resolved_primary = primary.clone().and_then(|endpoint| {
                endpoint.for_signaling_connection_with_peer(local_addr, peer_addr)
            });
            let resolved_additional: Vec<_> = additional
                .iter()
                .cloned()
                .filter_map(|endpoint| {
                    endpoint.for_signaling_connection_with_peer(local_addr, peer_addr)
                })
                .collect();
            let msg = SignalingMessage::RelayEndpointsUpdated {
                relay_endpoint: resolved_primary,
                relay_endpoints: resolved_additional,
            };
            let Ok(data) = codec::encode(&msg) else {
                continue;
            };
            if fuckipv6_common::validate_signaling_message_len(data.len()).is_err() {
                continue;
            }
            let bytes = data.len();
            if session.tx.send(Message::Binary(data.into())).is_ok() {
                self.record_signaling_tx(bytes);
            }
        }
    }

    /// Push the latest QUIC relay endpoints to one newly approved or restored
    /// member if it currently holds an online signaling session.
    pub async fn send_relay_endpoints_to_node(
        &self,
        target_node_id: &NodeId,
        primary: Option<fuckipv6_common::RelayEndpoint>,
        additional: Vec<fuckipv6_common::RelayEndpoint>,
    ) {
        let sessions = self.sessions.read().await;
        for session in sessions.values() {
            if NodeId::from_public_key(&session.peer_info.public_key) != *target_node_id {
                continue;
            }
            if !self.session_is_data_plane_member(session) {
                continue;
            }
            let local_addr = session.local_addr;
            let peer_addr = session.peer_addr;
            let msg = SignalingMessage::RelayEndpointsUpdated {
                relay_endpoint: primary.clone().and_then(|endpoint| {
                    endpoint.for_signaling_connection_with_peer(local_addr, peer_addr)
                }),
                relay_endpoints: additional
                    .iter()
                    .cloned()
                    .filter_map(|endpoint| {
                        endpoint.for_signaling_connection_with_peer(local_addr, peer_addr)
                    })
                    .collect(),
            };
            let Ok(data) = codec::encode(&msg) else {
                continue;
            };
            if fuckipv6_common::validate_signaling_message_len(data.len()).is_err() {
                continue;
            }
            let bytes = data.len();
            if session.tx.send(Message::Binary(data.into())).is_ok() {
                self.record_signaling_tx(bytes);
            }
        }
    }

    /// 获取特定客户端的对等节点信息
    pub async fn get_peer_info(&self, client_id: &ClientId) -> Option<PeerInfo> {
        self.sessions
            .read()
            .await
            .get(client_id)
            .map(|s| s.peer_info.clone())
    }

    pub async fn record_heartbeat(&self, client_id: &ClientId) -> bool {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions.get_mut(client_id) else {
            return false;
        };

        session.last_heartbeat = Instant::now();
        true
    }

    pub async fn update_nat_type(&self, client_id: &ClientId, nat_type: NatType) -> bool {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions.get_mut(client_id) else {
            return false;
        };

        session.peer_info.nat_type = nat_type;
        true
    }

    pub async fn cleanup_stale_sessions(&self, timeout: Duration) -> Vec<ClientId> {
        let now = Instant::now();
        let candidates = {
            let sessions = self.sessions.read().await;
            sessions
                .iter()
                .filter(|(_, session)| now.duration_since(session.last_heartbeat) > timeout)
                .map(|(client_id, _)| client_id.clone())
                .collect::<Vec<_>>()
        };

        let mut removed = Vec::new();
        for client_id in candidates {
            if self
                .unregister_client_where(&client_id, true, |session| {
                    Instant::now().duration_since(session.last_heartbeat) > timeout
                })
                .await
            {
                tracing::warn!("客户端心跳超时，注销: {}", client_id);
                removed.push(client_id);
            }
        }

        removed
    }

    /// 向特定客户端发送消息
    pub async fn send_to_client(&self, client_id: &ClientId, msg: SignalingMessage) -> Result<()> {
        if let Some(session) = self.sessions.read().await.get(client_id) {
            let data = codec::encode(&msg).context("序列化定向信令消息失败")?;
            fuckipv6_common::validate_signaling_message_len(data.len())
                .context("定向信令消息超过大小上限")?;
            let bytes = data.len();
            session
                .tx
                .send(Message::Binary(data.into()))
                .with_context(|| format!("发送信令消息到客户端失败: {client_id}"))?;
            self.record_signaling_tx(bytes);
        }
        Ok(())
    }

    /// 向指定虚拟 IP 的数据面成员发送消息 (支持 IPv4 / IPv6)
    pub async fn send_to_virtual_ip(
        &self,
        virtual_ip: IpAddr,
        msg: SignalingMessage,
    ) -> Result<()> {
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.values().find(|session| {
            session.peer_info.matches_ip(virtual_ip) && self.session_is_data_plane_member(session)
        }) {
            let data = codec::encode(&msg).context("序列化虚拟 IP 信令消息失败")?;
            fuckipv6_common::validate_signaling_message_len(data.len())
                .context("虚拟 IP 信令消息超过大小上限")?;
            let bytes = data.len();
            session
                .tx
                .send(Message::Binary(data.into()))
                .with_context(|| format!("发送信令消息到虚拟 IP 失败: {virtual_ip}"))?;
            self.record_signaling_tx(bytes);
        } else {
            anyhow::bail!("目标虚拟 IP 不在线: {}", virtual_ip);
        }

        Ok(())
    }

    /// Bounded data-plane relay delivery over signaling. Checks destination
    /// identity, revocation, blacklist and membership, and uses the per-session
    /// bounded `relay_tx` queue so heavy fallback traffic cannot OOM the
    /// coordinator or starve signaling heartbeats.
    pub async fn try_send_relay_to_virtual_ip(
        &self,
        src_client_id: &str,
        virtual_ip: IpAddr,
        msg: SignalingMessage,
    ) -> Result<SignalingRelayForwardOutcome> {
        let target = {
            let sessions = self.sessions.read().await;
            sessions
                .values()
                .find(|session| session.peer_info.matches_ip(virtual_ip))
                .map(|session| {
                    (
                        session.peer_info.client_id.clone(),
                        session.peer_info.public_key.clone(),
                        session.relay_tx.clone(),
                        session.tx.clone(),
                    )
                })
        };
        let Some((dst_client_id, dst_public_key, relay_tx, control_tx)) = target else {
            return Ok(SignalingRelayForwardOutcome::DestinationNotFound);
        };
        if dst_client_id == src_client_id {
            return Ok(SignalingRelayForwardOutcome::DestinationSelf);
        }
        if !self.is_data_plane_member(&dst_public_key)?
            || self.is_blacklisted(&dst_client_id, &dst_public_key).await
            || self
                .is_registration_revoked_if_configured(&dst_client_id, &dst_public_key)
                .await?
        {
            return Ok(SignalingRelayForwardOutcome::DestinationForbidden);
        }

        let data = codec::encode(&msg).context("序列化虚拟 IP 中继信令消息失败")?;
        fuckipv6_common::validate_signaling_message_len(data.len())
            .context("虚拟 IP 中继信令消息超过大小上限")?;
        let bytes = data.len();
        let frame = Message::Binary(data.into());
        if let Some(relay_tx) = relay_tx {
            match relay_tx.try_send(frame) {
                Ok(()) => {
                    self.record_signaling_tx(bytes);
                    Ok(SignalingRelayForwardOutcome::Forwarded)
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    Ok(SignalingRelayForwardOutcome::QueueFull)
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    Ok(SignalingRelayForwardOutcome::DestinationNotFound)
                }
            }
        } else if control_tx.send(frame).is_ok() {
            self.record_signaling_tx(bytes);
            Ok(SignalingRelayForwardOutcome::Forwarded)
        } else {
            Ok(SignalingRelayForwardOutcome::DestinationNotFound)
        }
    }

    /// 向指定 NodeId 的在线会话发送信令消息
    pub async fn send_to_node_id(&self, target_node_id: &NodeId, msg: SignalingMessage) -> Result<bool> {
        let sessions = self.sessions.read().await;
        let Some(session) = sessions.values().find(|session| {
            NodeId::from_public_key(&session.peer_info.public_key) == *target_node_id
        }) else {
            return Ok(false);
        };
        let data = codec::encode(&msg).context("序列化目标节点信令消息失败")?;
        fuckipv6_common::validate_signaling_message_len(data.len())
            .context("目标节点信令消息超过大小上限")?;
        let bytes = data.len();
        session
            .tx
            .send(Message::Binary(data.into()))
            .with_context(|| format!("发送信令消息到节点失败: {target_node_id}"))?;
        self.record_signaling_tx(bytes);
        Ok(true)
    }

    /// 广播消息给除了指定客户端外的所有客户端
    pub async fn broadcast_except(&self, exclude: &ClientId, msg: SignalingMessage) -> Result<()> {
        tracing::debug!("broadcast_except: 获取 sessions read 锁...");
        let sessions = self.sessions.read().await;
        tracing::debug!(
            "broadcast_except: 已获取 read 锁，会话数: {}",
            sessions.len()
        );

        let data = codec::encode(&msg).context("序列化广播信令消息失败")?;
        fuckipv6_common::validate_signaling_message_len(data.len())
            .context("广播信令消息超过大小上限")?;
        let bytes = data.len() as u64;
        let mut sent = 0u64;

        for (id, session) in sessions.iter() {
            if id != exclude
                && self.session_is_data_plane_member(session)
                && session
                    .tx
                    .send(Message::Binary(data.clone().into()))
                    .is_ok()
            {
                sent += 1;
            }
        }

        if sent > 0 {
            self.traffic.record_signaling_tx_many(sent, bytes);
        }

        tracing::debug!("broadcast_except: 准备释放 read 锁");
        Ok(())
    } // read 锁在这里自动释放

    /// 广播节点上线消息。Pending applicants are deliberately omitted from
    /// member topology until an approval changes the authoritative roster.
    async fn broadcast_peer_online(&self, peer: PeerInfo) -> Result<()> {
        if !self.is_data_plane_member(&peer.public_key)? {
            return Ok(());
        }
        let excluded_id = peer.client_id.clone();
        let msg = SignalingMessage::PeerOnline { peer };
        self.broadcast_except(&excluded_id, msg).await
    }

    /// 广播节点下线消息
    async fn broadcast_peer_offline(&self, client_id: ClientId) -> Result<()> {
        let msg = SignalingMessage::PeerOffline {
            client_id: client_id.clone(),
        };
        self.broadcast_except(&client_id, msg).await
    }
}

struct Ipv4SubnetAllocator {
    base: Ipv4Addr,
    prefix_len: u8,
    next_offset: u32,
    allocated: HashMap<Ipv4Addr, bool>,
}

impl Ipv4SubnetAllocator {
    fn new(pool: &str) -> Result<Self> {
        let (ip_str, prefix_str) = pool
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("Invalid IPv4 pool format: {}", pool))?;
        let base: Ipv4Addr = ip_str
            .parse()
            .with_context(|| format!("Invalid IPv4 pool base address: {}", ip_str))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .with_context(|| format!("Invalid IPv4 pool prefix length: {}", prefix_str))?;

        if prefix_len > 30 {
            anyhow::bail!(
                "IPv4 prefix length must be <= 30 for host allocation, got {}",
                prefix_len
            );
        }

        Ok(Self {
            base,
            prefix_len,
            next_offset: 1,
            allocated: HashMap::new(),
        })
    }

    fn max_hosts(&self) -> u32 {
        let host_bits = 32u8.saturating_sub(self.prefix_len);
        if host_bits <= 1 {
            return 0;
        }
        ((1u64 << host_bits) - 2) as u32
    }

    fn network_mask(&self) -> u32 {
        if self.prefix_len == 0 {
            0
        } else {
            !((1u32 << (32 - self.prefix_len)) - 1)
        }
    }

    fn offset_to_ip(&self, offset: u32) -> Ipv4Addr {
        let net_base = u32::from(self.base) & self.network_mask();
        Ipv4Addr::from(net_base | offset)
    }

    fn reserve(&mut self, ip: Ipv4Addr) -> bool {
        let mask = self.network_mask();
        let net_base = u32::from(self.base) & mask;
        let offset = u32::from(ip) & !mask;
        if u32::from(ip) & mask != net_base || !(1..=self.max_hosts()).contains(&offset) {
            return false;
        }

        match self.allocated.entry(ip) {
            Entry::Vacant(entry) => {
                entry.insert(true);
                true
            }
            Entry::Occupied(_) => false,
        }
    }

    fn is_usable_lease(&self, ip: Ipv4Addr) -> bool {
        let mask = self.network_mask();
        let net_base = u32::from(self.base) & mask;
        let offset = u32::from(ip) & !mask;
        u32::from(ip) & mask == net_base && (1..=self.max_hosts()).contains(&offset)
    }

    fn allocate(&mut self) -> Result<Ipv4Addr> {
        let max_hosts = self.max_hosts();
        if max_hosts == 0 {
            anyhow::bail!("IPv4 pool has no usable host addresses");
        }

        let start_offset = self.next_offset;
        loop {
            let ip = self.offset_to_ip(self.next_offset);
            self.next_offset = if self.next_offset >= max_hosts {
                1
            } else {
                self.next_offset + 1
            };

            if let Entry::Vacant(entry) = self.allocated.entry(ip) {
                entry.insert(true);
                return Ok(ip);
            }

            if self.next_offset == start_offset {
                anyhow::bail!("IPv4 pool exhausted");
            }
        }
    }

    fn release(&mut self, ip: Ipv4Addr) {
        self.allocated.remove(&ip);
    }
}

struct Ipv6SubnetAllocator {
    base: Ipv6Addr,
    prefix_len: u8,
    next_offset: u32,
    allocated: HashMap<Ipv6Addr, bool>,
}

impl Ipv6SubnetAllocator {
    fn new(pool: &str) -> Result<Self> {
        let (ip_str, prefix_str) = pool
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("Invalid IPv6 pool format: {}", pool))?;
        let base: Ipv6Addr = ip_str
            .parse()
            .with_context(|| format!("Invalid IPv6 pool base address: {}", ip_str))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .with_context(|| format!("Invalid IPv6 pool prefix length: {}", prefix_str))?;

        if prefix_len > 127 {
            anyhow::bail!("IPv6 prefix length must be <= 127, got {}", prefix_len);
        }

        Ok(Self {
            base,
            prefix_len,
            next_offset: 1,
            allocated: HashMap::new(),
        })
    }

    fn max_offsets(&self) -> u32 {
        let host_bits = 128u8.saturating_sub(self.prefix_len);
        if host_bits == 0 {
            0
        } else if host_bits >= 32 {
            u32::MAX
        } else {
            (1u32 << host_bits) - 1
        }
    }

    fn network_mask(&self) -> u128 {
        if self.prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - self.prefix_len)
        }
    }

    fn offset_to_ip(&self, offset: u32) -> Ipv6Addr {
        Ipv6Addr::from((u128::from(self.base) & self.network_mask()) | u128::from(offset))
    }

    fn reserve(&mut self, ip: Ipv6Addr) -> bool {
        let mask = self.network_mask();
        let net_base = u128::from(self.base) & mask;
        let offset = u128::from(ip) & !mask;
        if u128::from(ip) & mask != net_base
            || offset == 0
            || offset > u128::from(self.max_offsets())
        {
            return false;
        }

        match self.allocated.entry(ip) {
            Entry::Vacant(entry) => {
                entry.insert(true);
                true
            }
            Entry::Occupied(_) => false,
        }
    }

    fn is_usable_lease(&self, ip: Ipv6Addr) -> bool {
        let mask = self.network_mask();
        let net_base = u128::from(self.base) & mask;
        let offset = u128::from(ip) & !mask;
        u128::from(ip) & mask == net_base
            && offset != 0
            && offset <= u128::from(self.max_offsets())
    }

    fn allocate(&mut self) -> Result<Ipv6Addr> {
        let max_offsets = self.max_offsets();
        if max_offsets == 0 {
            anyhow::bail!("IPv6 pool has no usable host addresses");
        }

        let start_offset = self.next_offset;
        loop {
            let ip = self.offset_to_ip(self.next_offset);
            self.next_offset = if self.next_offset >= max_offsets {
                1
            } else {
                self.next_offset + 1
            };

            if let Entry::Vacant(entry) = self.allocated.entry(ip) {
                entry.insert(true);
                return Ok(ip);
            }

            if self.next_offset == start_offset {
                anyhow::bail!("IPv6 pool exhausted");
            }
        }
    }

    fn release(&mut self, ip: Ipv6Addr) {
        self.allocated.remove(&ip);
    }
}

/// 双栈 IP 地址分配器
pub struct IpAllocator {
    allocation: NetworkAllocation,
    v4_allocator: Option<Ipv4SubnetAllocator>,
    v6_allocator: Option<Ipv6SubnetAllocator>,
}

impl IpAllocator {
    pub fn new(pool: &str) -> Result<Self> {
        let alloc = NetworkAllocation {
            mode: NetworkMode::DualStack,
            ipv4_pool: "10.8.0.0/24".to_string(),
            ipv6_pool: pool.to_string(),
            ip_pool: Some(pool.to_string()),
        };
        Self::new_with_allocation(&alloc)
    }

    pub fn new_with_allocation(alloc: &NetworkAllocation) -> Result<Self> {
        let v4_allocator = if alloc.mode.is_ipv4_enabled() {
            Some(Ipv4SubnetAllocator::new(&alloc.ipv4_pool)?)
        } else {
            None
        };

        let v6_allocator = if alloc.mode.is_ipv6_enabled() {
            Some(Ipv6SubnetAllocator::new(alloc.effective_ipv6_pool())?)
        } else {
            None
        };

        Ok(Self {
            allocation: alloc.clone(),
            v4_allocator,
            v6_allocator,
        })
    }

    pub fn update_allocation(&mut self, new_alloc: &NetworkAllocation) -> Result<()> {
        let mut v4_allocator = if new_alloc.mode.is_ipv4_enabled() {
            Some(Ipv4SubnetAllocator::new(&new_alloc.ipv4_pool)?)
        } else {
            None
        };

        let mut v6_allocator = if new_alloc.mode.is_ipv6_enabled() {
            Some(Ipv6SubnetAllocator::new(new_alloc.effective_ipv6_pool())?)
        } else {
            None
        };

        // A network allocation controls the identity lease of every online
        // session. Keep live leases working across a pool or mode change:
        // reserve every old address that is still a usable host address in
        // the replacement pool so new clients never receive an already-used
        // address. Old addresses outside the new pool are disjoint from every
        // address the replacement allocator can issue; those sessions keep
        // their current lease until they reconnect and receive a new one.
        if let Some(previous) = &self.v4_allocator {
            if let Some(next) = v4_allocator.as_mut() {
                for ip in previous.allocated.keys().copied() {
                    if next.is_usable_lease(ip) && !next.reserve(ip) {
                        anyhow::bail!("已有会话正在使用 IPv4 地址 {ip}，无法在新地址池中保留该地址");
                    }
                }
            }
        }
        if let Some(previous) = &self.v6_allocator {
            if let Some(next) = v6_allocator.as_mut() {
                for ip in previous.allocated.keys().copied() {
                    if next.is_usable_lease(ip) && !next.reserve(ip) {
                        anyhow::bail!("已有会话正在使用 IPv6 地址 {ip}，无法在新地址池中保留该地址");
                    }
                }
            }
        }

        self.allocation = new_alloc.clone();
        self.v4_allocator = v4_allocator;
        self.v6_allocator = v6_allocator;
        Ok(())
    }

    pub fn allocate(&mut self) -> Result<VirtualIps> {
        self.allocate_preferred(None)
    }

    /// Restore available lease addresses, then allocate any missing families.
    pub fn allocate_preferred(&mut self, requested: Option<&VirtualIps>) -> Result<VirtualIps> {
        let mut ipv4 = self.v4_allocator.as_mut().and_then(|allocator| {
            requested
                .and_then(|ips| ips.ipv4)
                .filter(|ip| allocator.reserve(*ip))
        });
        let mut ipv6 = self.v6_allocator.as_mut().and_then(|allocator| {
            requested
                .and_then(|ips| ips.ipv6)
                .filter(|ip| allocator.reserve(*ip))
        });

        // Prefer the same host number on both families without moving an existing lease.
        if let (Some(v4), Some(v6)) = (&mut self.v4_allocator, &mut self.v6_allocator) {
            match (ipv4, ipv6) {
                (Some(ip), None) => {
                    let offset = u32::from(ip) & !v4.network_mask();
                    if offset <= v6.max_offsets() {
                        let candidate = v6.offset_to_ip(offset);
                        ipv6 = v6.reserve(candidate).then_some(candidate);
                    }
                }
                (None, Some(ip)) => {
                    let offset = u128::from(ip) & !v6.network_mask();
                    if offset <= u128::from(v4.max_hosts()) {
                        let candidate = v4.offset_to_ip(offset as u32);
                        ipv4 = v4.reserve(candidate).then_some(candidate);
                    }
                }
                (None, None) => {
                    let last = v4.max_hosts().min(v6.max_offsets());
                    let start = v4.next_offset.min(last);
                    for offset in (start..=last).chain(1..start) {
                        let (candidate_v4, candidate_v6) =
                            (v4.offset_to_ip(offset), v6.offset_to_ip(offset));
                        if !v4.allocated.contains_key(&candidate_v4)
                            && !v6.allocated.contains_key(&candidate_v6)
                        {
                            v4.reserve(candidate_v4);
                            v6.reserve(candidate_v6);
                            v4.next_offset = if offset == last { 1 } else { offset + 1 };
                            return Ok(VirtualIps::dual_stack(candidate_v4, candidate_v6));
                        }
                    }
                }
                (Some(_), Some(_)) => {}
            }
        }

        if let (Some(allocator), None) = (&mut self.v4_allocator, ipv4) {
            match allocator.allocate() {
                Ok(ip) => ipv4 = Some(ip),
                Err(error) => {
                    self.release(&VirtualIps::new(ipv4, ipv6));
                    return Err(error);
                }
            }
        }
        if let (Some(allocator), None) = (&mut self.v6_allocator, ipv6) {
            match allocator.allocate() {
                Ok(ip) => ipv6 = Some(ip),
                Err(error) => {
                    self.release(&VirtualIps::new(ipv4, ipv6));
                    return Err(error);
                }
            }
        }

        if ipv4.is_none() && ipv6.is_none() {
            anyhow::bail!("未启用任何 IP 分配模式");
        }

        Ok(VirtualIps::new(ipv4, ipv6))
    }

    pub fn release(&mut self, ips: &VirtualIps) {
        if let (Some(v4), Some(ip)) = (&mut self.v4_allocator, ips.ipv4) {
            v4.release(ip);
        }
        if let (Some(v6), Some(ip)) = (&mut self.v6_allocator, ips.ipv6) {
            v6.release(ip);
        }
    }

    pub fn ipv4_prefix(&self) -> u8 {
        self.v4_allocator
            .as_ref()
            .map(|v4| v4.prefix_len)
            .unwrap_or(24)
    }

    pub fn ipv6_prefix(&self) -> u8 {
        self.v6_allocator
            .as_ref()
            .map(|v6| v6.prefix_len)
            .unwrap_or(64)
    }

    pub fn allocation(&self) -> &NetworkAllocation {
        &self.allocation
    }
}

/// 生成仅供离线解撤销内部使用的 32 字节探针。
///
/// 底层解撤销接口会同时匹配节点 ID 和公钥指纹。由于撤销记录只保存指纹，
/// 离线节点无法恢复原始公钥；该探针必须避开目录内所有已有指纹，确保本次操作
/// 只能通过精确的节点 ID 删除目标记录。
#[allow(dead_code)]
fn non_colliding_lift_probe(
    records: &[fuckipv6_common::NetworkAuthorizationRevocation],
) -> [u8; 32] {
    let mut probe = [0_u8; 32];
    for counter in 0_u64..=u64::MAX {
        probe[..8].copy_from_slice(&counter.to_be_bytes());
        let fingerprint = fuckipv6_common::Identity::public_key_fingerprint(&probe);
        if records
            .iter()
            .all(|record| record.public_key_fingerprint != fingerprint)
        {
            return probe;
        }
    }
    unreachable!("64-bit probe space cannot be exhausted by the revocation directory")
}
