use anyhow::{bail, Context, Result};
use fuckipv6_common::domain::{FileShareId, NetworkId, NodeId};
use fuckipv6_common::{recent_error_log_lines, PeerInfo};
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock as StdRwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, RwLock};
use tokio::task::JoinHandle;
use tokio::time::Duration;

use crate::node::{
    NodeCommandBus, NodeCommandContext, NodeCommandRequest, NodeCommandResult, NodeProblem,
    RuntimeControlError,
};
use crate::p2p::connection::{P2pEngine, PeerProbeOutcome};
use crate::stats::StatsCollector;

pub use crate::file_share::{
    FileDirectoryEntry, FileDirectoryListing, FileOperationRequest, FileOperationResult,
    FileTransferDirection, FileTransferHandle, FileTransferStatus, ListFileDirectoryRequest,
    StartFileTransferRequest, DEFAULT_FILE_DIRECTORY_LIST_LIMIT, DEFAULT_FILE_TRANSFER_CHUNK_SIZE,
};

pub const DEFAULT_IPC_ADDR: &str = "127.0.0.1:6668";
pub const ENV_IPC_ADDR: &str = "FUCKIPV6_IPC_ADDR";
pub const ENV_IPC_ALLOW_REMOTE: &str = "FUCKIPV6_IPC_ALLOW_REMOTE";

#[derive(Debug, Serialize, Deserialize)]
pub enum IpcRequest {
    Status,
    Peers,
    Logs {
        lines: usize,
    },
    StopNetwork {
        name: Option<String>,
    },
    ProbePeer {
        target: String,
        timeout_ms: u64,
    },
    UpdateRouting {
        mode: String,
        exit_node: Option<String>,
        is_exit_node: bool,
    },
    Disconnect,
    NodeCommand(Box<NodeCommandRequest>),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    Status(StatusSnapshot),
    Peers(Vec<PeerSnapshot>),
    Logs(Vec<String>),
    MultiStatus(Vec<NetworkSessionSnapshot>),
    PeerProbe(PeerProbeOutcome),
    RoutingUpdated(RoutingUpdateResult),
    NodeCommand(NodeCommandResult),
    Success { message: String },
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingUpdateResult {
    pub mode: String,
    pub exit_node: Option<String>,
    pub is_exit_node: bool,
}

/// Explicit local Exit data-plane stage reported by one network runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalExitRuntimeStage {
    Disabled,
    Enabled,
    Draining,
    Cleaning,
    Failed,
}

/// Runtime observation returned by one network's local Exit control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalExitRuntimeStatus {
    pub owner_exit_enabled: bool,
    pub network_allowed: bool,
    pub effective: bool,
    pub healthy: bool,
    pub stage: LocalExitRuntimeStage,
    pub problem: Option<NodeProblem>,
    pub active_clients: u32,
    pub total_clients: u64,
}

/// Commands delivered from the local control interface to the live runtime.
pub(crate) enum RuntimeCommand {
    ProbePeer {
        target: String,
        timeout_ms: u64,
        reply: oneshot::Sender<Result<PeerProbeOutcome, String>>,
    },
    UpdateRouting {
        mode: String,
        exit_node: Option<String>,
        is_exit_node: bool,
        reply: oneshot::Sender<Result<RoutingUpdateResult, String>>,
    },
    StartFileTransfer {
        request: Box<StartFileTransferRequest>,
        reply: oneshot::Sender<Result<FileTransferHandle, String>>,
    },
    ListFileDirectory {
        request: Box<ListFileDirectoryRequest>,
        reply: oneshot::Sender<Result<FileDirectoryListing, String>>,
    },
    FileOperation {
        request: Box<FileOperationRequest>,
        reply: oneshot::Sender<Result<FileOperationResult, String>>,
    },
    ListFileTransfers {
        reply: oneshot::Sender<Result<Vec<FileTransferStatus>, String>>,
    },
    CancelFileTransfer {
        transfer_id: String,
        operation_id: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    PauseFileTransfer {
        transfer_id: String,
        operation_id: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    ResumeFileTransfer {
        transfer_id: String,
        operation_id: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    SetLocalExitCapability {
        enabled: bool,
        reply: oneshot::Sender<Result<LocalExitRuntimeStatus, RuntimeControlError>>,
    },
    LocalExitStatus {
        reply: oneshot::Sender<Result<LocalExitRuntimeStatus, RuntimeControlError>>,
    },
    ApplyTrafficPolicy {
        policy: Box<fuckipv6_common::domain::TrafficPolicy>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    VerifyTrafficPolicy {
        expected_revision: u64,
        expected_content_hash: fuckipv6_common::domain::ContentHash,
        reply: oneshot::Sender<Result<bool, String>>,
    },
    TrafficPolicyObservation {
        reply: oneshot::Sender<fuckipv6_common::domain::TrafficRoutingObservation>,
    },
    Disconnect {
        reply: oneshot::Sender<Result<(), String>>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSessionSnapshot {
    pub network_name: String,
    pub tun_name: String,
    pub assigned_ip: Ipv6Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_ipv4: Option<Ipv4Addr>,
    pub p2p_listen_addr: SocketAddr,
    pub uptime_secs: u64,
    pub peers: Vec<PeerSnapshot>,
    pub global: GlobalStatsSnapshot,
    pub dataplane: DataplaneMetricsSnapshot,
    #[serde(default)]
    pub connections: Vec<crate::stats::TrafficConnection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub assigned_ip: Ipv6Addr,
    pub p2p_listen_addr: SocketAddr,
    pub uptime_secs: u64,
    pub global: GlobalStatsSnapshot,
    pub peers: Vec<PeerSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<NetworkSessionSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataplane: Option<DataplaneMetricsSnapshot>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataplaneMetricsSnapshot {
    pub udp: UdpDataplaneMetricsSnapshot,
    pub buffer_pool: BufferPoolMetricsSnapshot,
    pub inbound_queue: InboundQueueSnapshot,
    pub crypto: CryptoBatchSnapshot,
    pub secure_lock: SecureLockSnapshot,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureLockSnapshot {
    pub peers: u64,
    pub acquisitions: u64,
    pub contended_acquisitions: u64,
    pub wait_ns_total: u64,
    pub wait_ns_max: u64,
    pub wait_ns_avg: u64,
    pub hold_ns_total: u64,
    pub hold_ns_max: u64,
    pub hold_ns_avg: u64,
    #[serde(default)]
    pub operations: SecureLockOperationsSnapshot,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureLockOperationsSnapshot {
    pub outbound: SecureLockOperationSnapshot,
    pub inbound: SecureLockOperationSnapshot,
    pub control: SecureLockOperationSnapshot,
    pub lifecycle: SecureLockOperationSnapshot,
    pub diagnostics: SecureLockOperationSnapshot,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureLockOperationSnapshot {
    pub acquisitions: u64,
    pub contended_acquisitions: u64,
    pub wait_ns_total: u64,
    pub wait_ns_max: u64,
    pub hold_ns_total: u64,
    pub hold_ns_max: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpDataplaneMetricsSnapshot {
    pub recv_syscalls: u64,
    pub send_syscalls: u64,
    pub recv_datagrams: u64,
    pub send_datagrams: u64,
    pub recv_batches: u64,
    pub send_batches: u64,
    pub max_recv_batch: u64,
    pub max_send_batch: u64,
    pub fallback_packets: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BufferPoolMetricsSnapshot {
    pub hits: u64,
    pub allocations: u64,
    pub returns: u64,
    pub full_returns: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundQueueSnapshot {
    pub capacity: u64,
    #[serde(default)]
    pub max_bytes: u64,
    pub depth: u64,
    pub max_depth: u64,
    #[serde(default)]
    pub depth_bytes: u64,
    #[serde(default)]
    pub max_depth_bytes: u64,
    pub enqueued: u64,
    #[serde(default)]
    pub enqueued_bytes: u64,
    pub dequeued: u64,
    #[serde(default)]
    pub dequeued_bytes: u64,
    pub dropped_full: u64,
    #[serde(default)]
    pub dropped_byte_full: u64,
    pub rejected_closed: u64,
    pub control_frames_bypassed: u64,
    pub consumer_waits: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoBatchSnapshot {
    pub worker_threads: u64,
    pub max_in_flight_jobs: u64,
    pub parallel_jobs: u64,
    pub parallel_packets: u64,
    pub serial_jobs: u64,
    pub overloaded_jobs: u64,
    pub failed_worker_initializations: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalStatsSnapshot {
    pub tun_rx_packets: u64,
    pub tun_rx_bytes: u64,
    pub tun_tx_packets: u64,
    pub tun_tx_bytes: u64,
    pub p2p_rx_packets: u64,
    pub p2p_rx_bytes: u64,
    pub p2p_tx_packets: u64,
    pub p2p_tx_bytes: u64,
    pub tun_read_errors: u64,
    /// Packets rejected by the host writer or by its queue.
    pub tun_write_errors: u64,
    /// Of `tun_write_errors`, packets rejected before I/O.
    #[serde(default)]
    pub tun_write_queue_drops: u64,
    pub p2p_send_errors: u64,
    pub p2p_recv_errors: u64,
    #[serde(default)]
    pub outbound_queue_full: u64,
    #[serde(default)]
    pub relay_attempts: u64,
    pub signaling_messages_sent: u64,
    pub signaling_messages_received: u64,
    pub signaling_reconnects: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSnapshot {
    pub client_id: String,
    pub virtual_ip: Ipv6Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ipv4: Option<Ipv4Addr>,
    pub endpoints: Vec<SocketAddr>,
    pub nat_type: String,
    pub p2p_active: bool,
    pub p2p_healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_endpoint: Option<SocketAddr>,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub rtt_us: Option<u64>,
    pub loss_rate: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_variation_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tx_path: Option<crate::stats::PeerTrafficPath>,
    pub bandwidth_bps: u64,
    pub health_probes_sent: u64,
    pub health_probes_acked: u64,
    pub health_window_probes: usize,
    pub health_window_lost: usize,
    pub probe_success_rate: f32,
    pub idle_secs: Option<u64>,
    pub last_p2p_success_secs: Option<u64>,
    pub remote_rtt_us: Option<u64>,
    pub remote_loss_rate: Option<f32>,
    pub remote_bandwidth_bps: Option<u64>,
    pub remote_quality_age_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_name: Option<String>,
}

#[derive(Clone)]
pub struct NetworkSessionHandle {
    pub network_name: String,
    pub(crate) network_id: Option<String>,
    pub tun_name: String,
    pub assigned_ip: Ipv6Addr,
    pub assigned_ipv4: Option<Ipv4Addr>,
    pub p2p: P2pEngine,
    pub stats: StatsCollector,
    pub(crate) control_tx: Option<mpsc::UnboundedSender<RuntimeCommand>>,
}

#[derive(Clone, Default)]
pub struct MultiNetworkRegistry {
    sessions: Arc<RwLock<HashMap<String, NetworkSessionHandle>>>,
    stop_tx: Arc<StdRwLock<Option<mpsc::UnboundedSender<Option<String>>>>>,
    control_tx: Arc<StdRwLock<Option<mpsc::UnboundedSender<RuntimeCommand>>>>,
}

impl MultiNetworkRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn new_with_session(session: NetworkSessionHandle) -> Self {
        let mut map = HashMap::new();
        map.insert(session.network_name.clone(), session);
        Self {
            sessions: Arc::new(RwLock::new(map)),
            stop_tx: Arc::new(StdRwLock::new(None)),
            control_tx: Arc::new(StdRwLock::new(None)),
        }
    }

    pub(crate) fn set_control_sender(&self, tx: mpsc::UnboundedSender<RuntimeCommand>) {
        *self
            .control_tx
            .write()
            .expect("IPC control sender lock poisoned") = Some(tx);
    }

    pub(crate) fn send_control(&self, command: RuntimeCommand) -> bool {
        if let Some(tx) = self
            .control_tx
            .read()
            .expect("IPC control sender lock poisoned")
            .as_ref()
        {
            tx.send(command).is_ok()
        } else {
            false
        }
    }

    fn control_sender(&self) -> Option<mpsc::UnboundedSender<RuntimeCommand>> {
        self.control_tx
            .read()
            .expect("IPC control sender lock poisoned")
            .clone()
    }

    pub fn set_stop_sender(&self, tx: mpsc::UnboundedSender<Option<String>>) {
        *self.stop_tx.write().expect("IPC stop sender lock poisoned") = Some(tx);
    }

    pub async fn register(&self, session: NetworkSessionHandle) {
        let mut w = self.sessions.write().await;
        w.insert(session.network_name.clone(), session);
    }

    pub async fn unregister(&self, network_name: &str) {
        let mut w = self.sessions.write().await;
        w.remove(network_name);
    }

    pub async fn get_all(&self) -> Vec<NetworkSessionHandle> {
        let r = self.sessions.read().await;
        let mut list: Vec<_> = r.values().cloned().collect();
        list.sort_by(|a, b| a.network_name.cmp(&b.network_name));
        list
    }

    async fn file_transfer_control_senders(&self) -> Vec<mpsc::UnboundedSender<RuntimeCommand>> {
        let sessions = self.get_all().await;
        let mut senders: Vec<_> = sessions
            .iter()
            .filter_map(|session| session.control_tx.clone())
            .collect();
        if senders.is_empty() {
            senders.extend(self.control_sender());
        }
        senders
    }

    pub async fn is_empty(&self) -> bool {
        let r = self.sessions.read().await;
        r.is_empty()
    }

    pub fn send_stop(&self, name: Option<String>) -> bool {
        if let Some(tx) = self
            .stop_tx
            .read()
            .expect("IPC stop sender lock poisoned")
            .as_ref()
        {
            tx.send(name).is_ok()
        } else {
            false
        }
    }
}

pub fn default_addr() -> String {
    std::env::var(ENV_IPC_ADDR).unwrap_or_else(|_| DEFAULT_IPC_ADDR.to_string())
}

pub fn validate_ipc_bind(addr: &str, allow_remote: bool) -> Result<SocketAddr> {
    let socket_addr = addr
        .parse::<SocketAddr>()
        .with_context(|| format!("本地 IPC 监听地址无效: {addr}"))?;

    if socket_addr.ip().is_loopback() {
        return Ok(socket_addr);
    }

    if !allow_remote {
        bail!(
            "拒绝监听非回环 IPC 地址 {socket_addr}；如确需远程监听，必须显式设置 {ENV_IPC_ALLOW_REMOTE}=1"
        );
    }

    // The IPC wire protocol currently has no authentication handshake. Keep the
    // dangerous switch explicit, but fail closed until an authenticated remote
    // transport is implemented.
    bail!(
        "拒绝监听远程 IPC 地址 {socket_addr}：当前 IPC 未配置认证，禁止非回环监听；请使用 SSH 隧道或本机回环访问"
    );
}

pub fn process_ipc_bind() -> Result<SocketAddr> {
    validate_ipc_bind(&default_addr(), ipc_allow_remote_from_env()?)
}

fn ipc_allow_remote_from_env() -> Result<bool> {
    match std::env::var(ENV_IPC_ALLOW_REMOTE) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => bail!("{ENV_IPC_ALLOW_REMOTE} 必须是 1/true/yes/on 或 0/false/no/off"),
        },
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("{ENV_IPC_ALLOW_REMOTE} 必须是有效的 UTF-8")
        }
    }
}

pub fn spawn_server(
    stats: StatsCollector,
    p2p: P2pEngine,
    assigned_ip: Ipv6Addr,
) -> JoinHandle<()> {
    let handle = NetworkSessionHandle {
        network_name: "default".to_string(),
        network_id: None,
        tun_name: "fuckipv6".to_string(),
        assigned_ip,
        assigned_ipv4: None,
        p2p,
        stats,
        control_tx: None,
    };
    let registry = MultiNetworkRegistry::new_with_session(handle);
    spawn_multi_server_at(default_addr(), registry)
}

pub(crate) fn spawn_server_with_control(
    stats: StatsCollector,
    p2p: P2pEngine,
    assigned_ip: Ipv6Addr,
    control_tx: mpsc::UnboundedSender<RuntimeCommand>,
) -> JoinHandle<()> {
    let handle = NetworkSessionHandle {
        network_name: "default".to_string(),
        network_id: None,
        tun_name: "fuckipv6".to_string(),
        assigned_ip,
        assigned_ipv4: None,
        p2p,
        stats,
        control_tx: None,
    };
    let registry = MultiNetworkRegistry::new_with_session(handle);
    spawn_multi_server_with_control_at(default_addr(), registry, control_tx)
}

pub fn spawn_server_at(
    addr: String,
    stats: StatsCollector,
    p2p: P2pEngine,
    assigned_ip: Ipv6Addr,
) -> JoinHandle<()> {
    let handle = NetworkSessionHandle {
        network_name: "default".to_string(),
        network_id: None,
        tun_name: "fuckipv6".to_string(),
        assigned_ip,
        assigned_ipv4: None,
        p2p,
        stats,
        control_tx: None,
    };
    let registry = MultiNetworkRegistry::new_with_session(handle);
    spawn_multi_server_at(addr, registry)
}

pub fn spawn_multi_server(registry: MultiNetworkRegistry) -> JoinHandle<()> {
    spawn_multi_server_at(default_addr(), registry)
}

pub fn spawn_multi_server_with_commands(
    registry: MultiNetworkRegistry,
    commands: NodeCommandBus,
) -> JoinHandle<()> {
    spawn_multi_server_with_commands_at(default_addr(), registry, commands)
}

pub fn spawn_multi_server_at(addr: String, registry: MultiNetworkRegistry) -> JoinHandle<()> {
    spawn_multi_server_inner(addr, registry, None)
}

fn spawn_multi_server_with_commands_at(
    addr: String,
    registry: MultiNetworkRegistry,
    commands: NodeCommandBus,
) -> JoinHandle<()> {
    spawn_multi_server_inner(addr, registry, Some(commands))
}

fn spawn_multi_server_inner(
    addr: String,
    registry: MultiNetworkRegistry,
    commands: Option<NodeCommandBus>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(e) = serve(&addr, registry, commands).await {
            tracing::warn!("本地 IPC 服务已停止: {:?}", e);
        }
    })
}

#[cfg(test)]
fn spawn_server_on_listener(
    listener: TcpListener,
    stats: StatsCollector,
    p2p: P2pEngine,
    assigned_ip: Ipv6Addr,
) -> JoinHandle<()> {
    let handle = NetworkSessionHandle {
        network_name: "default".to_string(),
        network_id: None,
        tun_name: "fuckipv6".to_string(),
        assigned_ip,
        assigned_ipv4: None,
        p2p,
        stats,
        control_tx: None,
    };
    spawn_multi_server_with_commands_on_listener(
        listener,
        MultiNetworkRegistry::new_with_session(handle),
        None,
    )
}

#[cfg(test)]
fn spawn_multi_server_with_commands_on_listener(
    listener: TcpListener,
    registry: MultiNetworkRegistry,
    commands: Option<NodeCommandBus>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(e) = serve_on_listener(listener, registry, commands).await {
            tracing::warn!("本地 IPC 服务已停止: {:?}", e);
        }
    })
}

fn spawn_multi_server_with_control_at(
    addr: String,
    registry: MultiNetworkRegistry,
    control_tx: mpsc::UnboundedSender<RuntimeCommand>,
) -> JoinHandle<()> {
    registry.set_control_sender(control_tx);
    tokio::spawn(async move {
        if let Err(e) = serve(&addr, registry, None).await {
            tracing::warn!("本地 IPC 服务已停止: {:?}", e);
        }
    })
}

pub async fn request(req: IpcRequest) -> Result<IpcResponse> {
    let addr = default_addr();
    request_at(&addr, req).await
}

async fn request_at(addr: &str, req: IpcRequest) -> Result<IpcResponse> {
    let mut stream = TcpStream::connect(&addr)
        .await
        .with_context(|| format!("无法连接到本地控制接口 {}，客户端可能未运行", addr))?;

    let data = serde_json::to_vec(&req).context("无法序列化本地控制请求")?;
    stream
        .write_all(&data)
        .await
        .context("无法发送本地控制请求")?;
    stream
        .shutdown()
        .await
        .context("无法关闭本地控制请求写入端")?;

    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .context("无法读取本地控制响应")?;
    let response = serde_json::from_slice(&response).context("无法解析本地控制响应")?;
    Ok(response)
}

async fn serve(
    addr: &str,
    registry: MultiNetworkRegistry,
    commands: Option<NodeCommandBus>,
) -> Result<()> {
    let addr = validate_ipc_bind(addr, ipc_allow_remote_from_env()?)?;
    if !addr.ip().is_loopback() {
        bail!("远程 IPC 未配置认证，拒绝启动");
    }

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("无法监听本地控制接口 {addr}"))?;

    serve_on_listener(listener, registry, commands).await
}

async fn serve_on_listener(
    listener: TcpListener,
    registry: MultiNetworkRegistry,
    commands: Option<NodeCommandBus>,
) -> Result<()> {
    let addr = listener
        .local_addr()
        .context("读取本地控制接口监听地址失败")?;

    tracing::info!(
        listen = %addr,
        remote = false,
        authentication = "not-configured",
        "本地 IPC 仅监听回环地址"
    );

    loop {
        let (stream, _) = listener.accept().await.context("接受本地控制连接失败")?;
        let reg = registry.clone();
        let commands = commands.clone();

        tokio::spawn(async move {
            if let Err(e) = handle_client(stream, reg, commands).await {
                tracing::debug!("本地 IPC 请求处理失败: {:?}", e);
            }
        });
    }
}

async fn handle_client(
    mut stream: TcpStream,
    registry: MultiNetworkRegistry,
    commands: Option<NodeCommandBus>,
) -> Result<()> {
    let mut request = Vec::new();
    stream
        .read_to_end(&mut request)
        .await
        .context("无法读取本地控制请求")?;

    let response = match serde_json::from_slice::<IpcRequest>(&request) {
        Ok(IpcRequest::Status) => IpcResponse::Status(multi_status_snapshot(&registry).await),
        Ok(IpcRequest::Peers) => IpcResponse::Peers(multi_peer_snapshots(&registry).await),
        Ok(IpcRequest::Logs { lines }) => IpcResponse::Logs(recent_error_log_lines(lines)),
        Ok(IpcRequest::ProbePeer { target, timeout_ms }) => {
            probe_runtime_peer(&registry, target, timeout_ms).await
        }
        Ok(IpcRequest::UpdateRouting {
            mode,
            exit_node,
            is_exit_node,
        }) => update_runtime_routing(&registry, mode, exit_node, is_exit_node).await,
        Ok(IpcRequest::Disconnect) => disconnect_runtime(&registry).await,
        Ok(IpcRequest::NodeCommand(request)) => match commands {
            Some(commands) => match commands
                .execute(
                    NodeCommandContext::untrusted("legacy_loopback_tcp"),
                    *request,
                )
                .await
            {
                Ok(result) => IpcResponse::NodeCommand(result),
                Err(error) => IpcResponse::Error {
                    message: format!("节点命令执行失败: {error}"),
                },
            },
            None => IpcResponse::Error {
                message: "当前运行时未提供统一节点命令总线".to_string(),
            },
        },
        Ok(IpcRequest::StopNetwork { name }) => {
            let signaled = registry.send_stop(name.clone());
            if signaled {
                IpcResponse::Success {
                    message: match &name {
                        Some(n) => format!("已下发停止虚拟网络 [{n}] 指令"),
                        None => "已下发停止全部虚拟网络指令".to_string(),
                    },
                }
            } else {
                IpcResponse::Error {
                    message: "未配置停止通道监听器".to_string(),
                }
            }
        }
        Err(e) => IpcResponse::Error {
            message: format!("Invalid IPC request: {}", e),
        },
    };

    let response = serde_json::to_vec(&response).context("无法序列化本地控制响应")?;
    stream
        .write_all(&response)
        .await
        .context("无法发送本地控制响应")?;
    stream
        .shutdown()
        .await
        .context("无法关闭本地控制响应写入端")?;
    Ok(())
}

async fn probe_runtime_peer(
    registry: &MultiNetworkRegistry,
    target: String,
    timeout_ms: u64,
) -> IpcResponse {
    let timeout_ms = timeout_ms.clamp(100, 5_000);
    let (reply, response) = oneshot::channel();
    if !registry.send_control(RuntimeCommand::ProbePeer {
        target,
        timeout_ms,
        reply,
    }) {
        return IpcResponse::Error {
            message: "运行时不支持节点探测或控制通道已关闭".to_string(),
        };
    }

    match tokio::time::timeout(Duration::from_millis(timeout_ms + 2_000), response).await {
        Ok(Ok(Ok(outcome))) => IpcResponse::PeerProbe(outcome),
        Ok(Ok(Err(message))) => IpcResponse::Error { message },
        Ok(Err(_)) | Err(_) => IpcResponse::Error {
            message: "节点探测请求未收到运行时响应".to_string(),
        },
    }
}

async fn update_runtime_routing(
    registry: &MultiNetworkRegistry,
    mode: String,
    exit_node: Option<String>,
    is_exit_node: bool,
) -> IpcResponse {
    let (reply, response) = oneshot::channel();
    if !registry.send_control(RuntimeCommand::UpdateRouting {
        mode,
        exit_node,
        is_exit_node,
        reply,
    }) {
        return IpcResponse::Error {
            message: "运行时不支持路由热更新或控制通道已关闭".to_string(),
        };
    }

    match tokio::time::timeout(Duration::from_secs(20), response).await {
        Ok(Ok(Ok(result))) => IpcResponse::RoutingUpdated(result),
        Ok(Ok(Err(message))) => IpcResponse::Error { message },
        Ok(Err(_)) | Err(_) => IpcResponse::Error {
            message: "路由热更新未收到运行时响应".to_string(),
        },
    }
}

/// Stable, path-free failure from the requester-side File control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileTransferControlError {
    RuntimeUnavailable,
    Timeout,
    Rejected(String),
}

impl FileTransferControlError {
    pub(crate) fn code(&self) -> &str {
        match self {
            Self::RuntimeUnavailable => "file_transfer_runtime_unavailable",
            Self::Timeout => "file_transfer_runtime_timeout",
            Self::Rejected(code) => code,
        }
    }
}

/// Stable, path-free failure from the requester-side directory browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileDirectoryControlError {
    RuntimeUnavailable,
    Timeout,
    Rejected(String),
}

impl FileDirectoryControlError {
    pub(crate) fn code(&self) -> &str {
        match self {
            Self::RuntimeUnavailable => "file_browse_runtime_unavailable",
            Self::Timeout => "file_browse_runtime_timeout",
            Self::Rejected(code) => code,
        }
    }
}

/// A candidate share on a live mesh session. This selector does not grant
/// access: the owner still authorizes each directory and transfer request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePeerTarget {
    pub peer: NodeId,
    pub network_id: NetworkId,
    pub network_name: String,
    pub share_id: FileShareId,
}

impl FilePeerTarget {
    fn new(network_id: &NetworkId, network_name: &str, public_key: &[u8]) -> Self {
        let peer = NodeId::from_public_key(public_key);
        let share_id =
            FileShareId::from_public_key(format!("file-share:{peer}:{network_id}").as_bytes());
        Self {
            peer,
            network_id: network_id.clone(),
            network_name: network_name.to_owned(),
            share_id,
        }
    }
}

pub(crate) async fn list_file_targets(registry: &MultiNetworkRegistry) -> Vec<FilePeerTarget> {
    let mut targets = Vec::new();
    for session in registry.get_all().await {
        let Some(network_id) = session.network_id.and_then(|id| NetworkId::parse(id).ok()) else {
            continue;
        };
        for peer in session.p2p.get_peers().await {
            targets.push(FilePeerTarget::new(
                &network_id,
                &session.network_name,
                &peer.public_key,
            ));
        }
    }
    targets.sort_unstable_by(|left, right| {
        (&left.network_name, &left.peer, &left.network_id).cmp(&(
            &right.network_name,
            &right.peer,
            &right.network_id,
        ))
    });
    targets.dedup();
    targets
}

pub(crate) async fn list_file_directory(
    registry: &MultiNetworkRegistry,
    request: Box<ListFileDirectoryRequest>,
) -> Result<FileDirectoryListing, FileDirectoryControlError> {
    let control_tx =
        select_file_transfer_control_sender(registry, request.network_id.as_deref(), &request.peer)
            .await
            .map_err(|error| FileDirectoryControlError::Rejected(error.code().to_owned()))?;
    let (reply, response) = oneshot::channel();
    if control_tx
        .send(RuntimeCommand::ListFileDirectory { request, reply })
        .is_err()
    {
        return Err(FileDirectoryControlError::RuntimeUnavailable);
    }

    match tokio::time::timeout(Duration::from_secs(20), response).await {
        Ok(Ok(Ok(listing))) => Ok(listing),
        Ok(Ok(Err(code))) => Err(FileDirectoryControlError::Rejected(code)),
        Ok(Err(_)) => Err(FileDirectoryControlError::RuntimeUnavailable),
        Err(_) => Err(FileDirectoryControlError::Timeout),
    }
}

pub(crate) async fn file_operation(
    registry: &MultiNetworkRegistry,
    request: Box<FileOperationRequest>,
) -> Result<FileOperationResult, FileDirectoryControlError> {
    let control_tx =
        select_file_transfer_control_sender(registry, request.network_id.as_deref(), &request.peer)
            .await
            .map_err(|error| FileDirectoryControlError::Rejected(error.code().to_owned()))?;
    let (reply, response) = oneshot::channel();
    if control_tx
        .send(RuntimeCommand::FileOperation { request, reply })
        .is_err()
    {
        return Err(FileDirectoryControlError::RuntimeUnavailable);
    }
    match tokio::time::timeout(Duration::from_secs(20), response).await {
        Ok(Ok(Ok(result))) => Ok(result),
        Ok(Ok(Err(code))) => Err(FileDirectoryControlError::Rejected(code)),
        Ok(Err(_)) => Err(FileDirectoryControlError::RuntimeUnavailable),
        Err(_) => Err(FileDirectoryControlError::Timeout),
    }
}

pub(crate) async fn start_file_transfer(
    registry: &MultiNetworkRegistry,
    request: Box<StartFileTransferRequest>,
) -> Result<FileTransferHandle, FileTransferControlError> {
    let control_tx =
        select_file_transfer_control_sender(registry, request.network_id.as_deref(), &request.peer)
            .await?;
    let (reply, response) = oneshot::channel();
    if control_tx
        .send(RuntimeCommand::StartFileTransfer { request, reply })
        .is_err()
    {
        return Err(FileTransferControlError::RuntimeUnavailable);
    }

    match tokio::time::timeout(Duration::from_secs(30), response).await {
        Ok(Ok(Ok(handle))) => Ok(handle),
        Ok(Ok(Err(code))) => Err(FileTransferControlError::Rejected(code)),
        Ok(Err(_)) => Err(FileTransferControlError::RuntimeUnavailable),
        Err(_) => Err(FileTransferControlError::Timeout),
    }
}

pub(crate) async fn list_file_transfers(
    registry: &MultiNetworkRegistry,
) -> Result<Vec<FileTransferStatus>, FileTransferControlError> {
    let senders = registry.file_transfer_control_senders().await;
    if senders.is_empty() {
        return Err(FileTransferControlError::RuntimeUnavailable);
    }

    let mut requests = Vec::with_capacity(senders.len());
    for sender in senders {
        let (reply, response) = oneshot::channel();
        requests.push(async move {
            if sender
                .send(RuntimeCommand::ListFileTransfers { reply })
                .is_err()
            {
                return Err(FileTransferControlError::RuntimeUnavailable);
            }
            match tokio::time::timeout(Duration::from_secs(10), response).await {
                Ok(Ok(Ok(statuses))) => Ok(statuses),
                Ok(Ok(Err(code))) => Err(FileTransferControlError::Rejected(code)),
                Ok(Err(_)) => Err(FileTransferControlError::RuntimeUnavailable),
                Err(_) => Err(FileTransferControlError::Timeout),
            }
        });
    }

    let mut statuses = BTreeMap::new();
    let mut successful_runtimes = 0usize;
    let mut rejected = None;
    let mut timed_out = false;
    for result in join_all(requests).await {
        match result {
            Ok(batch) => {
                successful_runtimes += 1;
                for status in batch {
                    statuses.insert(
                        (status.transfer_id.clone(), status.operation_id.clone()),
                        status,
                    );
                }
            }
            Err(FileTransferControlError::Rejected(code)) if rejected.is_none() => {
                rejected = Some(code);
            }
            Err(FileTransferControlError::Timeout) => timed_out = true,
            Err(
                FileTransferControlError::RuntimeUnavailable
                | FileTransferControlError::Rejected(_),
            ) => {}
        }
    }

    if successful_runtimes == 0 {
        return if let Some(code) = rejected {
            Err(FileTransferControlError::Rejected(code))
        } else if timed_out {
            Err(FileTransferControlError::Timeout)
        } else {
            Err(FileTransferControlError::RuntimeUnavailable)
        };
    }

    let mut statuses = statuses.into_values().collect::<Vec<_>>();
    statuses.sort_by(|left, right| {
        right
            .updated_at_unix_ms
            .cmp(&left.updated_at_unix_ms)
            .then_with(|| right.transfer_id.cmp(&left.transfer_id))
            .then_with(|| right.operation_id.cmp(&left.operation_id))
    });
    Ok(statuses)
}

async fn select_file_transfer_control_sender(
    registry: &MultiNetworkRegistry,
    network_id: Option<&str>,
    peer: &str,
) -> Result<mpsc::UnboundedSender<RuntimeCommand>, FileTransferControlError> {
    let sessions = registry.get_all().await;
    if sessions.is_empty() {
        return registry
            .control_sender()
            .ok_or(FileTransferControlError::RuntimeUnavailable);
    }

    if let Some(network_id) = network_id {
        let matching: Vec<_> = sessions
            .iter()
            .filter(|session| session.network_id.as_deref() == Some(network_id))
            .collect();
        return match matching.as_slice() {
            [] => Err(FileTransferControlError::Rejected(
                "file_transfer_network_not_found".to_string(),
            )),
            [session] => session
                .control_tx
                .clone()
                .ok_or(FileTransferControlError::RuntimeUnavailable),
            _ => Err(FileTransferControlError::Rejected(
                "file_transfer_network_ambiguous".to_string(),
            )),
        };
    }

    let peer_node_id = NodeId::parse(peer.to_string()).map_err(|_| {
        FileTransferControlError::Rejected("file_transfer_peer_invalid".to_string())
    })?;
    let matching: Vec<_> = join_all(sessions.iter().map(|session| {
        let peer_node_id = peer_node_id.clone();
        async move {
            (
                session,
                session
                    .p2p
                    .peer_route_by_node_id(&peer_node_id)
                    .await
                    .is_some(),
            )
        }
    }))
    .await
    .into_iter()
    .filter_map(|(session, matched)| matched.then_some(session))
    .collect();

    match matching.as_slice() {
        [session] => session
            .control_tx
            .clone()
            .or_else(|| {
                (sessions.len() == 1)
                    .then(|| registry.control_sender())
                    .flatten()
            })
            .ok_or(FileTransferControlError::RuntimeUnavailable),
        [] if sessions.len() == 1 => registry
            .control_sender()
            .ok_or(FileTransferControlError::RuntimeUnavailable),
        [] => Err(FileTransferControlError::RuntimeUnavailable),
        _ => Err(FileTransferControlError::Rejected(
            "file_transfer_network_ambiguous".to_string(),
        )),
    }
}

#[derive(Clone, Copy)]
enum FileTransferOperation {
    Cancel,
    Pause,
    Resume,
}

impl FileTransferOperation {
    fn command(
        self,
        transfer_id: &str,
        operation_id: &str,
        reply: oneshot::Sender<Result<(), String>>,
    ) -> RuntimeCommand {
        match self {
            Self::Cancel => RuntimeCommand::CancelFileTransfer {
                transfer_id: transfer_id.to_string(),
                operation_id: operation_id.to_string(),
                reply,
            },
            Self::Pause => RuntimeCommand::PauseFileTransfer {
                transfer_id: transfer_id.to_string(),
                operation_id: operation_id.to_string(),
                reply,
            },
            Self::Resume => RuntimeCommand::ResumeFileTransfer {
                transfer_id: transfer_id.to_string(),
                operation_id: operation_id.to_string(),
                reply,
            },
        }
    }
}

async fn fan_out_file_transfer_control(
    registry: &MultiNetworkRegistry,
    operation: FileTransferOperation,
    transfer_id: String,
    operation_id: String,
) -> Result<(), FileTransferControlError> {
    let senders = registry.file_transfer_control_senders().await;
    if senders.is_empty() {
        return Err(FileTransferControlError::RuntimeUnavailable);
    }

    let mut requests = Vec::with_capacity(senders.len());
    for sender in senders {
        let (reply, response) = oneshot::channel();
        let command = operation.command(&transfer_id, &operation_id, reply);
        requests.push(async move {
            if sender.send(command).is_err() {
                return Err(FileTransferControlError::RuntimeUnavailable);
            }
            match tokio::time::timeout(Duration::from_secs(10), response).await {
                Ok(Ok(Ok(()))) => Ok(()),
                Ok(Ok(Err(code))) => Err(FileTransferControlError::Rejected(code)),
                Ok(Err(_)) => Err(FileTransferControlError::RuntimeUnavailable),
                Err(_) => Err(FileTransferControlError::Timeout),
            }
        });
    }

    let mut rejected = None;
    let mut timed_out = false;
    for result in join_all(requests).await {
        match result {
            Ok(()) => return Ok(()),
            Err(FileTransferControlError::Rejected(code)) if rejected.is_none() => {
                rejected = Some(code);
            }
            Err(FileTransferControlError::Timeout) => timed_out = true,
            Err(
                FileTransferControlError::RuntimeUnavailable
                | FileTransferControlError::Rejected(_),
            ) => {}
        }
    }
    if let Some(code) = rejected {
        Err(FileTransferControlError::Rejected(code))
    } else if timed_out {
        Err(FileTransferControlError::Timeout)
    } else {
        Err(FileTransferControlError::RuntimeUnavailable)
    }
}

pub(crate) async fn cancel_file_transfer(
    registry: &MultiNetworkRegistry,
    transfer_id: String,
    operation_id: String,
) -> Result<(), FileTransferControlError> {
    fan_out_file_transfer_control(
        registry,
        FileTransferOperation::Cancel,
        transfer_id,
        operation_id,
    )
    .await
}

pub(crate) async fn pause_file_transfer(
    registry: &MultiNetworkRegistry,
    transfer_id: String,
    operation_id: String,
) -> Result<(), FileTransferControlError> {
    fan_out_file_transfer_control(
        registry,
        FileTransferOperation::Pause,
        transfer_id,
        operation_id,
    )
    .await
}

pub(crate) async fn resume_file_transfer(
    registry: &MultiNetworkRegistry,
    transfer_id: String,
    operation_id: String,
) -> Result<(), FileTransferControlError> {
    fan_out_file_transfer_control(
        registry,
        FileTransferOperation::Resume,
        transfer_id,
        operation_id,
    )
    .await
}

async fn disconnect_runtime(registry: &MultiNetworkRegistry) -> IpcResponse {
    let (reply, response) = oneshot::channel();
    if !registry.send_control(RuntimeCommand::Disconnect { reply }) {
        return IpcResponse::Error {
            message: "运行时不支持远程断开或控制通道已关闭".to_string(),
        };
    }

    match tokio::time::timeout(Duration::from_secs(15), response).await {
        Ok(Ok(Ok(()))) => IpcResponse::Success {
            message: "客户端运行时已安全停止".to_string(),
        },
        Ok(Ok(Err(message))) => IpcResponse::Error { message },
        Ok(Err(_)) | Err(_) => IpcResponse::Error {
            message: "断开请求未收到运行时响应".to_string(),
        },
    }
}

pub(crate) async fn multi_status_snapshot(registry: &MultiNetworkRegistry) -> StatusSnapshot {
    let sessions = registry.get_all().await;
    if sessions.is_empty() {
        return StatusSnapshot {
            assigned_ip: Ipv6Addr::UNSPECIFIED,
            p2p_listen_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            uptime_secs: 0,
            global: GlobalStatsSnapshot {
                tun_rx_packets: 0,
                tun_rx_bytes: 0,
                tun_tx_packets: 0,
                tun_tx_bytes: 0,
                p2p_rx_packets: 0,
                p2p_rx_bytes: 0,
                p2p_tx_packets: 0,
                p2p_tx_bytes: 0,
                tun_read_errors: 0,
                tun_write_errors: 0,
                tun_write_queue_drops: 0,
                p2p_send_errors: 0,
                p2p_recv_errors: 0,
                outbound_queue_full: 0,
                relay_attempts: 0,
                signaling_messages_sent: 0,
                signaling_messages_received: 0,
                signaling_reconnects: 0,
            },
            peers: Vec::new(),
            network_name: None,
            tun_name: None,
            networks: Vec::new(),
            dataplane: None,
        };
    }

    let mut net_snapshots = Vec::new();
    let mut all_peers = Vec::new();
    let mut total_global = GlobalStatsSnapshot {
        tun_rx_packets: 0,
        tun_rx_bytes: 0,
        tun_tx_packets: 0,
        tun_tx_bytes: 0,
        p2p_rx_packets: 0,
        p2p_rx_bytes: 0,
        p2p_tx_packets: 0,
        p2p_tx_bytes: 0,
        tun_read_errors: 0,
        tun_write_errors: 0,
        tun_write_queue_drops: 0,
        p2p_send_errors: 0,
        p2p_recv_errors: 0,
        outbound_queue_full: 0,
        relay_attempts: 0,
        signaling_messages_sent: 0,
        signaling_messages_received: 0,
        signaling_reconnects: 0,
    };

    let primary_assigned_ip = sessions[0].assigned_ip;
    let primary_p2p_addr = sessions[0].p2p.local_addr();
    let mut max_uptime = 0;

    for s in &sessions {
        let snap = status_snapshot(&s.stats, &s.p2p, s.assigned_ip).await;
        let mut peers = peer_snapshots(&s.stats, &s.p2p).await;
        for p in &mut peers {
            p.network_name = Some(s.network_name.clone());
        }

        total_global.tun_rx_packets += snap.global.tun_rx_packets;
        total_global.tun_rx_bytes += snap.global.tun_rx_bytes;
        total_global.tun_tx_packets += snap.global.tun_tx_packets;
        total_global.tun_tx_bytes += snap.global.tun_tx_bytes;
        total_global.p2p_rx_packets += snap.global.p2p_rx_packets;
        total_global.p2p_rx_bytes += snap.global.p2p_rx_bytes;
        total_global.p2p_tx_packets += snap.global.p2p_tx_packets;
        total_global.p2p_tx_bytes += snap.global.p2p_tx_bytes;
        total_global.tun_read_errors += snap.global.tun_read_errors;
        total_global.tun_write_errors += snap.global.tun_write_errors;
        total_global.tun_write_queue_drops += snap.global.tun_write_queue_drops;
        total_global.p2p_send_errors += snap.global.p2p_send_errors;
        total_global.p2p_recv_errors += snap.global.p2p_recv_errors;
        total_global.outbound_queue_full += snap.global.outbound_queue_full;
        total_global.relay_attempts += snap.global.relay_attempts;
        total_global.signaling_messages_sent += snap.global.signaling_messages_sent;
        total_global.signaling_messages_received += snap.global.signaling_messages_received;
        total_global.signaling_reconnects += snap.global.signaling_reconnects;

        if snap.uptime_secs > max_uptime {
            max_uptime = snap.uptime_secs;
        }

        net_snapshots.push(NetworkSessionSnapshot {
            network_name: s.network_name.clone(),
            tun_name: s.tun_name.clone(),
            assigned_ip: s.assigned_ip,
            assigned_ipv4: s.assigned_ipv4,
            p2p_listen_addr: s.p2p.local_addr(),
            uptime_secs: snap.uptime_secs,
            peers: peers.clone(),
            global: snap.global,
            connections: s.stats.connections(),
            dataplane: snap
                .dataplane
                .expect("network status always includes dataplane metrics"),
        });

        all_peers.extend(peers);
    }

    let single_net = if sessions.len() == 1 {
        Some(sessions[0].network_name.clone())
    } else {
        None
    };
    let single_tun = if sessions.len() == 1 {
        Some(sessions[0].tun_name.clone())
    } else {
        None
    };

    let dataplane = (net_snapshots.len() == 1).then(|| net_snapshots[0].dataplane);
    StatusSnapshot {
        assigned_ip: primary_assigned_ip,
        p2p_listen_addr: primary_p2p_addr,
        uptime_secs: max_uptime,
        global: total_global,
        peers: all_peers,
        network_name: single_net,
        tun_name: single_tun,
        networks: net_snapshots,
        dataplane,
    }
}

async fn multi_peer_snapshots(registry: &MultiNetworkRegistry) -> Vec<PeerSnapshot> {
    let sessions = registry.get_all().await;
    let mut all_peers = Vec::new();
    for s in sessions {
        let mut peers = peer_snapshots(&s.stats, &s.p2p).await;
        for p in &mut peers {
            p.network_name = Some(s.network_name.clone());
        }
        all_peers.extend(peers);
    }
    all_peers
}

async fn status_snapshot(
    stats: &StatsCollector,
    p2p: &P2pEngine,
    assigned_ip: Ipv6Addr,
) -> StatusSnapshot {
    let global = stats.get_global_stats().await;
    let uptime_secs = stats.get_uptime().await.map(|d| d.as_secs()).unwrap_or(0);

    StatusSnapshot {
        assigned_ip,
        p2p_listen_addr: p2p.local_addr(),
        uptime_secs,
        global: global_stats_snapshot(global),
        peers: peer_snapshots(stats, p2p).await,
        network_name: None,
        tun_name: None,
        networks: Vec::new(),
        dataplane: Some(dataplane_metrics(p2p).await),
    }
}

fn global_stats_snapshot(global: crate::stats::GlobalStats) -> GlobalStatsSnapshot {
    GlobalStatsSnapshot {
        tun_rx_packets: global.tun_rx_packets,
        tun_rx_bytes: global.tun_rx_bytes,
        tun_tx_packets: global.tun_tx_packets,
        tun_tx_bytes: global.tun_tx_bytes,
        p2p_rx_packets: global.p2p_rx_packets,
        p2p_rx_bytes: global.p2p_rx_bytes,
        p2p_tx_packets: global.p2p_tx_packets,
        p2p_tx_bytes: global.p2p_tx_bytes,
        tun_read_errors: global.tun_read_errors,
        tun_write_errors: global.tun_write_errors,
        tun_write_queue_drops: global.tun_write_queue_drops,
        p2p_send_errors: global.p2p_send_errors,
        p2p_recv_errors: global.p2p_recv_errors,
        outbound_queue_full: global.outbound_queue_full,
        relay_attempts: global.relay_attempts,
        signaling_messages_sent: global.signaling_messages_sent,
        signaling_messages_received: global.signaling_messages_received,
        signaling_reconnects: global.signaling_reconnects,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDataplaneSnapshot {
    pub network_name: String,
    pub global: GlobalStatsSnapshot,
    pub dataplane: DataplaneMetricsSnapshot,
}

pub(crate) async fn network_dataplane_snapshots(
    registry: &MultiNetworkRegistry,
) -> Vec<NetworkDataplaneSnapshot> {
    let sessions = registry.get_all().await;
    let mut snapshots = Vec::with_capacity(sessions.len());
    for session in sessions {
        snapshots.push(NetworkDataplaneSnapshot {
            network_name: session.network_name.clone(),
            global: global_stats_snapshot(session.stats.get_global_stats().await),
            dataplane: dataplane_metrics(&session.p2p).await,
        });
    }
    snapshots
}

async fn dataplane_metrics(p2p: &P2pEngine) -> DataplaneMetricsSnapshot {
    let udp = p2p.udp_batch_metrics();
    let buffer_pool = p2p.udp_buffer_pool_metrics();
    let inbound_queue = p2p.inbound_queue_metrics();
    let crypto = fuckipv6_secure_session::crypto_batch_metrics();
    let (secure_lock, secure_peers) = p2p.secure_lock_metrics().await;
    DataplaneMetricsSnapshot {
        udp: UdpDataplaneMetricsSnapshot {
            recv_syscalls: udp.recv_syscalls,
            send_syscalls: udp.send_syscalls,
            recv_datagrams: udp.recv_datagrams,
            send_datagrams: udp.send_datagrams,
            recv_batches: udp.recv_batches,
            send_batches: udp.send_batches,
            max_recv_batch: udp.max_recv_batch,
            max_send_batch: udp.max_send_batch,
            fallback_packets: udp.fallback_packets,
        },
        buffer_pool: BufferPoolMetricsSnapshot {
            hits: buffer_pool.hits,
            allocations: buffer_pool.allocations,
            returns: buffer_pool.returns,
            full_returns: buffer_pool.full_returns,
        },
        inbound_queue: InboundQueueSnapshot {
            capacity: inbound_queue.capacity as u64,
            max_bytes: inbound_queue.max_bytes,
            depth: inbound_queue.depth,
            max_depth: inbound_queue.max_depth,
            depth_bytes: inbound_queue.depth_bytes,
            max_depth_bytes: inbound_queue.max_depth_bytes,
            enqueued: inbound_queue.enqueued,
            enqueued_bytes: inbound_queue.enqueued_bytes,
            dequeued: inbound_queue.dequeued,
            dequeued_bytes: inbound_queue.dequeued_bytes,
            dropped_full: inbound_queue.dropped_full,
            dropped_byte_full: inbound_queue.dropped_byte_full,
            rejected_closed: inbound_queue.rejected_closed,
            control_frames_bypassed: inbound_queue.control_frames_bypassed,
            consumer_waits: inbound_queue.consumer_waits,
        },
        crypto: CryptoBatchSnapshot {
            worker_threads: crypto.worker_threads as u64,
            max_in_flight_jobs: crypto.max_in_flight_jobs as u64,
            parallel_jobs: crypto.parallel_jobs,
            parallel_packets: crypto.parallel_packets,
            serial_jobs: crypto.serial_jobs,
            overloaded_jobs: crypto.overloaded_jobs,
            failed_worker_initializations: crypto.failed_worker_initializations,
        },
        secure_lock: SecureLockSnapshot {
            peers: secure_peers,
            acquisitions: secure_lock.acquisitions,
            contended_acquisitions: secure_lock.contended_acquisitions,
            wait_ns_total: secure_lock.wait_ns_total,
            wait_ns_max: secure_lock.wait_ns_max,
            wait_ns_avg: secure_lock.average_wait_ns(),
            hold_ns_total: secure_lock.hold_ns_total,
            hold_ns_max: secure_lock.hold_ns_max,
            hold_ns_avg: secure_lock.average_hold_ns(),
            operations: SecureLockOperationsSnapshot {
                outbound: secure_lock_operation_snapshot(secure_lock.operations[0]),
                inbound: secure_lock_operation_snapshot(secure_lock.operations[1]),
                control: secure_lock_operation_snapshot(secure_lock.operations[2]),
                lifecycle: secure_lock_operation_snapshot(secure_lock.operations[3]),
                diagnostics: secure_lock_operation_snapshot(secure_lock.operations[4]),
            },
        },
    }
}

fn secure_lock_operation_snapshot(
    metrics: crate::p2p::secure_runtime::SecureLockOperationMetrics,
) -> SecureLockOperationSnapshot {
    SecureLockOperationSnapshot {
        acquisitions: metrics.acquisitions,
        contended_acquisitions: metrics.contended_acquisitions,
        wait_ns_total: metrics.wait_ns_total,
        wait_ns_max: metrics.wait_ns_max,
        hold_ns_total: metrics.hold_ns_total,
        hold_ns_max: metrics.hold_ns_max,
    }
}

async fn peer_snapshots(stats: &StatsCollector, p2p: &P2pEngine) -> Vec<PeerSnapshot> {
    let peers = p2p.get_peers().await;
    let mut snapshots = Vec::with_capacity(peers.len());

    for peer in peers {
        snapshots.push(peer_snapshot(stats, p2p, peer).await);
    }

    snapshots.sort_by_key(|peer| peer.virtual_ip);
    snapshots
}

async fn peer_snapshot(stats: &StatsCollector, p2p: &P2pEngine, peer: PeerInfo) -> PeerSnapshot {
    let stat = stats.get_peer_stat(peer.virtual_ip).await;
    let p2p_active = p2p.has_active_peer(&peer.virtual_ip).await;
    let health = p2p.peer_health(&peer.virtual_ip).await;

    PeerSnapshot {
        client_id: peer.client_id,
        virtual_ip: peer.virtual_ip,
        virtual_ipv4: peer.virtual_ips.ipv4,
        endpoints: peer.endpoints,
        nat_type: peer.nat_type.description().to_string(),
        p2p_active,
        p2p_healthy: health
            .as_ref()
            .map(|health| health.healthy)
            .unwrap_or(false),
        active_endpoint: p2p.active_endpoint_by_ip(IpAddr::V6(peer.virtual_ip)).await,
        tx_packets: stat.as_ref().map(|s| s.tx_packets).unwrap_or(0),
        tx_bytes: stat.as_ref().map(|s| s.tx_bytes).unwrap_or(0),
        rx_packets: stat.as_ref().map(|s| s.rx_packets).unwrap_or(0),
        rx_bytes: stat.as_ref().map(|s| s.rx_bytes).unwrap_or(0),
        rtt_us: health
            .as_ref()
            .and_then(|health| health.rtt_us)
            .or_else(|| stat.as_ref().and_then(|s| s.rtt_us)),
        rtt_variation_us: health.as_ref().and_then(|health| health.rtt_variation_us),
        last_tx_path: stat.as_ref().and_then(|stats| stats.last_tx_path),
        loss_rate: health
            .as_ref()
            .map(|health| health.loss_rate)
            .or_else(|| stat.as_ref().map(|s| s.loss_rate))
            .unwrap_or(0.0),
        bandwidth_bps: health
            .as_ref()
            .map(|health| health.bandwidth_bps)
            .unwrap_or(0),
        health_probes_sent: health
            .as_ref()
            .map(|health| health.probes_sent)
            .unwrap_or(0),
        health_probes_acked: health
            .as_ref()
            .map(|health| health.probes_acked)
            .unwrap_or(0),
        health_window_probes: health
            .as_ref()
            .map(|health| health.window_probes)
            .unwrap_or(0),
        health_window_lost: health
            .as_ref()
            .map(|health| health.window_lost)
            .unwrap_or(0),
        probe_success_rate: health
            .as_ref()
            .map(|health| health.probe_success_rate)
            .unwrap_or(0.0),
        idle_secs: health
            .as_ref()
            .and_then(|health| health.last_activity_secs)
            .or_else(|| stat.as_ref().map(|s| s.last_activity.elapsed().as_secs())),
        last_p2p_success_secs: health.as_ref().and_then(|health| health.last_success_secs),
        remote_rtt_us: health
            .as_ref()
            .and_then(|health| health.remote_quality.map(|quality| quality.rtt_us)),
        remote_loss_rate: health
            .as_ref()
            .and_then(|health| health.remote_quality.map(|quality| quality.loss_rate)),
        remote_bandwidth_bps: health
            .as_ref()
            .and_then(|health| health.remote_quality.map(|quality| quality.bandwidth_bps)),
        remote_quality_age_secs: health
            .as_ref()
            .and_then(|health| health.remote_quality.map(|quality| quality.age_secs)),
        network_name: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fuckipv6_common::domain::{TransferDirection, TransferState};
    use fuckipv6_common::{NatType, PeerInfo};
    use std::net::IpAddr;

    #[test]
    fn default_ipc_bind_is_loopback() {
        let addr = validate_ipc_bind(DEFAULT_IPC_ADDR, false).expect("default IPC bind");
        assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], 6668)));
        assert!(addr.ip().is_loopback());
    }

    #[test]
    fn ipv4_and_ipv6_loopback_are_accepted() {
        for raw in ["127.0.0.1:6668", "[::1]:6668"] {
            let addr = validate_ipc_bind(raw, false).expect("loopback IPC bind");
            assert!(addr.ip().is_loopback());
        }
    }

    #[test]
    fn remote_ipc_bind_requires_danger_switch() {
        for raw in ["0.0.0.0:6668", "[::]:6668"] {
            let error = validate_ipc_bind(raw, false).expect_err("danger flag is required");
            assert!(error.to_string().contains(ENV_IPC_ALLOW_REMOTE));
        }
    }

    #[test]
    fn remote_ipc_bind_is_rejected_without_authentication() {
        for raw in ["0.0.0.0:6668", "[::]:6668"] {
            let error = validate_ipc_bind(raw, true)
                .expect_err("unauthenticated remote IPC must fail closed");
            assert!(error.to_string().contains("未配置认证"));
        }
    }

    #[tokio::test]
    async fn control_sender_is_visible_immediately_after_registration() {
        let registry = MultiNetworkRegistry::new();
        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);

        let (reply, _response) = oneshot::channel();
        assert!(registry.send_control(RuntimeCommand::Disconnect { reply }));

        match control_rx.try_recv() {
            Ok(RuntimeCommand::Disconnect { .. }) => {}
            _ => panic!("control command was not delivered synchronously"),
        }
    }

    #[tokio::test]
    async fn test_ipc_status_and_peers() -> anyhow::Result<()> {
        let stats = StatsCollector::new();
        let p2p = P2pEngine::new(0).await?;
        let local_identity = fuckipv6_common::crypto::Identity::generate()?;
        let peer_identity = fuckipv6_common::crypto::Identity::generate()?;
        p2p.set_identity(local_identity).await;
        let assigned_ip = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0x10, 1);
        p2p.set_local_ip(assigned_ip).await;

        let peer_ip = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0x10, 2);
        let endpoint = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 50000);
        p2p.add_peer(PeerInfo::new(
            peer_identity.client_id().to_string(),
            peer_ip,
            peer_identity.public_key(),
            vec![endpoint],
            NatType::Open,
        ))
        .await?;
        stats.record_p2p_tx(peer_ip, 128).await;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?.to_string();

        let task = spawn_server_on_listener(listener, stats, p2p, assigned_ip);

        let status = request_at(&local_addr, IpcRequest::Status).await?;
        match status {
            IpcResponse::Status(snapshot) => {
                assert_eq!(snapshot.assigned_ip, assigned_ip);
                assert_eq!(snapshot.peers.len(), 1);
                assert_eq!(snapshot.global.p2p_tx_packets, 1);
            }
            other => panic!("unexpected response: {:?}", other),
        }

        let peers = request_at(&local_addr, IpcRequest::Peers).await?;
        match peers {
            IpcResponse::Peers(peers) => {
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0].virtual_ip, peer_ip);
                assert_eq!(peers[0].tx_packets, 1);
                assert!(peers[0].health_probes_sent > 0);
            }
            other => panic!("unexpected response: {:?}", other),
        }

        let logs = request_at(&local_addr, IpcRequest::Logs { lines: 10 }).await?;
        match logs {
            IpcResponse::Logs(lines) => {
                assert!(lines.len() <= 10);
            }
            other => panic!("unexpected response: {:?}", other),
        }

        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn file_transfer_control_commands_require_a_live_runtime_channel() {
        let registry = MultiNetworkRegistry::new();
        let request = start_file_transfer_request();

        assert_eq!(
            start_file_transfer(&registry, request).await,
            Err(FileTransferControlError::RuntimeUnavailable)
        );
        let result =
            cancel_file_transfer(&registry, "transfer".to_string(), "operation".to_string()).await;
        assert_eq!(result, Err(FileTransferControlError::RuntimeUnavailable));
        let result =
            pause_file_transfer(&registry, "transfer".to_string(), "operation".to_string()).await;
        assert_eq!(result, Err(FileTransferControlError::RuntimeUnavailable));
        let result =
            resume_file_transfer(&registry, "transfer".to_string(), "operation".to_string()).await;
        assert_eq!(result, Err(FileTransferControlError::RuntimeUnavailable));
    }

    fn start_file_transfer_request() -> Box<StartFileTransferRequest> {
        Box::new(StartFileTransferRequest {
            peer: "peer".to_string(),
            network_id: None,
            direction: FileTransferDirection::Upload,
            share_id: "share".to_string(),
            transfer_id: "transfer".to_string(),
            operation_id: "operation".to_string(),
            path: "docs/file.bin".to_string(),
            local_path: "file.bin".to_string(),
            chunk_size: DEFAULT_FILE_TRANSFER_CHUNK_SIZE,
        })
    }

    async fn test_network_session(
        network_name: &str,
        network_id: Option<&str>,
        control_tx: mpsc::UnboundedSender<RuntimeCommand>,
        peer: Option<PeerInfo>,
    ) -> NetworkSessionHandle {
        let p2p = P2pEngine::new_loopback_for_test()
            .await
            .expect("create loopback p2p engine");
        p2p.set_identity(
            fuckipv6_common::crypto::Identity::generate().expect("generated identity"),
        )
        .await;
        p2p.set_local_ip(Ipv6Addr::LOCALHOST).await;
        if let Some(peer) = peer {
            p2p.add_peer(peer).await.expect("add test peer");
        }
        NetworkSessionHandle {
            network_name: network_name.to_string(),
            network_id: network_id.map(str::to_string),
            tun_name: format!("tun-{network_name}"),
            assigned_ip: Ipv6Addr::LOCALHOST,
            assigned_ipv4: None,
            p2p,
            stats: StatsCollector::new(),
            control_tx: Some(control_tx),
        }
    }

    fn test_peer(label: &str, virtual_ip: Ipv6Addr) -> (NodeId, PeerInfo) {
        let identity =
            fuckipv6_common::crypto::Identity::generate().expect("generated peer identity");
        let public_key = identity.public_key();
        let node_id = NodeId::from_public_key(&public_key);
        (
            node_id,
            PeerInfo::new(
                format!("client-{label}"),
                virtual_ip,
                public_key,
                vec![SocketAddr::from(([127, 0, 0, 1], 49_152))],
                NatType::Open,
            ),
        )
    }

    fn test_transfer_status(
        transfer: &str,
        operation: &str,
        state: TransferState,
        updated_at_unix_ms: u64,
    ) -> FileTransferStatus {
        FileTransferStatus {
            transfer_id: transfer.to_string(),
            operation_id: operation.to_string(),
            direction: TransferDirection::Upload,
            state,
            transferred_bytes: updated_at_unix_ms,
            total_bytes: 10_000,
            received_chunks: 1,
            total_chunks: 3,
            error_code: None,
            failure_kind: None,
            updated_at_unix_ms,
        }
    }

    #[tokio::test]
    async fn file_transfer_list_fans_out_deduplicates_sorts_and_tolerates_partial_failure() {
        let registry = MultiNetworkRegistry::new();
        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let (tx_b, mut rx_b) = mpsc::unbounded_channel();
        let (tx_c, mut rx_c) = mpsc::unbounded_channel();
        registry
            .register(test_network_session("a", Some("network-a"), tx_a, None).await)
            .await;
        registry
            .register(test_network_session("b", Some("network-b"), tx_b, None).await)
            .await;
        registry
            .register(test_network_session("c", Some("network-c"), tx_c, None).await)
            .await;

        let task = tokio::spawn({
            let registry = registry.clone();
            async move { list_file_transfers(&registry).await }
        });
        let RuntimeCommand::ListFileTransfers { reply: reply_a } =
            tokio::time::timeout(Duration::from_secs(1), rx_a.recv())
                .await
                .expect("network-a command timeout")
                .expect("network-a command")
        else {
            panic!("expected network-a list command");
        };
        let RuntimeCommand::ListFileTransfers { reply: reply_b } =
            tokio::time::timeout(Duration::from_secs(1), rx_b.recv())
                .await
                .expect("network-b command timeout")
                .expect("network-b command")
        else {
            panic!("expected network-b list command");
        };
        let RuntimeCommand::ListFileTransfers { reply: reply_c } =
            tokio::time::timeout(Duration::from_secs(1), rx_c.recv())
                .await
                .expect("network-c command timeout")
                .expect("network-c command")
        else {
            panic!("expected network-c list command");
        };

        reply_a
            .send(Ok(vec![test_transfer_status(
                "shared",
                "shared-op",
                TransferState::Active,
                100,
            )]))
            .expect("reply network-a statuses");
        reply_b
            .send(Ok(vec![
                test_transfer_status("shared", "shared-op", TransferState::Active, 200),
                test_transfer_status("older", "older-op", TransferState::Completed, 90),
            ]))
            .expect("reply network-b statuses");
        // One runtime failing must not hide authoritative status from another.
        reply_c
            .send(Err("file_transfer_status_unavailable".to_string()))
            .expect("reply network-c error");

        let statuses = task
            .await
            .expect("list task")
            .expect("partial list success");
        assert_eq!(statuses.len(), 2);
        assert_eq!(statuses[0].transfer_id, "shared");
        assert_eq!(statuses[0].transferred_bytes, 200);
        assert_eq!(statuses[1].transfer_id, "older");
    }

    #[tokio::test]
    async fn file_transfer_start_routes_by_explicit_network_id() {
        let registry = MultiNetworkRegistry::new();
        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let (tx_b, mut rx_b) = mpsc::unbounded_channel();
        registry
            .register(test_network_session("a", Some("network-a"), tx_a, None).await)
            .await;
        registry
            .register(test_network_session("b", Some("network-b"), tx_b, None).await)
            .await;

        let mut request = start_file_transfer_request();
        request.network_id = Some("network-b".to_string());
        let task = tokio::spawn({
            let registry = registry.clone();
            async move { start_file_transfer(&registry, request).await }
        });
        let RuntimeCommand::StartFileTransfer { reply, .. } =
            tokio::time::timeout(Duration::from_secs(1), rx_b.recv())
                .await
                .expect("start command timeout")
                .expect("start command")
        else {
            panic!("expected start command on network-b");
        };
        assert!(rx_a.try_recv().is_err());
        let handle = FileTransferHandle {
            transfer_id: "transfer".to_string(),
            operation_id: "operation".to_string(),
        };
        reply.send(Ok(handle.clone())).expect("reply start");
        assert_eq!(task.await.expect("start task"), Ok(handle));
    }

    #[tokio::test]
    async fn file_transfer_start_routes_to_the_unique_peer_network() {
        let registry = MultiNetworkRegistry::new();
        let (peer_node_id, peer) = test_peer("unique", Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, 2));
        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let (tx_b, mut rx_b) = mpsc::unbounded_channel();
        registry
            .register(test_network_session("a", Some("network-a"), tx_a, Some(peer)).await)
            .await;
        registry
            .register(test_network_session("b", Some("network-b"), tx_b, None).await)
            .await;

        let mut request = start_file_transfer_request();
        request.peer = peer_node_id.to_string();
        let task = tokio::spawn({
            let registry = registry.clone();
            async move { start_file_transfer(&registry, request).await }
        });
        let RuntimeCommand::StartFileTransfer { reply, .. } =
            tokio::time::timeout(Duration::from_secs(1), rx_a.recv())
                .await
                .expect("start command timeout")
                .expect("start command")
        else {
            panic!("expected start command on network-a");
        };
        assert!(rx_b.try_recv().is_err());
        let handle = FileTransferHandle {
            transfer_id: "transfer".to_string(),
            operation_id: "operation".to_string(),
        };
        reply.send(Ok(handle.clone())).expect("reply start");
        assert_eq!(task.await.expect("start task"), Ok(handle));
    }

    #[tokio::test]
    async fn file_transfer_start_rejects_ambiguous_peer_networks() {
        let registry = MultiNetworkRegistry::new();
        let (peer_node_id, peer) =
            test_peer("ambiguous", Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, 3));
        let (tx_a, _rx_a) = mpsc::unbounded_channel();
        let (tx_b, _rx_b) = mpsc::unbounded_channel();
        registry
            .register(test_network_session("a", Some("network-a"), tx_a, Some(peer.clone())).await)
            .await;
        registry
            .register(test_network_session("b", Some("network-b"), tx_b, Some(peer)).await)
            .await;

        let mut request = start_file_transfer_request();
        request.peer = peer_node_id.to_string();
        assert_eq!(
            start_file_transfer(&registry, request).await,
            Err(FileTransferControlError::Rejected(
                "file_transfer_network_ambiguous".to_string()
            ))
        );
    }

    fn file_transfer_operation_reply(
        operation: FileTransferOperation,
        command: RuntimeCommand,
    ) -> oneshot::Sender<Result<(), String>> {
        match (operation, command) {
            (
                FileTransferOperation::Cancel,
                RuntimeCommand::CancelFileTransfer {
                    transfer_id,
                    operation_id,
                    reply,
                },
            )
            | (
                FileTransferOperation::Pause,
                RuntimeCommand::PauseFileTransfer {
                    transfer_id,
                    operation_id,
                    reply,
                },
            )
            | (
                FileTransferOperation::Resume,
                RuntimeCommand::ResumeFileTransfer {
                    transfer_id,
                    operation_id,
                    reply,
                },
            ) => {
                assert_eq!(transfer_id, "transfer");
                assert_eq!(operation_id, "operation");
                reply
            }
            _ => panic!("unexpected File transfer control command"),
        }
    }

    async fn assert_file_transfer_control_fanout(operation: FileTransferOperation) {
        let registry = MultiNetworkRegistry::new();
        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let (tx_b, mut rx_b) = mpsc::unbounded_channel();
        registry
            .register(test_network_session("a", Some("network-a"), tx_a, None).await)
            .await;
        registry
            .register(test_network_session("b", Some("network-b"), tx_b, None).await)
            .await;

        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                fan_out_file_transfer_control(
                    &registry,
                    operation,
                    "transfer".to_string(),
                    "operation".to_string(),
                )
                .await
            }
        });
        let command_a = tokio::time::timeout(Duration::from_secs(1), rx_a.recv())
            .await
            .expect("network-a command timeout")
            .expect("network-a command");
        let command_b = tokio::time::timeout(Duration::from_secs(1), rx_b.recv())
            .await
            .expect("network-b command timeout")
            .expect("network-b command");
        file_transfer_operation_reply(operation, command_a)
            .send(Err("file_transfer_not_found".to_string()))
            .expect("reply network-a");
        file_transfer_operation_reply(operation, command_b)
            .send(Ok(()))
            .expect("reply network-b");
        assert_eq!(task.await.expect("fanout task"), Ok(()));
    }

    #[tokio::test]
    async fn file_transfer_controls_fan_out_and_accept_one_runtime_success() {
        assert_file_transfer_control_fanout(FileTransferOperation::Cancel).await;
        assert_file_transfer_control_fanout(FileTransferOperation::Pause).await;
        assert_file_transfer_control_fanout(FileTransferOperation::Resume).await;
    }

    #[tokio::test]
    async fn file_transfer_start_maps_runtime_replies() {
        let registry = MultiNetworkRegistry::new();
        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move { start_file_transfer(&registry, start_file_transfer_request()).await }
        });
        let RuntimeCommand::StartFileTransfer { request, reply } =
            control_rx.recv().await.expect("start command")
        else {
            panic!("expected start file transfer command");
        };
        assert_eq!(request.transfer_id, "transfer");
        assert_eq!(request.operation_id, "operation");
        let handle = FileTransferHandle {
            transfer_id: "transfer-started".to_string(),
            operation_id: "operation-started".to_string(),
        };
        reply.send(Ok(handle.clone())).expect("reply start");
        assert_eq!(task.await.expect("start task"), Ok(handle));

        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move { start_file_transfer(&registry, start_file_transfer_request()).await }
        });
        let RuntimeCommand::StartFileTransfer { reply, .. } =
            control_rx.recv().await.expect("start command")
        else {
            panic!("expected start file transfer command");
        };
        reply
            .send(Err("file_transfer_session_unavailable".to_string()))
            .expect("reply start error");
        assert_eq!(
            task.await.expect("start task"),
            Err(FileTransferControlError::Rejected(
                "file_transfer_session_unavailable".to_string()
            ))
        );

        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move { start_file_transfer(&registry, start_file_transfer_request()).await }
        });
        let RuntimeCommand::StartFileTransfer { reply, .. } =
            control_rx.recv().await.expect("start command")
        else {
            panic!("expected start file transfer command");
        };
        drop(reply);
        assert_eq!(
            task.await.expect("start task"),
            Err(FileTransferControlError::RuntimeUnavailable)
        );
    }

    #[tokio::test]
    async fn file_transfer_cancel_maps_runtime_replies() {
        let registry = MultiNetworkRegistry::new();
        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                cancel_file_transfer(&registry, "transfer".to_string(), "operation".to_string())
                    .await
            }
        });
        let RuntimeCommand::CancelFileTransfer {
            transfer_id,
            operation_id,
            reply,
        } = control_rx.recv().await.expect("cancel command")
        else {
            panic!("expected cancel file transfer command");
        };
        assert_eq!(transfer_id, "transfer");
        assert_eq!(operation_id, "operation");
        reply.send(Ok(())).expect("reply cancel");
        assert_eq!(task.await.expect("cancel task"), Ok(()));

        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                cancel_file_transfer(&registry, "transfer".to_string(), "operation".to_string())
                    .await
            }
        });
        let RuntimeCommand::CancelFileTransfer { reply, .. } =
            control_rx.recv().await.expect("cancel command")
        else {
            panic!("expected cancel file transfer command");
        };
        reply
            .send(Err("file_transfer_not_found".to_string()))
            .expect("reply cancel error");
        assert_eq!(
            task.await.expect("cancel task"),
            Err(FileTransferControlError::Rejected(
                "file_transfer_not_found".to_string()
            ))
        );

        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                cancel_file_transfer(&registry, "transfer".to_string(), "operation".to_string())
                    .await
            }
        });
        let RuntimeCommand::CancelFileTransfer { reply, .. } =
            control_rx.recv().await.expect("cancel command")
        else {
            panic!("expected cancel file transfer command");
        };
        drop(reply);
        assert_eq!(
            task.await.expect("cancel task"),
            Err(FileTransferControlError::RuntimeUnavailable)
        );
    }

    #[tokio::test]
    async fn file_transfer_pause_maps_runtime_replies() {
        let registry = MultiNetworkRegistry::new();
        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                pause_file_transfer(&registry, "transfer".to_string(), "operation".to_string())
                    .await
            }
        });
        let RuntimeCommand::PauseFileTransfer {
            transfer_id,
            operation_id,
            reply,
        } = control_rx.recv().await.expect("pause command")
        else {
            panic!("expected pause file transfer command");
        };
        assert_eq!(transfer_id, "transfer");
        assert_eq!(operation_id, "operation");
        reply.send(Ok(())).expect("reply pause");
        assert_eq!(task.await.expect("pause task"), Ok(()));

        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                pause_file_transfer(&registry, "transfer".to_string(), "operation".to_string())
                    .await
            }
        });
        let RuntimeCommand::PauseFileTransfer { reply, .. } =
            control_rx.recv().await.expect("pause command")
        else {
            panic!("expected pause file transfer command");
        };
        reply
            .send(Err("file_transfer_invalid_state".to_string()))
            .expect("reply pause error");
        assert_eq!(
            task.await.expect("pause task"),
            Err(FileTransferControlError::Rejected(
                "file_transfer_invalid_state".to_string()
            ))
        );

        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                pause_file_transfer(&registry, "transfer".to_string(), "operation".to_string())
                    .await
            }
        });
        let RuntimeCommand::PauseFileTransfer { reply, .. } =
            control_rx.recv().await.expect("pause command")
        else {
            panic!("expected pause file transfer command");
        };
        drop(reply);
        assert_eq!(
            task.await.expect("pause task"),
            Err(FileTransferControlError::RuntimeUnavailable)
        );
    }

    #[tokio::test]
    async fn file_transfer_resume_maps_runtime_replies() {
        let registry = MultiNetworkRegistry::new();
        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                resume_file_transfer(&registry, "transfer".to_string(), "operation".to_string())
                    .await
            }
        });
        let RuntimeCommand::ResumeFileTransfer {
            transfer_id,
            operation_id,
            reply,
        } = control_rx.recv().await.expect("resume command")
        else {
            panic!("expected resume file transfer command");
        };
        assert_eq!(transfer_id, "transfer");
        assert_eq!(operation_id, "operation");
        reply.send(Ok(())).expect("reply resume");
        assert_eq!(task.await.expect("resume task"), Ok(()));

        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                resume_file_transfer(&registry, "transfer".to_string(), "operation".to_string())
                    .await
            }
        });
        let RuntimeCommand::ResumeFileTransfer { reply, .. } =
            control_rx.recv().await.expect("resume command")
        else {
            panic!("expected resume file transfer command");
        };
        reply
            .send(Err("file_transfer_not_found".to_string()))
            .expect("reply resume error");
        assert_eq!(
            task.await.expect("resume task"),
            Err(FileTransferControlError::Rejected(
                "file_transfer_not_found".to_string()
            ))
        );

        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                resume_file_transfer(&registry, "transfer".to_string(), "operation".to_string())
                    .await
            }
        });
        let RuntimeCommand::ResumeFileTransfer { reply, .. } =
            control_rx.recv().await.expect("resume command")
        else {
            panic!("expected resume file transfer command");
        };
        drop(reply);
        assert_eq!(
            task.await.expect("resume task"),
            Err(FileTransferControlError::RuntimeUnavailable)
        );
    }

    #[tokio::test]
    async fn legacy_ipc_commands_are_rejected_until_transport_authentication_exists(
    ) -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?.to_string();

        let registry = MultiNetworkRegistry::new();
        let commands = crate::node::spawn_command_bus(
            crate::node::NodeStateStore::new(),
            registry.clone(),
            crate::node::NodeEventBus::default(),
        );
        let task = spawn_multi_server_with_commands_on_listener(listener, registry, Some(commands));

        let response = request_at(
            &local_addr,
            IpcRequest::NodeCommand(Box::new(NodeCommandRequest::new(
                77,
                crate::node::NodeCommand::GetSnapshot,
            ))),
        )
        .await?;

        match response {
            IpcResponse::NodeCommand(result) => {
                assert_eq!(result.request_id, 77);
                let crate::node::NodeCommandOutcome::Rejected(problem) = result.outcome else {
                    panic!("legacy loopback TCP must not dispatch node commands");
                };
                assert_eq!(problem.code, crate::node::NodeProblemCode::PermissionDenied);
                assert_eq!(
                    problem.params.get("authorization_code").map(String::as_str),
                    Some("permission.authentication_required")
                );
            }
            other => panic!("unexpected response: {other:?}"),
        }

        task.abort();
        Ok(())
    }
}
