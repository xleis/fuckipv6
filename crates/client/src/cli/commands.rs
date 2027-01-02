use anyhow::{Context, Result};
use bytes::Bytes;
use fuckipv6_common::domain::{
    select_relay_candidate, AuditEntry, AuditId, AuditOutcome, CapabilityKind, ContentHash,
    FileShareId,
    InvitationCode, InvitationRedeemRequest, MembershipRole, MembershipState, NetworkId,
    NetworkMemberDirectory, NetworkRole, NodeId, OperationId, RelayAuthorizationDenial,
    RelayCandidate, RelayGovernanceAction, RelayHealthStatus, RelayLimitPolicy, RelayMemberGrant,
    RelaySelectionPolicy, SharedPath, TrafficAction, TrafficFailureKind,
    TrafficFailureRouteContext, TrafficPolicy, TrafficProtectionState, TrafficSessionSnapshot,
    TransferId, TransferState, INVITATION_UNLIMITED_REMAINING_USES,
};
use fuckipv6_common::recent_error_log_lines;
use fuckipv6_common::{
    decrypt_config_file, encrypt_config_file, ClientConfig, Identity, NatType, PeerInfo,
    RelayEndpoint, RoutingAction, SignalingMessage, SmartRouteEngine, VirtualIps,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::path::Path;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, RwLock, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{sleep, Duration, Instant};

use crate::config_manager::ConfigManager;
use crate::file_share::{
    decode_file_network_frame, encode_file_network_frame, is_file_network_frame,
    trusted_file_member, FileNetworkBrowser, FileNetworkDataPlane, FileNetworkFrame,
    FileNetworkOrigin, FileNetworkOriginError, FileNetworkRequest, FileNetworkResponse,
    FileOriginStore, FileTransferStatusCache, OriginPeer, OriginTransferEvent,
};
use crate::ipc::{self, IpcRequest, IpcResponse};
use crate::local_ipc::IpcRole;
use crate::node::{
    LocalExitCapabilitySnapshot, LocalExitCapabilityStage, NodeCommand, NodeCommandContext,
    NodeCommandOutcome, NodeCommandRequest, NodeCreateInvitationCommand, NodeNetworkSnapshot,
    NodeNetworkStatus, NodePreviewInvitationCommand, NodeProbePeerCommand, NodeProblem,
    NodeProblemCode, NodeRedeemInvitationCommand, NodeSetLocalExitCapabilityCommand, NodeSnapshot,
    NodeStateStore, RuntimeControlError,
};
use crate::owner_security::audit::OwnerSecurityAudit;
use crate::p2p::buffer_pool::InboundPayload;
use crate::p2p::connection::{
    InPlaceSendOutcome, InboundPacket, P2pEngine, PeerRouteInfo, PreparedUdpBatch, SendToOutcome,
};
use crate::p2p::punching;
use crate::p2p::quic;
use crate::p2p::relay::QuicRelayClient;
use crate::packet_io::PacketDevice;
use crate::remote_node::RemoteNodeSession;
#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
use crate::routing::exit_readiness::encode_exit_readiness_frame;
use crate::routing::exit_readiness::{
    decode_exit_readiness_frame, is_exit_readiness_frame, ExitReadinessFrame,
};
#[cfg(target_os = "linux")]
use crate::routing::linux_exit::{kernel_forwarder_available, LinuxExitForwarder};
#[cfg(target_os = "linux")]
use crate::routing::linux_peer_route::LinuxPeerRouteManager;
#[cfg(target_os = "linux")]
use crate::routing::linux_recovery::{
    probe_exit_readiness_target, LinuxRecoveryAdapter, LinuxRecoveryTun, RecoveryAuditContext,
};
#[cfg(target_os = "linux")]
use crate::routing::linux_recovery_events::{LinuxRecoveryEvent, LinuxRecoveryEventWatcher};
#[cfg(target_os = "linux")]
use crate::routing::linux_route::LinuxRouteManager;
#[cfg(target_os = "linux")]
use crate::routing::linux_route_probe::ExitPathProbeReport;
#[cfg(target_os = "windows")]
use crate::routing::windows_peer_route::WindowsPeerRouteManager as LinuxPeerRouteManager;
#[cfg(target_os = "windows")]
use crate::routing::windows_recovery::{
    probe_exit_readiness_target, RecoveryAuditContext, WindowsRecoveryAdapter as LinuxRecoveryAdapter,
    WindowsRecoveryTun as LinuxRecoveryTun,
};
#[cfg(target_os = "windows")]
use crate::routing::windows_recovery_events::{
    WindowsRecoveryEvent as LinuxRecoveryEvent,
    WindowsRecoveryEventWatcher as LinuxRecoveryEventWatcher,
};
#[cfg(target_os = "windows")]
use crate::routing::windows_route::WindowsRouteManager as LinuxRouteManager;
#[cfg(target_os = "windows")]
use crate::routing::windows_route_probe::ExitPathProbeReport;
use crate::routing::recovery::RecoveryTrigger;
#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
use crate::routing::recovery::{default_recovery_probes, PathRecoveryState, RecoveryProbeTarget};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::routing::recovery::{
    RecoveryCoordinator, RecoveryExpectations, RecoveryReport, RecoveryRequest, RecoveryStatus,
};
#[cfg(target_os = "linux")]
use crate::routing::table::{parse_linux_ip_routes, RouteEntry};
use crate::routing::{
    ExitContributionGate, ExitContributionNetworkContext, ExitNodeManager, ExitSelectionGate,
};
use crate::signaling::client::{SignalingClient, SignalingEvent};
use crate::stats::StatsCollector;
use crate::tun::TunDevice;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use fuckipv6_common::domain::TrafficFailurePolicy;
use fuckipv6_secure_session::{AEAD_TAG_LEN, DATA_HEADER_LEN};

const TUN_BUFFER_POOL_SIZE: usize = 512;
const DATA_PLANE_BATCH_SIZE: usize = 64;
// The relay server bounds the full upstream open/send/ack exchange to 3s and
// reports a per-packet BadGateway on timeout. Keep a margin so that response
// arrives before the client abandons the stream and tears down the connection.
const QUIC_RELAY_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Short negative cache for peers that recently returned 404 NotFound from the
/// QUIC relay so every subsequent packet does not pay a doomed 1-RTT probe.
const QUIC_RELAY_PEER_OFFLINE_CACHE_TTL: Duration = Duration::from_secs(5);
const RELAY_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const OUTBOUND_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const TASK_STOP_TIMEOUT: Duration = Duration::from_secs(2);
const RUNTIME_CLEANUP_TIMEOUT: Duration = Duration::from_secs(12);
const OUTBOUND_QUEUE_CAPACITY: usize = 256;
/// Maximum number of host-bound packets queued or currently being written.
/// When this budget is exhausted, the event loop yields until the independent
/// TUN writer makes room instead of silently dropping authenticated TCP data.
const TUN_WRITE_QUEUE_CAPACITY: usize = 512;
const RECOVERY_TRIGGER_QUEUE_CAPACITY: usize = 8;
const EXIT_CONTRIBUTION_MEMBER_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const EXIT_CONTRIBUTION_DIRECTORY_QUEUE_CAPACITY: usize = 4;
const FILE_MEMBER_DIRECTORY_REFRESH_DEBOUNCE: Duration = Duration::from_secs(1);
const EXIT_AVAILABILITY_REPORT_INTERVAL: Duration = Duration::from_secs(30);
const RELAY_MEMBER_GRANT_TTL: Duration = Duration::from_secs(15 * 60);
const RELAY_MEMBER_GRANT_RENEW_AHEAD: Duration = Duration::from_secs(5 * 60);
/// Keep an existing healthy QUIC relay connection alive across transient grant
/// renewal hiccups (e.g. signaling reconnect or single stream timeout) while
/// more than this much validity remains. Once inside this cutoff, fail closed.
const RELAY_MEMBER_GRANT_HARD_CUTOFF: Duration = Duration::from_secs(45);
const RELAY_AUTHORIZATION_UPDATE_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
const RELAY_SELECTION_MAX_ATTEMPTS: u32 = 3;
const RELAY_SELECTION_HEALTH_MAX_AGE_MS: u64 = 30_000;
const RELAY_SELECTION_MAX_CONSECUTIVE_FAILURES: u32 = 3;
const RELAY_SELECTION_SWITCH_COOLDOWN_MS: u64 = 5_000;
const RELAY_RECONNECT_BASE_BACKOFF: Duration = Duration::from_secs(30);
const RELAY_RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(300);
const EXIT_CONNECTION_WATCHDOG_INTERVAL: Duration = Duration::from_millis(250);
#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
const EXIT_READINESS_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(target_os = "linux")]
const LOCAL_EXIT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
const LOCAL_EXIT_DRAIN_RETRY_TIMEOUT: Duration = Duration::from_secs(1);

/// Owns a fixed-size TUN read buffer while carrying the number of valid bytes.
///
/// The allocation includes fixed Secure Session v2 header and authentication-tag
/// space around the TUN payload for the entire pooled lifetime. Returning a
/// packet to the pool resets only `len`, without clearing the MTU-sized allocation.
#[derive(Debug)]
pub(crate) struct TunPacket {
    buffer: Vec<u8>,
    len: usize,
}

impl TunPacket {
    fn empty(buffer: Vec<u8>) -> Self {
        debug_assert!(buffer.len() >= DATA_HEADER_LEN + AEAD_TAG_LEN);
        Self { buffer, len: 0 }
    }

    fn payload(&self) -> &[u8] {
        &self.buffer[DATA_HEADER_LEN..DATA_HEADER_LEN + self.len]
    }

    fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.buffer[DATA_HEADER_LEN..DATA_HEADER_LEN + self.len]
    }

    fn buffer_mut(&mut self) -> &mut [u8] {
        &mut self.buffer
    }

    fn recycle(mut self) -> Self {
        self.len = 0;
        self
    }
}

/// Keeps a pooled TUN allocation alive while exposing only the sealed bytes.
///
/// `Bytes` may outlive the outbound worker when a fallback transport queued the
/// frame. Dropping the final handle returns the original allocation to the TUN
/// pool instead of freeing and reallocating the buffer.
struct TunPacketBytesOwner {
    packet: Option<TunPacket>,
    encoded_len: usize,
    recycle_tx: mpsc::UnboundedSender<TunPacket>,
}

impl AsRef<[u8]> for TunPacketBytesOwner {
    fn as_ref(&self) -> &[u8] {
        let packet = self
            .packet
            .as_ref()
            .expect("TUN packet owner is present until drop");
        debug_assert!(self.encoded_len <= packet.buffer.len());
        &packet.buffer[..self.encoded_len]
    }
}

impl Drop for TunPacketBytesOwner {
    fn drop(&mut self) {
        if let Some(packet) = self.packet.take() {
            let _ = self.recycle_tx.send(packet.recycle());
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeOptions {
    pub routing_mode: Option<String>,
    pub exit_node: Option<String>,
    pub is_exit_node: Option<bool>,
    pub webui_port: u16,
    /// Resolved once by the foreground entrypoint and carried across the
    /// detached control/node boundary. `None` means no UI owns this node.
    pub ui_mode: Option<crate::ui::UiModeResolution>,
}

/// Owns every handle required to stop and replace one packet data path.
///
/// `TunDevice` clones share one Linux link lifetime, so replacing only the
/// runtime-held handle leaves the reader task pinning the old link. Keeping the
/// device, reader and writer tasks, and buffer-pool channels together makes
/// quiesce-before-delete an invariant instead of a shutdown-only convention.
pub(crate) struct RuntimeTunIo {
    tun: Option<Box<dyn PacketDevice>>,
    packet_rx: mpsc::UnboundedReceiver<Vec<TunPacket>>,
    buffer_tx: mpsc::UnboundedSender<TunPacket>,
    reader_task: Option<JoinHandle<()>>,
    /// Bounded queue to the host writer; `None` once the device is gone.
    kernel_tx: Option<HostWriteQueue>,
    kernel_task: Option<JoinHandle<()>>,
    name: String,
    descriptor: Option<TunIoDescriptor>,
    stats: StatsCollector,
    recreate_count: u64,
}

#[derive(Clone)]
struct TunIoDescriptor {
    name: String,
    assigned_ips: VirtualIps,
    mtu: u16,
}

impl RuntimeTunIo {
    fn new(
        config: &ClientConfig,
        assigned_ips: &VirtualIps,
        tun: Box<dyn PacketDevice>,
        stats: &StatsCollector,
        native: bool,
    ) -> Self {
        let descriptor = TunIoDescriptor {
            name: config.tun.name.clone(),
            assigned_ips: assigned_ips.clone(),
            mtu: config.tun.mtu,
        };
        let name = if native {
            descriptor.name.clone()
        } else {
            tun.name().to_owned()
        };
        let (packet_rx, buffer_tx, reader_task) = spawn_tun_reader_pool(tun.as_ref(), stats);
        let (kernel_tx, kernel_task) = spawn_tun_writer(tun.as_ref(), stats);
        Self {
            tun: Some(tun),
            packet_rx,
            buffer_tx,
            reader_task: Some(reader_task),
            kernel_tx: Some(kernel_tx),
            kernel_task: Some(kernel_task),
            name,
            descriptor: native.then_some(descriptor),
            stats: stats.clone(),
            recreate_count: 0,
        }
    }

    fn recreate_count(&self) -> u64 {
        self.recreate_count
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn packet_rx(&mut self) -> &mut mpsc::UnboundedReceiver<Vec<TunPacket>> {
        &mut self.packet_rx
    }

    fn buffer_tx(&self) -> mpsc::UnboundedSender<TunPacket> {
        self.buffer_tx.clone()
    }

    async fn stop_reader(&mut self) -> Result<()> {
        let Some(task) = self.reader_task.as_mut() else {
            return Ok(());
        };
        task.abort();
        let result = match task.await {
            Ok(()) => Ok(()),
            Err(error) if error.is_cancelled() => Ok(()),
            Err(error) => Err(anyhow::anyhow!("TUN reader task failed: {error}")),
        };
        self.reader_task.take();
        result
    }

    async fn stop_reader_within(&mut self, deadline: Instant) -> CleanupStatus {
        stop_runtime_task(&mut self.reader_task, deadline).await
    }

    fn abort_reader(&self) {
        abort_task(&self.reader_task);
    }

    fn try_reserve_kernel_batch(&self, count: usize) -> Option<OwnedSemaphorePermit> {
        self.kernel_tx.as_ref()?.try_reserve(count)
    }

    fn submit_kernel_batch_reserved(
        &self,
        payloads: Vec<InboundPayload>,
        slots: OwnedSemaphorePermit,
    ) -> usize {
        let count = payloads.len();
        let accepted = self.kernel_tx.as_ref().map_or(0, |sender| {
            sender
                .try_send_reserved(HostPackets::Batch(payloads), slots)
                .unwrap_or(0)
        });
        let dropped = count - accepted;
        if dropped > 0 {
            self.stats.record_tun_write_queue_drops(dropped as u64);
        }
        dropped
    }

    fn record_kernel_batch_drop(&self, count: usize) {
        self.stats.record_tun_write_queue_drops(count as u64);
    }

    fn abort_kernel_writer(&mut self) {
        self.kernel_tx.take();
        abort_task(&self.kernel_task);
        self.kernel_task = None;
    }

    /// Drops the queue and joins the writer so no clone of the device outlives
    /// `close()`. Cancellation is safe: a partially written batch is documented
    /// to leave only its successful prefix.
    async fn stop_kernel_writer_within(&mut self, deadline: Instant) -> CleanupStatus {
        self.kernel_tx.take();
        stop_runtime_task(&mut self.kernel_task, deadline).await
    }

    /// Recreate the TUN link after the reader has fully released its clone.
    /// The old handle is dropped even when deletion reports a missing link, but
    /// creation still must succeed before the runtime reports recovery.
    async fn recreate(&mut self, stats: &StatsCollector) -> Result<()> {
        let descriptor = self.descriptor.clone().context(
            "External packet devices require a fresh host session and explicit replacement",
        )?;
        self.stop_reader().await?;
        if let Err(error) = self.delete().await {
            tracing::warn!("恢复时删除旧 TUN 未完成，将尝试重建同名设备: {error:#}");
        }

        let tun = TunDevice::create_dual_stack(
            &descriptor.name,
            &descriptor.assigned_ips,
            24,
            64,
            descriptor.mtu,
        )
        .await
        .context("恢复时重建 TUN 设备失败")?;
        self.install_device(Box::new(tun), stats);
        self.recreate_count = self.recreate_count.wrapping_add(1);
        Ok(())
    }

    fn install_device(&mut self, device: Box<dyn PacketDevice>, stats: &StatsCollector) {
        self.abort_kernel_writer();
        let (packet_rx, buffer_tx, reader_task) = spawn_tun_reader_pool(device.as_ref(), stats);
        let (kernel_tx, kernel_task) = spawn_tun_writer(device.as_ref(), stats);
        self.tun = Some(device);
        self.packet_rx = packet_rx;
        self.buffer_tx = buffer_tx;
        self.reader_task = Some(reader_task);
        self.kernel_tx = Some(kernel_tx);
        self.kernel_task = Some(kernel_task);
    }

    async fn delete(&mut self) -> Result<()> {
        let writer = self
            .stop_kernel_writer_within(Instant::now() + TASK_STOP_TIMEOUT)
            .await;
        if !writer.is_clean() {
            tracing::warn!("TUN 写入任务未能干净退出，仍将关闭设备: {writer:?}");
        }
        self.stop_reader().await?;
        self.packet_rx.close();
        while self.packet_rx.try_recv().is_ok() {}
        if let Some(mut tun) = self.tun.take() {
            tun.close().await?;
        }
        Ok(())
    }
}

impl Drop for RuntimeTunIo {
    fn drop(&mut self) {
        self.abort_reader();
        self.abort_kernel_writer();
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl LinuxRecoveryTun for RuntimeTunIo {
    fn name(&self) -> &str {
        RuntimeTunIo::name(self)
    }

    fn recreate(
        &mut self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<(), crate::routing::recovery::RecoveryOperationError>,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            RuntimeTunIo::recreate(self, &self.stats.clone())
                .await
                .map_err(|_| {
                    crate::routing::recovery::RecoveryOperationError::new(
                        "recovery.tun_recreate_failed",
                    )
                })
        })
    }
}

/// Legacy config-file launch is intentionally no longer a separate runtime
/// entrypoint. A node must be started once, and all clients attach through the
/// authenticated local IPC boundary.
const CONFIG_START_REPLACEMENT: &str =
    "`start --config` 已停用：请使用 `join <票据/地址>` 或 `up [网络]` 启动网络；节点及其数据面会由后台控制进程统一管理";

pub async fn start(_config_path: &str) -> Result<()> {
    anyhow::bail!(CONFIG_START_REPLACEMENT)
}

pub async fn start_with_options(_config_path: &str, _options: RuntimeOptions) -> Result<()> {
    anyhow::bail!(CONFIG_START_REPLACEMENT)
}

pub async fn start_with_config(_config_path: &str, _config: ClientConfig) -> Result<()> {
    anyhow::bail!(CONFIG_START_REPLACEMENT)
}

pub(crate) fn apply_runtime_options_to_config(
    config: &mut ClientConfig,
    options: &RuntimeOptions,
) -> Result<bool> {
    let mut changed = false;
    if let Some(mode) = options.routing_mode.as_deref() {
        let parsed = parse_runtime_routing_mode(mode)?;
        changed |= config.routing.mode != parsed;
        config.routing.mode = parsed;
    }
    if let Some(exit_node) = options.exit_node.as_ref() {
        changed |= config.routing.exit_node.as_ref() != Some(exit_node);
        config.routing.exit_node = Some(exit_node.clone());
    }
    if let Some(enabled) = options.is_exit_node {
        changed |= config.exit_node.enabled != enabled;
        config.exit_node.enabled = enabled;
    }
    Ok(changed)
}

pub async fn start_with_config_and_options(
    _config_path: &str,
    _config: ClientConfig,
    _options: RuntimeOptions,
) -> Result<()> {
    anyhow::bail!(CONFIG_START_REPLACEMENT)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CleanupStatus {
    Removed,
    NotOwned,
    Deferred(String),
    Failed(String),
    Unknown(String),
}

impl CleanupStatus {
    pub(crate) fn is_clean(&self) -> bool {
        matches!(self, Self::Removed | Self::NotOwned)
    }

    fn issue(&self) -> Option<String> {
        match self {
            Self::Removed | Self::NotOwned => None,
            Self::Deferred(message) => Some(format!("延迟完成: {message}")),
            Self::Failed(message) => Some(format!("失败: {message}")),
            Self::Unknown(message) => Some(format!("状态未知: {message}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CleanupStep {
    pub resource: &'static str,
    pub status: CleanupStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RuntimeCleanupOutcome {
    pub steps: Vec<CleanupStep>,
}

impl RuntimeCleanupOutcome {
    pub(crate) fn record(&mut self, resource: &'static str, status: CleanupStatus) {
        self.steps.push(CleanupStep { resource, status });
    }

    pub(crate) fn is_clean(&self) -> bool {
        !self.steps.is_empty() && self.steps.iter().all(|step| step.status.is_clean())
    }

    pub(crate) fn issues(&self) -> Vec<String> {
        if self.steps.is_empty() {
            return vec!["运行时未返回清理结果".into()];
        }
        self.steps
            .iter()
            .filter_map(|step| {
                step.status
                    .issue()
                    .map(|issue| format!("{} {issue}", step.resource))
            })
            .collect()
    }

    pub(crate) fn summary(&self) -> String {
        let issues = self.issues();
        if issues.is_empty() {
            "运行资源已清理".into()
        } else {
            issues.join("; ")
        }
    }
}

#[derive(Clone)]
pub(crate) struct RuntimeRecoveryTriggerSender {
    sender: mpsc::Sender<RecoveryTrigger>,
}

impl RuntimeRecoveryTriggerSender {
    /// Enqueue a recovery request without blocking the caller.
    ///
    /// Recovery requests are coalescible operational hints, so a bounded
    /// channel is used to keep a failed subsystem from turning into unbounded
    /// memory growth. The caller remains responsible for the actual failure
    /// handling when this returns false.
    fn try_trigger(&self, trigger: RecoveryTrigger) -> bool {
        self.sender.try_send(trigger).is_ok()
    }
}

pub(crate) struct RuntimeRecoveryEvents {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    watcher: Option<LinuxRecoveryEventWatcher>,
    trigger_rx: mpsc::Receiver<RecoveryTrigger>,
}

impl RuntimeRecoveryEvents {
    fn spawn() -> (Self, RuntimeRecoveryTriggerSender) {
        let (trigger_tx, trigger_rx) = mpsc::channel(RECOVERY_TRIGGER_QUEUE_CAPACITY);
        (
            Self {
                #[cfg(any(target_os = "linux", target_os = "windows"))]
                watcher: Some(LinuxRecoveryEventWatcher::spawn()),
                trigger_rx,
            },
            RuntimeRecoveryTriggerSender { sender: trigger_tx },
        )
    }

    fn without_os_watcher() -> (Self, RuntimeRecoveryTriggerSender) {
        let (trigger_tx, trigger_rx) = mpsc::channel(RECOVERY_TRIGGER_QUEUE_CAPACITY);
        (
            Self {
                #[cfg(any(target_os = "linux", target_os = "windows"))]
                watcher: None,
                trigger_rx,
            },
            RuntimeRecoveryTriggerSender { sender: trigger_tx },
        )
    }

    fn shutdown(&self) {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        if let Some(watcher) = self.watcher.as_ref() {
            watcher.shutdown();
        }
    }

    async fn next_trigger(&mut self) -> Option<RecoveryTrigger> {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        loop {
            let Some(watcher) = self.watcher.as_mut() else {
                return self.trigger_rx.recv().await;
            };
            tokio::select! {
                event = watcher.recv() => match event {
                    Some(LinuxRecoveryEvent::Trigger(trigger)) => return Some(trigger),
                    Some(LinuxRecoveryEvent::SourceAvailable(source)) => tracing::info!(
                        source = ?source,
                        diagnostic_id = "recovery.linux.event_source_available",
                        "Linux 恢复事件源已连接"
                    ),
                    Some(LinuxRecoveryEvent::SourceUnavailable(source)) => tracing::warn!(
                        source = ?source,
                        diagnostic_id = "recovery.linux.event_source_unavailable",
                        "Linux 恢复事件源不可用，将自动重试"
                    ),
                    None => self.watcher = None,
                },
                trigger = self.trigger_rx.recv() => return trigger,
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            self.trigger_rx.recv().await
        }
    }
}

pub(crate) struct ClientRuntime {
    embedded_network: Option<crate::embedded::NetworkLease>,
    pub(crate) signaling: Arc<SignalingClient>,
    pub(crate) p2p: P2pEngine,
    /// NAT behaviour of this transport, observed before the first handshake.
    pub(crate) nat_report: crate::p2p::punching::NatDetectionReport,
    /// Endpoints advertised to the coordinator for this network's P2P transport.
    pub(crate) p2p_candidates: Vec<SocketAddr>,
    fallback: Arc<dyn FallbackTransport>,
    file_network: Option<FileNetworkDataPlane>,
    file_origin: FileNetworkOrigin,
    file_browser: FileNetworkBrowser,
    file_transfer_status: FileTransferStatusCache,
    pub(crate) identity: Identity,
    pub(crate) network_id: Option<NetworkId>,
    pub(crate) outbound: OutboundDispatcher,
    relay_selection: Arc<RwLock<RelaySelectionTracker>>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub(crate) route_manager: LinuxRouteManager,
    #[cfg(target_os = "linux")]
    pub(crate) exit_forwarder: Option<LinuxExitForwarder>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    peer_route_manager: LinuxPeerRouteManager,
    #[cfg(target_os = "linux")]
    pub(crate) exit_drain_deadline: Option<Instant>,
    pub(crate) local_exit_runtime_problem: Option<NodeProblem>,
    pub(crate) recovery_events: RuntimeRecoveryEvents,
    recovery_trigger_tx: RuntimeRecoveryTriggerSender,
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    exit_recovery_path: PathRecoveryState,
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    relay_recovery_path: PathRecoveryState,
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    exit_connection_watchdog: Option<ExitConnectionWatchdog>,
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    pending_exit_readiness: Option<PendingExitReadiness>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    exit_data_path_validation_in_progress: bool,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    exit_data_path_probe_tx: mpsc::UnboundedSender<Result<ExitPathProbeReport>>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    exit_data_path_probe_rx: Option<mpsc::UnboundedReceiver<Result<ExitPathProbeReport>>>,
    pub(crate) tun_io: RuntimeTunIo,
    pub(crate) assigned_ip: Ipv6Addr,
    pub(crate) assigned_ips: VirtualIps,
    pub(crate) stats: StatsCollector,
    pub(crate) route_engine: SmartRouteEngine,
    pub(crate) traffic_policy_observer:
        crate::traffic_policy_runtime::TrafficPolicyObservationCollector,
    active_traffic_policy: Option<TrafficPolicy>,
    pub(crate) exit_node_manager: ExitNodeManager,
    #[allow(dead_code)]
    pub(crate) exit_proxy_server: crate::routing::honk_proxy::ExitProxyServer,
    pub(crate) honk_proxy: crate::routing::honk_proxy::HonkProxyBridge,
    pub(crate) honk_tun_rx: mpsc::Receiver<Vec<u8>>,
    pub(crate) exit_contribution_gate: ExitContributionGate,
    exit_selection_gate: ExitSelectionGate,
    exit_selection_blocked: bool,
    pub(crate) configured_exit_node: Option<String>,
    pub(crate) heartbeat_interval: tokio::time::Interval,
    pub(crate) config_path: String,
    pub(crate) config: ClientConfig,
    pub(crate) local_exit_enabled: bool,
    pub(crate) control_rx: mpsc::UnboundedReceiver<ipc::RuntimeCommand>,
    node_state: Option<NodeStateStore>,
    node_state_updates: Option<watch::Receiver<NodeSnapshot>>,
    file_member_directory_refresh_attempt: Mutex<Option<Instant>>,
    traffic_session: TrafficSessionSnapshot,
    local_exit_snapshot: Option<LocalExitCapabilitySnapshot>,
    local_exit_availability_report_interval: tokio::time::Interval,
    exit_contribution_member_refresh_task: Option<JoinHandle<()>>,
    exit_contribution_directory_updates: Option<mpsc::Receiver<ExitContributionDirectoryUpdate>>,
    pub(crate) ipc_task: Option<JoinHandle<()>>,
    pub(crate) config_reload_task: Option<JoinHandle<()>>,
    pub(crate) relay_reconnect_task: Option<JoinHandle<RelayReconnectOutcome>>,
    pub(crate) relay_grant_renewal_task: Option<JoinHandle<()>>,
    relay_reconnect_failures: u32,
    relay_reconnect_next_at: Option<Instant>,
    coordinator_takeover_wakeup: Option<mpsc::UnboundedSender<()>>,
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExitConnectionWatchdog {
    target: NodeId,
    deadline_unix_ms: u64,
    validation_trigger: RecoveryTrigger,
    validation_queued: bool,
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
#[derive(Debug, Clone)]
struct PendingExitReadiness {
    target: NodeId,
    nonce: [u8; 16],
    targets: Vec<RecoveryProbeTarget>,
    deadline: Instant,
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitConnectionWatchdogAction {
    Wait,
    Validate(RecoveryTrigger),
    TimedOut,
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
impl ExitConnectionWatchdog {
    fn new(
        target: NodeId,
        now_unix_ms: u64,
        connect_timeout_secs: u64,
        validation_trigger: RecoveryTrigger,
    ) -> Self {
        debug_assert!(matches!(
            validation_trigger,
            RecoveryTrigger::Manual | RecoveryTrigger::ExitMigration
        ));
        Self {
            target,
            deadline_unix_ms: now_unix_ms
                .saturating_add(connect_timeout_secs.saturating_mul(1_000)),
            validation_trigger,
            validation_queued: false,
        }
    }

    fn observe(
        &mut self,
        now_unix_ms: u64,
        session_established: bool,
    ) -> ExitConnectionWatchdogAction {
        if self.validation_queued {
            return ExitConnectionWatchdogAction::Wait;
        }
        if now_unix_ms >= self.deadline_unix_ms {
            self.validation_queued = true;
            return ExitConnectionWatchdogAction::TimedOut;
        }
        if session_established {
            self.validation_queued = true;
            return ExitConnectionWatchdogAction::Validate(self.validation_trigger);
        }
        ExitConnectionWatchdogAction::Wait
    }
}

impl ClientRuntime {
    async fn send_file_network_payload(&self, peer_ip: Ipv6Addr, payload: &[u8]) -> Result<()> {
        // Never await a potentially 5s relay send directly on the central
        // event loop (which would pause TUN/P2P/Relay reception and risk
        // bidirectional ingress deadlocks). Dispatch bounded async sends.
        static FILE_SEND_PERMITS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
            std::sync::OnceLock::new();
        let permits = FILE_SEND_PERMITS
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(64)))
            .clone();
        let permit = permits
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("文件网络发送队列拥塞，触发背压"))?;
        let p2p = self.p2p.clone();
        let fallback = self.fallback.clone();
        let stats = self.stats.clone();
        let src_ip = IpAddr::V6(self.assigned_ip);
        let dst_ip = IpAddr::V6(peer_ip);
        let payload = payload.to_vec();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) =
                send_payload_with_fallback(&p2p, fallback.as_ref(), &stats, src_ip, dst_ip, &payload)
                    .await
            {
                tracing::debug!(%dst_ip, "异步 File 网络发包失败: {error:#}");
            }
        });
        Ok(())
    }

    pub(crate) fn tun_name(&self) -> &str {
        self.tun_io.name()
    }

    pub(crate) fn nat_report(&self) -> &crate::p2p::punching::NatDetectionReport {
        &self.nat_report
    }

    pub(crate) fn p2p_candidates(&self) -> &[SocketAddr] {
        &self.p2p_candidates
    }

    pub(crate) async fn run_with_shutdown(
        &mut self,
        shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Result<Option<DisconnectReply>> {
        run_client_event_loop_with_shutdown(self, shutdown_rx).await
    }

    pub(crate) async fn shutdown(&mut self) -> RuntimeCleanupOutcome {
        shutdown_runtime(self).await
    }

    pub(crate) fn set_coordinator_takeover_wakeup(&mut self, sender: mpsc::UnboundedSender<()>) {
        self.coordinator_takeover_wakeup = Some(sender);
    }

    fn notify_coordinator_takeover_refresh(&self) {
        if let Some(sender) = &self.coordinator_takeover_wakeup {
            let _ = sender.send(());
        }
    }

    /// Bind Exit contribution enforcement to the same authoritative state that
    /// every UI consumes. Membership terms and the owner policy are copied only
    /// after validating the exact network/member identity; rosters are refreshed
    /// independently so a stale one fails closed without blocking packet flow.
    pub(crate) async fn attach_node_state(&mut self, state: NodeStateStore) {
        let snapshot = state.snapshot().await;
        self.node_state = Some(state.clone());
        self.local_exit_snapshot = Some(snapshot.local_exit.clone());
        self.apply_exit_contribution_snapshot(&snapshot).await;
        self.publish_traffic_session().await;

        let Some(network_id) = self.network_id.clone() else {
            self.node_state_updates = Some(state.subscribe());
            return;
        };
        self.report_local_exit_availability("initial_registration")
            .await;
        match (
            state.member_directory(&network_id).await,
            state.member_directory_received_at(&network_id).await,
        ) {
            (Some(directory), Some(received_at_unix_ms)) => {
                let selection_directory = directory.clone();
                if let Err(denial) = self
                    .exit_contribution_gate
                    .replace_member_directory(directory, received_at_unix_ms)
                {
                    tracing::warn!(
                        reason_code = denial.reason_code(),
                        "初始成员目录不能用于 Exit 贡献授权，已失败关闭"
                    );
                    self.exit_contribution_gate.clear_member_directory();
                }
                self.replace_exit_selection_directory(selection_directory, received_at_unix_ms)
                    .await;
            }
            _ => {
                self.exit_contribution_gate.clear_member_directory();
                self.handle_exit_selection_directory_unavailable(
                    "exit.selection.directory_unavailable",
                )
                .await;
            }
        }

        let (directory_tx, directory_rx) =
            mpsc::channel(EXIT_CONTRIBUTION_DIRECTORY_QUEUE_CAPACITY);
        self.exit_contribution_directory_updates = Some(directory_rx);
        self.exit_contribution_member_refresh_task =
            Some(tokio::spawn(run_exit_contribution_member_refresh(
                self.signaling.clone(),
                state.clone(),
                network_id,
                directory_tx,
            )));
        self.node_state_updates = Some(state.subscribe());
    }

    async fn report_local_exit_availability(&self, trigger: &'static str) {
        let Some(network_id) = self.network_id.clone() else {
            return;
        };
        let Some(snapshot) = self.local_exit_snapshot.as_ref() else {
            return;
        };
        let (available, reason_code) = local_exit_availability_report(snapshot);
        match self
            .signaling
            .send(SignalingMessage::ExitAvailabilityReport {
                network_id: network_id.clone(),
                available,
                reason_code: reason_code.map(str::to_owned),
            }) {
            Ok(()) => self.stats.record_signaling_sent().await,
            Err(error) => tracing::warn!(
                trigger,
                error = %error,
                "发送本机 Exit 可用性上报失败"
            ),
        }
        match self.signaling.send(SignalingMessage::ExitNodeRegionReport {
            network_id: network_id.clone(),
            region: self.config.exit_node.region.clone(),
        }) {
            Ok(()) => self.stats.record_signaling_sent().await,
            Err(error) => tracing::warn!(
                trigger,
                error = %error,
                "发送本机 Exit 归属地上报失败"
            ),
        }
        if let Some(state) = self.node_state.as_ref() {
            let snapshot = state.snapshot().await;
            let display_name = snapshot
                .identity
                .as_ref()
                .and_then(|id| id.display_name.clone());
            let avatar = snapshot.identity.as_ref().and_then(|id| id.avatar.clone());
            if let Err(error) = self
                .signaling
                .send(SignalingMessage::NodeDisplayNameReport { display_name })
            {
                tracing::debug!(
                    trigger,
                    error = %error,
                    "发送本机节点名称上报失败"
                );
            }
            if let Err(error) = self
                .signaling
                .send(SignalingMessage::NodeAvatarReport { avatar })
            {
                tracing::debug!(
                    trigger,
                    error = %error,
                    "发送本机节点头像上报失败"
                );
            }
            let resolved_name = snapshot
                .memberships
                .iter()
                .find(|m| m.network_id == network_id.as_str())
                .map(|m| m.network_name.as_str());
            let mut active_caps = std::collections::BTreeSet::new();
            let embedded = resolved_name.and_then(|name| {
                snapshot
                    .embedded_services
                    .iter()
                    .find(|service| service.network_name == name)
            });
            let network = resolved_name.and_then(|name| {
                snapshot
                    .networks
                    .iter()
                    .find(|entry| entry.name == name)
            });
            if embedded.is_some_and(|service| {
                service.status == crate::node::NodeEmbeddedServiceStatus::Running
            }) {
                active_caps.insert(fuckipv6_common::domain::CapabilityKind::Coordinator);
            }
            if embedded.is_some_and(|service| {
                service.relay_status == crate::node::NodeEmbeddedServiceStatus::Running
            }) || network
                .is_some_and(|entry| entry.roles.contains(&crate::node::NodeNetworkRole::Relay))
            {
                active_caps.insert(fuckipv6_common::domain::CapabilityKind::Relay);
            }
            if snapshot.local_exit.owner_exit_enabled
                || network.is_some_and(|entry| {
                    entry.roles.contains(&crate::node::NodeNetworkRole::ExitNode)
                })
            {
                active_caps.insert(fuckipv6_common::domain::CapabilityKind::Exit);
            }
            if snapshot.file_capability.network_id.as_ref() == Some(&network_id)
                && snapshot.file_capability.state == fuckipv6_common::domain::CapabilityState::Enabled
            {
                active_caps.insert(fuckipv6_common::domain::CapabilityKind::File);
            }
            if let Err(error) = self
                .signaling
                .send(SignalingMessage::NodeActiveCapabilitiesReport {
                    network_id,
                    capabilities: active_caps.into_iter().collect(),
                })
            {
                tracing::debug!(
                    trigger,
                    error = %error,
                    "发送本机活跃能力上报失败"
                );
            }
        }
    }

    async fn publish_traffic_session(&self) {
        let Some(state) = self.node_state.as_ref() else {
            return;
        };
        let exit_name = (self.traffic_session.state == TrafficProtectionState::Protected)
            .then(|| self.exit_selection_gate.current_exit_name())
            .flatten()
            .map(str::to_owned);
        state
            .set_traffic_session_with_exit(self.traffic_session.clone(), exit_name)
            .await;
    }

    fn block_exit_session(
        &mut self,
        failure: TrafficFailureKind,
        now_unix_ms: u64,
        reason_code: &'static str,
    ) {
        self.exit_selection_blocked = true;
        self.honk_proxy.set_exit_ip(None);
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
        {
            self.exit_connection_watchdog = None;
            self.pending_exit_readiness = None;
        }
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            self.exit_data_path_validation_in_progress = false;
        }
        self.exit_selection_gate.set_current_exit(None);
        self.exit_selection_gate.discard_pending_exit();
        if let Err(error) =
            self.traffic_session
                .enter_fail_closed(Some(failure), now_unix_ms.max(1), reason_code)
        {
            tracing::error!(
                error = %error,
                reason_code,
                "无法写入失败关闭的流量会话状态"
            );
        }
    }

    async fn enter_fail_closed(
        &mut self,
        failure: TrafficFailureKind,
        now_unix_ms: u64,
        reason_code: &'static str,
    ) {
        self.block_exit_session(failure, now_unix_ms, reason_code);
        self.restore_host_network(reason_code).await;
        self.publish_traffic_session().await;
    }

    async fn restore_host_network(&mut self, reason_code: &'static str) {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        if let Err(error) = self.route_manager.deactivate_global_proxy().await {
            tracing::error!(
                reason_code,
                error = %error,
                "失败关闭状态已写入，但恢复宿主网络失败；兜底路由与 DNS 所有权已保留以便重试"
            );
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let _ = reason_code;
    }

    async fn clear_exit_selection(&mut self, reason_code: &'static str) {
        self.exit_selection_gate.clear_member_directory();
        // Snapshot refreshes can repeatedly observe the same missing context.
        // Publishing an identical fail-closed transition would wake the state
        // subscriber, which observes the new revision and repeats this path.
        if traffic_session_already_failed_closed(&self.traffic_session, reason_code) {
            // A prior route/DNS restoration may have failed transiently. Keep
            // this idempotent path as a cleanup retry even when the traffic
            // state itself is already fail-closed.
            self.restore_host_network(reason_code).await;
            return;
        }
        self.enter_fail_closed(
            TrafficFailureKind::NetworkSelectionUnavailable,
            unix_time_ms(),
            reason_code,
        )
        .await;
    }

    /// A missing Exit directory is not by itself a traffic failure. Mesh-only
    /// networks never consult Exit authority, and proxy networks without an
    /// established/pending Exit can remain idle until packet admission asks for
    /// an authorized target (which then fails closed if evidence is missing).
    /// Once an Exit session exists, losing its authoritative directory must
    /// still terminate the session rather than continuing on stale permission.
    async fn handle_exit_selection_directory_unavailable(&mut self, reason_code: &'static str) {
        let had_exit_session = self.exit_selection_blocked
            || self.exit_selection_gate.current_exit().is_some()
            || self.exit_selection_gate.pending_exit().is_some()
            || matches!(
                self.traffic_session.state,
                TrafficProtectionState::Connecting
                    | TrafficProtectionState::Migrating
                    | TrafficProtectionState::Protected
                    | TrafficProtectionState::ExplicitDirectFallback
                    | TrafficProtectionState::FailClosed
            );
        self.exit_selection_gate.clear_member_directory();
        if exit_selection_directory_loss_requires_fail_closed(
            self.route_engine.routing_mode(),
            had_exit_session,
        ) && !traffic_session_already_failed_closed(&self.traffic_session, reason_code)
        {
            self.enter_fail_closed(
                TrafficFailureKind::NetworkSelectionUnavailable,
                unix_time_ms(),
                reason_code,
            )
            .await;
        }
    }

    fn intended_exit(&self) -> Option<NodeId> {
        self.exit_selection_gate
            .pending_exit()
            .or_else(|| self.exit_selection_gate.current_exit())
            .cloned()
    }

    fn arm_exit_connection_watchdog(
        &mut self,
        target: NodeId,
        now_unix_ms: u64,
        validation_trigger: RecoveryTrigger,
    ) {
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
        {
            if self
                .exit_connection_watchdog
                .as_ref()
                .is_some_and(|watchdog| watchdog.target == target)
            {
                return;
            }
            self.exit_connection_watchdog = Some(ExitConnectionWatchdog::new(
                target,
                now_unix_ms,
                self.config.p2p.connect_timeout,
                validation_trigger,
            ));
            self.exit_recovery_path = PathRecoveryState::Disconnected;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
        {
            let _ = target;
            if !self.recovery_trigger_tx.try_trigger(validation_trigger) {
                tracing::warn!(
                    diagnostic_id = "recovery.trigger_queue_unavailable",
                    "Exit 验证无法排队，数据平面已失败关闭"
                );
                self.block_exit_session(
                    TrafficFailureKind::ConnectionTimeout,
                    now_unix_ms,
                    "traffic.session.validation_schedule_failed",
                );
            }
        }
    }

    async fn begin_exit_migration(
        &mut self,
        to: NodeId,
        now_unix_ms: u64,
        reason_code: &'static str,
    ) {
        self.honk_proxy.set_exit_ip(None);
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
        {
            self.pending_exit_readiness = None;
        }
        if let Some(pending) = self.exit_selection_gate.pending_exit() {
            if pending != &to {
                self.enter_fail_closed(
                    TrafficFailureKind::ExitUnavailable,
                    now_unix_ms,
                    "exit.selection.migration_target_conflict",
                )
                .await;
                return;
            }
            self.arm_exit_connection_watchdog(
                pending.clone(),
                now_unix_ms,
                RecoveryTrigger::ExitMigration,
            );
            self.exit_selection_blocked = true;
            if self.traffic_session.state != TrafficProtectionState::Migrating {
                if let Err(error) =
                    self.traffic_session
                        .begin_recovery(true, now_unix_ms.max(1), reason_code)
                {
                    tracing::error!(error = %error, "无法写入 Exit 迁移状态");
                    self.enter_fail_closed(
                        TrafficFailureKind::ExitUnavailable,
                        now_unix_ms,
                        "exit.selection.migration_state_failed",
                    )
                    .await;
                    return;
                }
            }
            self.publish_traffic_session().await;
            return;
        }

        if !self.exit_selection_gate.begin_pending_exit(to.clone()) {
            self.enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                now_unix_ms,
                "exit.selection.migration_target_unavailable",
            )
            .await;
            return;
        }
        self.exit_selection_blocked = true;
        if let Err(error) =
            self.traffic_session
                .begin_recovery(true, now_unix_ms.max(1), reason_code)
        {
            tracing::error!(error = %error, "无法写入 Exit 迁移状态");
            self.enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                now_unix_ms,
                "exit.selection.migration_state_failed",
            )
            .await;
            return;
        }
        self.arm_exit_connection_watchdog(to, now_unix_ms, RecoveryTrigger::ExitMigration);
        self.publish_traffic_session().await;
    }

    async fn begin_exit_recovery(&mut self, trigger: RecoveryTrigger, now_unix_ms: u64) -> bool {
        self.honk_proxy.set_exit_ip(None);
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
        {
            self.pending_exit_readiness = None;
        }
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            self.exit_data_path_validation_in_progress = false;
            // Exit data-path validation requires `!global_proxy_active` so only
            // the marked probe enters TUN while ordinary host traffic is not
            // blackholed behind `exit_selection_blocked`. Deactivate global
            // proxy cleanly before re-validating on NetworkChanged / SleepWake
            // / Manual / ExitMigration / RelayDisconnected.
            if self.route_manager.global_proxy_active() {
                if let Err(error) = self.route_manager.deactivate_global_proxy().await {
                    tracing::error!(
                        trigger = ?trigger,
                        error = %error,
                        "进入 Exit 恢复前停用全局代理路由失败，进入失败关闭"
                    );
                    self.enter_fail_closed(
                        trigger
                            .failure_kind()
                            .unwrap_or(TrafficFailureKind::ConnectionTimeout),
                        now_unix_ms,
                        "recovery.deactivate_global_proxy_failed",
                    )
                    .await;
                    return false;
                }
            }
        }
        self.exit_selection_blocked = true;
        let migrating = self.exit_selection_gate.current_exit().is_some()
            && self.exit_selection_gate.pending_exit().is_some();
        if let Err(error) = self.traffic_session.begin_recovery(
            migrating,
            now_unix_ms.max(1),
            recovery_started_reason_code(trigger),
        ) {
            tracing::error!(error = %error, "无法写入恢复中的流量会话状态");
            self.enter_fail_closed(
                trigger
                    .failure_kind()
                    .unwrap_or(TrafficFailureKind::ConnectionTimeout),
                now_unix_ms,
                "recovery.state_transition_failed",
            )
            .await;
            return false;
        }
        self.publish_traffic_session().await;
        true
    }

    async fn apply_exit_contribution_snapshot(&mut self, snapshot: &NodeSnapshot) {
        self.exit_contribution_gate
            .replace_policy(snapshot.access_control.local_policy.clone());

        let Some(network_id) = self.network_id.clone() else {
            self.exit_contribution_gate.clear_network_context();
            self.exit_contribution_gate.clear_member_directory();
            self.clear_exit_selection("exit.selection.network_context_missing")
                .await;
            return;
        };
        let local_node_id = NodeId::from_public_key(&self.identity.public_key());
        if local_membership_relationship_is_revoked(snapshot, &network_id, &local_node_id) {
            self.exit_contribution_gate.clear_network_context();
            self.exit_contribution_gate.clear_member_directory();
            let already_revoked = self.traffic_session.state == TrafficProtectionState::FailClosed
                && self.traffic_session.reason_code.as_deref()
                    == Some("exit.selection.authorization_revoked");
            if !already_revoked {
                tracing::warn!(
                    network_id = %network_id,
                    "成员关系已明确撤权，终止本机 Exit 授权"
                );
                self.clear_exit_selection("exit.selection.authorization_revoked")
                    .await;
            }
            return;
        }

        match exit_contribution_context_from_snapshot(snapshot, &network_id, &local_node_id) {
            Some(context) => {
                let restored = !self.exit_contribution_gate.has_network_context();
                self.exit_contribution_gate.replace_network_context(context);
                if restored {
                    tracing::debug!(
                        network_id = %network_id,
                        "本机 Exit 贡献授权上下文已就绪或恢复"
                    );
                }
            }
            None => {
                if self.exit_contribution_gate.has_network_context() {
                    tracing::warn!(
                        network_id = %network_id,
                        "本机 Exit 贡献授权证据暂时不可用，已清空贡献上下文"
                    );
                } else {
                    tracing::debug!(
                        network_id = %network_id,
                        "本机 Exit 贡献授权上下文尚未就绪"
                    );
                }
                self.exit_contribution_gate.clear_network_context();
            }
        }
    }

    async fn replace_exit_selection_directory(
        &mut self,
        directory: NetworkMemberDirectory,
        received_at_unix_ms: u64,
    ) {
        match self
            .exit_selection_gate
            .replace_member_directory(directory, received_at_unix_ms)
        {
            Ok(update) => {
                if update == crate::routing::ExitSelectionDirectoryUpdate::Applied {
                    self.exit_selection_blocked = false;
                    self.reconcile_exit_selection(unix_time_ms()).await;
                    self.ensure_exit_session_started(unix_time_ms(), false)
                        .await;
                }
            }
            Err(denial) => {
                tracing::warn!(
                    reason_code = denial.reason_code(),
                    "成员目录不能用于管理员 Exit 选择授权，已清理 Exit 选择会话"
                );
                self.handle_exit_selection_directory_unavailable(
                    "exit.selection.directory_rejected",
                )
                .await;
            }
        }
    }

    async fn reconcile_exit_selection(&mut self, _now_unix_ms: u64) {
        // 策略系统已移除：已建立的 Exit 会话由用户开关与链路健康直接决定，
        // 不再因目录刷新或策略变更而强制 fail_closed 掐断正常连接。
    }

    async fn requested_exit_node_id(&self) -> Option<NodeId> {
        self.p2p
            .resolve_exit_node_id(self.configured_exit_node.as_deref())
            .await
    }

    /// Reset all active/pending Exit session state back to idle (e.g. when
    /// switching back to `MeshOnly` or before activating a newly chosen Exit).
    fn reset_exit_session_for_idle(&mut self) {
        self.honk_proxy.set_exit_ip(None);
        self.exit_selection_blocked = false;
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
        {
            self.exit_connection_watchdog = None;
            self.pending_exit_readiness = None;
        }
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            self.exit_data_path_validation_in_progress = false;
        }
        self.exit_selection_gate.set_current_exit(None);
        self.exit_selection_gate.discard_pending_exit();
        self.traffic_session = TrafficSessionSnapshot::default();
    }

    /// Proactively select an authorized Exit and arm the connection watchdog
    /// when proxy mode is enabled so activation does not deadlock waiting for
    /// host packets to enter TUN before global routes are installed.
    async fn ensure_exit_session_started(
        &mut self,
        now_unix_ms: u64,
        fail_closed_on_missing: bool,
    ) {
        if self.route_engine.routing_mode() == fuckipv6_common::RoutingMode::MeshOnly {
            return;
        }
        if self.exit_selection_blocked
            || self.exit_selection_gate.current_exit().is_some()
            || self.exit_selection_gate.pending_exit().is_some()
        {
            return;
        }
        let requested = self.requested_exit_node_id().await;
        if requested.is_none()
            && self
                .configured_exit_node
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            && !fail_closed_on_missing
        {
            // Configured exit peer may not have arrived from signaling yet;
            // retry automatically once `PeersUpsert` / directory update arrives.
            return;
        }
        match self
            .exit_selection_gate
            .select_for_session(now_unix_ms, requested.as_ref())
        {
            Ok(selected) => {
                tracing::debug!(
                    exit = %selected,
                    requested = ?requested,
                    "管理员 Exit 策略为新会话选定出口，等待恢复验证"
                );
                if !self
                    .exit_selection_gate
                    .begin_pending_exit(selected.clone())
                {
                    self.enter_fail_closed(
                        TrafficFailureKind::ExitUnavailable,
                        now_unix_ms,
                        "exit.selection.pending_target_conflict",
                    )
                    .await;
                    return;
                }
                self.exit_selection_blocked = true;
                if let Err(error) = self
                    .traffic_session
                    .set_connecting(now_unix_ms.max(1), "traffic.session.exit_selected")
                {
                    tracing::error!(error = %error, "无法写入 Exit 连接状态");
                    self.enter_fail_closed(
                        TrafficFailureKind::ConnectionTimeout,
                        now_unix_ms,
                        "traffic.session.connecting_state_failed",
                    )
                    .await;
                    return;
                }
                self.arm_exit_connection_watchdog(
                    selected,
                    now_unix_ms,
                    RecoveryTrigger::Manual,
                );
                self.publish_traffic_session().await;
            }
            Err(denial) => {
                if !fail_closed_on_missing {
                    tracing::debug!(
                        reason_code = denial.reason_code(),
                        requested = ?requested,
                        "暂未就绪可用 Exit，等待成员目录或节点上线后重试"
                    );
                    return;
                }
                tracing::warn!(
                    reason_code = denial.reason_code(),
                    requested = ?requested,
                    "没有可证明授权的新 Exit 会话，数据平面失败关闭"
                );
                self.enter_fail_closed(
                    TrafficFailureKind::NetworkSelectionUnavailable,
                    now_unix_ms,
                    "exit.selection.no_authorized_exit",
                )
                .await;
            }
        }
    }

    /// Return the one administrator-authorized Exit for this packet. Packet
    /// admission is allowed only after recovery has produced complete evidence
    /// for the current Exit. A pending migration never promotes its target here.
    async fn exit_for_packet(&mut self, now_unix_ms: u64) -> Option<NodeId> {
        if self.route_engine.routing_mode() == fuckipv6_common::RoutingMode::MeshOnly {
            return None;
        }
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        if self.exit_data_path_validation_in_progress {
            let current_exit = self.exit_selection_gate.current_exit().cloned();
            let pending_target = self
                .pending_exit_readiness
                .as_ref()
                .map(|pending| &pending.target);
            if exit_probe_packet_admission_allowed(
                self.traffic_session.state,
                self.exit_data_path_validation_in_progress,
                self.route_manager.global_proxy_active(),
            ) && current_exit.as_ref() == pending_target
            {
                return current_exit;
            }
            return None;
        }
        if self.exit_selection_blocked || self.exit_selection_gate.pending_exit().is_some() {
            return None;
        }
        if let Some(current_exit) = self.exit_selection_gate.current_exit().cloned() {
            if exit_packet_admission_allowed(
                self.exit_selection_blocked,
                self.exit_selection_gate.pending_exit().is_some(),
                self.traffic_session.state,
            ) {
                return Some(current_exit);
            }
            return None;
        }

        self.ensure_exit_session_started(now_unix_ms, true).await;
        None
    }
}

/// Packet admission is deliberately narrower than "a target was selected": an
/// active recovery or migration must close the data plane even while the
/// previous Exit identity is still retained for diagnosis.
fn exit_packet_admission_allowed(
    blocked: bool,
    migration_pending: bool,
    state: TrafficProtectionState,
) -> bool {
    !blocked && !migration_pending && state.may_carry_traffic()
}

/// The marked data-path probe is the only traffic admitted while connecting.
/// It remains isolated by a dedicated fwmark rule; ordinary host traffic is
/// still not intercepted until `activate_global_proxy` succeeds.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn exit_probe_packet_admission_allowed(
    state: TrafficProtectionState,
    validation_in_progress: bool,
    global_proxy_active: bool,
) -> bool {
    validation_in_progress
        && !global_proxy_active
        && matches!(
            state,
            TrafficProtectionState::Connecting | TrafficProtectionState::Migrating
        )
}

impl Drop for ClientRuntime {
    fn drop(&mut self) {
        self.signaling.shutdown();
        abort_task(&self.ipc_task);
        abort_task(&self.config_reload_task);
        self.tun_io.abort_reader();
        abort_task(&self.relay_reconnect_task);
        abort_task(&self.relay_grant_renewal_task);
        abort_task(&self.exit_contribution_member_refresh_task);
        self.recovery_events.shutdown();
        if self.embedded_network.is_some() {
            self.p2p.request_shutdown();
        }
    }
}

#[derive(Debug)]
struct ExitContributionDirectoryUpdate {
    directory: Option<NetworkMemberDirectory>,
    received_at_unix_ms: Option<u64>,
}

async fn run_exit_contribution_member_refresh(
    signaling: Arc<SignalingClient>,
    state: NodeStateStore,
    network_id: NetworkId,
    updates: mpsc::Sender<ExitContributionDirectoryUpdate>,
) {
    loop {
        let update = match signaling.list_network_members(network_id.clone()).await {
            Ok(directory) => {
                state.set_member_directory(directory.clone()).await;
                ExitContributionDirectoryUpdate {
                    directory: Some(directory),
                    received_at_unix_ms: state.member_directory_received_at(&network_id).await,
                }
            }
            Err(error) => {
                state.clear_member_directory(&network_id).await;
                tracing::warn!(
                    network_id = %network_id,
                    error = %error,
                    "刷新成员目录失败，Exit 贡献授权已失败关闭"
                );
                ExitContributionDirectoryUpdate {
                    directory: None,
                    received_at_unix_ms: None,
                }
            }
        };
        if updates.send(update).await.is_err() {
            return;
        }
        sleep(EXIT_CONTRIBUTION_MEMBER_REFRESH_INTERVAL).await;
    }
}

fn exit_contribution_context_from_snapshot(
    snapshot: &NodeSnapshot,
    network_id: &NetworkId,
    local_node_id: &NodeId,
) -> Option<ExitContributionNetworkContext> {
    let membership = snapshot.memberships.iter().find(|membership| {
        membership.network_id == network_id.as_str() && membership.node_id == local_node_id.as_str()
    })?;
    if !membership.state.can_access_network_resources() {
        return None;
    }
    let terms = membership.current_terms.as_ref()?;
    let terms_hash = terms.content_hash().ok()?;
    Some(ExitContributionNetworkContext {
        mode: terms.exit_contribution_mode,
        policy_revision: terms.network_policy_revision,
        terms_hash,
        policy_confirmation_required: membership.policy_confirmation_required,
    })
}

/// Startup and shutdown traverse non-access membership states (`accepted`,
/// `key_ready`, `connecting`). Missing evidence and those transient states are
/// not authorization revocations. Only an explicit withdrawal removes the
/// local authority.
fn local_membership_relationship_is_revoked(
    snapshot: &NodeSnapshot,
    network_id: &NetworkId,
    local_node_id: &NodeId,
) -> bool {
    let membership = snapshot.memberships.iter().find(|membership| {
        membership.network_id == network_id.as_str() && membership.node_id == local_node_id.as_str()
    });
    membership.is_some_and(|membership| {
        matches!(
            membership.state,
            MembershipState::Leaving
                | MembershipState::Left
                | MembershipState::Rejected
                | MembershipState::Suspended
                | MembershipState::Cancelled
        )
    })
}

fn exit_selection_directory_loss_requires_fail_closed(
    mode: fuckipv6_common::RoutingMode,
    had_exit_session: bool,
) -> bool {
    mode != fuckipv6_common::RoutingMode::MeshOnly && had_exit_session
}

fn traffic_session_already_failed_closed(
    session: &TrafficSessionSnapshot,
    reason_code: &str,
) -> bool {
    session.state == TrafficProtectionState::FailClosed
        && session.reason_code.as_deref() == Some(reason_code)
}

pub(crate) struct RuntimeObservability {
    pub(crate) state: Option<NodeStateStore>,
    pub(crate) failover_audit: Option<Arc<OwnerSecurityAudit>>,
}

pub(crate) struct RuntimeExtensions {
    pub(crate) file_runtime: Option<crate::file_share::FileRuntime>,
    pub(crate) observability: RuntimeObservability,
    /// None retains native TUN creation; mobile hosts inject an external device.
    pub(crate) packet_device: Option<Box<dyn PacketDevice>>,
    pub(crate) embedded: Option<crate::embedded::EmbeddedContext>,
}

struct InitializingP2p {
    engine: Option<P2pEngine>,
    embedded: Option<crate::embedded::EmbeddedContext>,
}

impl Drop for InitializingP2p {
    fn drop(&mut self) {
        if let Some(engine) = self.engine.take() {
            engine.request_shutdown();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let task = runtime.spawn(async move { engine.shutdown().await });
                if let Some(context) = &self.embedded {
                    context
                        .initialization_cleanup
                        .lock()
                        .expect("initialization cleanup poisoned")
                        .push(task);
                }
            }
        }
    }
}

pub(crate) async fn prepare_client_runtime_ext(
    config_path: &str,
    mut config: ClientConfig,
    network_id: Option<NetworkId>,
    network_name: Option<&str>,
    local_exit_enabled: bool,
    enable_ipc: bool,
    extensions: RuntimeExtensions,
) -> Result<ClientRuntime> {
    let RuntimeExtensions {
        file_runtime,
        observability,
        packet_device,
        embedded,
    } = extensions;
    #[cfg(target_os = "macos")]
    anyhow::ensure!(
        config.routing.mode == fuckipv6_common::RoutingMode::MeshOnly,
        "macOS 目前只支持 MeshOnly；全局路由与 DNS 适配尚未接入"
    );
    // Linux's full runtime also owns host routes/firewall state. P1 exposes
    // packet I/O there but does not treat an external device name as a host link.
    #[cfg(target_os = "linux")]
    if embedded.is_some() {
        return Err(crate::embedded::PlatformError(NodeProblem::new(
            NodeProblemCode::Unsupported,
            "Embedded packet I/O requires an external Linux route adapter",
        ))
        .into());
    }
    #[cfg(target_os = "linux")]
    anyhow::ensure!(
        packet_device.is_none(),
        "External packet device injection into Linux host route management is not supported"
    );
    let RuntimeObservability {
        state: node_state,
        failover_audit,
    } = observability;
    config.tun.name = crate::multi_network::derive_tun_name(network_name, &config.tun.name);
    let file_store_root = match &embedded {
        Some(context) => context.storage_root.clone(),
        None => ConfigManager::new()?.config_dir().to_path_buf(),
    };

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    crate::routing::doh_dns::DohDnsGuard::restore_stale_host_configuration()
        .context("恢复上次异常退出遗留的 DNS 配置失败")?;

    let identity = load_identity(&config)?;
    let exit_contribution_gate = ExitContributionGate::new(
        NodeId::from_public_key(&identity.public_key()),
        network_id.clone(),
    );
    let exit_selection_gate = ExitSelectionGate::new(
        NodeId::from_public_key(&identity.public_key()),
        network_id.clone(),
    );
    let relay_identity = identity.clone();

    let (p2p, nat_report, p2p_candidates) = create_p2p_engine(&config).await?;
    let mut initializing_p2p = InitializingP2p {
        engine: Some(p2p.clone()),
        embedded: embedded.clone(),
    };
    p2p.set_identity(identity.clone()).await;
    let signaling = Arc::new(
        connect_signaling(&config, identity, &p2p, &nat_report, p2p_candidates.clone()).await?,
    );
    p2p.set_control_signaling(signaling.clone()).await;
    let assigned_ips = wait_for_assigned_ips(&signaling).await?;
    let assigned_ip = assigned_ips.primary_ipv6();
    configure_local_ips(&p2p, &assigned_ips).await;
    let relay_selection = Arc::new(RwLock::new(RelaySelectionTracker::default()));
    let initial_node_snapshot = match node_state.as_ref() {
        Some(state) => Some(state.snapshot().await),
        None => None,
    };
    let relay = match assigned_ips.relay_ipv6() {
        Some(relay_ip) => {
            connect_quic_relay(
                signaling.as_ref(),
                &relay_identity,
                relay_ip,
                network_id.as_ref(),
                initial_node_snapshot.as_ref(),
                relay_selection.as_ref(),
            )
            .await
        }
        None => None,
    };
    let native_packet_device = packet_device.is_none() && embedded.is_none();
    let (mut tun, embedded_network) = match &embedded {
        Some(context) => {
            let network = context
                .platform
                .open_network(crate::embedded::EmbeddedNetworkRequest {
                    network_name: network_name.unwrap_or("default").to_owned(),
                    assigned_ips: assigned_ips.clone(),
                    config: config.clone(),
                    transport_addr: p2p.local_addr(),
                    dns_servers: context.dns_servers.clone(),
                })
                .await
                .map_err(crate::embedded::PlatformError)?;
            let tun = create_packet_device(&config, &assigned_ips, Some(network.device)).await?;
            (tun, Some(network.lease))
        }
        None => (
            create_packet_device(&config, &assigned_ips, packet_device).await?,
            None,
        ),
    };
    #[cfg(target_os = "linux")]
    let mut tun = tun;
    let mut route_engine = SmartRouteEngine::new(config.routing.mode);
    route_engine.set_virtual_networks(
        parse_optional_ipv6_cidr(
            config.network.virtual_network.as_deref(),
            "network.virtual_network",
        )?,
        Some(virtual_ipv4_network_for(&assigned_ips)?),
    );
    for cidr in parse_cidr_list(&config.routing.direct_cidrs, "routing.direct_cidrs")? {
        route_engine.add_direct_cidr(cidr);
    }
    for cidr in parse_cidr_list(&config.routing.proxy_cidrs, "routing.proxy_cidrs")? {
        route_engine.add_proxy_cidr(cidr);
    }
    let effective_exit_enabled = local_exit_effective(local_exit_enabled, config.exit_node.enabled);
    let mut effective_exit_config = config.exit_node.clone();
    effective_exit_config.enabled = effective_exit_enabled;
    let exit_node_manager = ExitNodeManager::new(effective_exit_config.clone());
    let configured_exit_node = config.routing.exit_node.clone();
    #[cfg(target_os = "linux")]
    let (route_manager, exit_forwarder, peer_route_manager) = {
        let mut virtual_cidrs = Vec::new();
        if let Some(network) = parse_optional_ipv6_cidr(
            config.network.virtual_network.as_deref(),
            "network.virtual_network",
        )? {
            virtual_cidrs.push(IpNet::V6(network));
        }
        virtual_cidrs.push(IpNet::V4(virtual_ipv4_network_for(&assigned_ips)?));

        let direct_cidrs = parse_cidr_list(&config.routing.direct_cidrs, "routing.direct_cidrs")?;
        let proxy_cidrs = parse_cidr_list(&config.routing.proxy_cidrs, "routing.proxy_cidrs")?;
        let mut control_endpoints = Vec::new();
        if config.routing.mode != fuckipv6_common::RoutingMode::MeshOnly {
            control_endpoints.extend(resolve_websocket_endpoints(&config.coordinator_url).await?);
        }
        control_endpoints.extend(
            signaling
                .relay_endpoints()
                .await
                .into_iter()
                .map(|endpoint| endpoint.addr),
        );
        for peer in signaling.known_peers().await {
            control_endpoints.extend(peer.endpoints);
        }

        let mut manager = match LinuxRouteManager::install(
            config.routing.mode,
            tun.name(),
            &assigned_ips,
            &virtual_cidrs,
            &direct_cidrs,
            &proxy_cidrs,
            &control_endpoints,
        )
        .await
        {
            Ok(manager) => manager,
            Err(error) => {
                signaling.shutdown();
                if let Some(relay) = relay.as_ref() {
                    relay.client.close().await;
                }
                let _ = tun.close().await;
                return Err(error).context("安装 Linux 代理路由失败");
            }
        };

        for peer in signaling.known_peers().await {
            if let Err(error) = manager
                .add_peer_bypasses(&peer.client_id, &peer.endpoints)
                .await
            {
                let _ = manager.rollback().await;
                signaling.shutdown();
                if let Some(relay) = relay.as_ref() {
                    relay.client.close().await;
                }
                let _ = tun.close().await;
                return Err(error).context("安装节点物理网络旁路失败");
            }
        }
        let exit_forwarder = if !kernel_forwarder_available() {
            Ok(None)
        } else if effective_exit_enabled {
            LinuxExitForwarder::install(&effective_exit_config, tun.name()).await
        } else {
            LinuxExitForwarder::purge_stale(tun.name())
                .await
                .map(|()| None)
        };
        let mut exit_forwarder = match exit_forwarder {
            Ok(forwarder) => forwarder,
            Err(error) => {
                let _ = manager.rollback().await;
                signaling.shutdown();
                if let Some(relay) = relay.as_ref() {
                    relay.client.close().await;
                }
                let _ = tun.close().await;
                return Err(error).context("准备 Exit Node 内核转发失败");
            }
        };

        let mut peer_route_manager = LinuxPeerRouteManager::new(tun.name());
        for peer in signaling.known_peers().await {
            if let Err(error) = peer_route_manager
                .sync_peer(&peer.client_id, &peer.virtual_ips)
                .await
            {
                let _ = peer_route_manager
                    .rollback_within(Duration::from_secs(2))
                    .await;
                if let Some(forwarder) = exit_forwarder.as_mut() {
                    let _ = forwarder.rollback_within(Duration::from_secs(2)).await;
                }
                let _ = manager.rollback().await;
                signaling.shutdown();
                if let Some(relay) = relay.as_ref() {
                    relay.client.close().await;
                }
                let _ = tun.close().await;
                return Err(error).with_context(|| {
                    format!("安装节点 {} 的虚拟地址精确定向路由失败", peer.client_id)
                });
            }
        }
        (manager, exit_forwarder, peer_route_manager)
    };

    #[cfg(target_os = "windows")]
    let (route_manager, peer_route_manager) = {
        let mut virtual_cidrs = Vec::new();
        if let Some(network) = parse_optional_ipv6_cidr(
            config.network.virtual_network.as_deref(),
            "network.virtual_network",
        )? {
            virtual_cidrs.push(IpNet::V6(network));
        }
        virtual_cidrs.push(IpNet::V4(virtual_ipv4_network_for(&assigned_ips)?));

        let direct_cidrs = parse_cidr_list(&config.routing.direct_cidrs, "routing.direct_cidrs")?;
        let proxy_cidrs = parse_cidr_list(&config.routing.proxy_cidrs, "routing.proxy_cidrs")?;
        let mut control_endpoints = Vec::new();
        if config.routing.mode != fuckipv6_common::RoutingMode::MeshOnly {
            control_endpoints.extend(resolve_websocket_endpoints(&config.coordinator_url).await?);
        }
        control_endpoints.extend(
            signaling
                .relay_endpoints()
                .await
                .into_iter()
                .map(|endpoint| endpoint.addr),
        );
        for peer in signaling.known_peers().await {
            control_endpoints.extend(peer.endpoints);
        }

        let mut manager = match LinuxRouteManager::install(
            config.routing.mode,
            tun.name(),
            &assigned_ips,
            &virtual_cidrs,
            &direct_cidrs,
            &proxy_cidrs,
            &control_endpoints,
        )
        .await
        {
            Ok(manager) => manager,
            Err(error) => {
                signaling.shutdown();
                if let Some(relay) = relay.as_ref() {
                    relay.client.close().await;
                }
                let _ = tun.close().await;
                return Err(error).context("安装 Windows 代理路由失败");
            }
        };

        for peer in signaling.known_peers().await {
            if let Err(error) = manager
                .add_peer_bypasses(&peer.client_id, &peer.endpoints)
                .await
            {
                let _ = manager.rollback().await;
                signaling.shutdown();
                if let Some(relay) = relay.as_ref() {
                    relay.client.close().await;
                }
                let _ = tun.close().await;
                return Err(error).context("安装节点物理网络旁路失败");
            }
        }

        let mut peer_route_manager = LinuxPeerRouteManager::new(tun.name());
        for peer in signaling.known_peers().await {
            if let Err(error) = peer_route_manager
                .sync_peer(&peer.client_id, &peer.virtual_ips)
                .await
            {
                let _ = peer_route_manager
                    .rollback_within(Duration::from_secs(2))
                    .await;
                let _ = manager.rollback().await;
                signaling.shutdown();
                if let Some(relay) = relay.as_ref() {
                    relay.client.close().await;
                }
                let _ = tun.close().await;
                return Err(error).with_context(|| {
                    format!("安装节点 {} 的虚拟地址精确定向路由失败", peer.client_id)
                });
            }
        }
        (manager, peer_route_manager)
    };

    // 创建性能统计收集器
    let stats = StatsCollector::new();
    let (recovery_events, recovery_trigger_tx) = if embedded.is_some() {
        RuntimeRecoveryEvents::without_os_watcher()
    } else {
        RuntimeRecoveryEvents::spawn()
    };
    let relay_state = match failover_audit {
        Some(audit) => {
            let actor = NodeId::from_public_key(&relay_identity.public_key());
            let sink = spawn_relay_failover_audit_worker(
                audit,
                node_state.clone(),
                actor,
                network_id.clone(),
            );
            RelayState::with_recovery_and_failover_audit(recovery_trigger_tx.clone(), sink)
        }
        None => RelayState::with_recovery_trigger_sender(recovery_trigger_tx.clone()),
    };
    let fallback: Arc<dyn FallbackTransport> = Arc::new(RuntimeFallbackTransport::new(
        signaling.clone(),
        relay_state.clone(),
        relay_selection.clone(),
    ));
    let outbound = OutboundDispatcher::new(
        Arc::new(P2pOutboundTransport::new(
            p2p.clone(),
            fallback.clone(),
            stats.clone(),
        )),
        relay_state,
    );
    if let Some(relay) = relay {
        if let Err(relay) = outbound
            .install_relay(
                relay.client,
                relay.relay_id,
                relay.provider_node_id,
                relay.endpoint,
            )
            .await
        {
            relay.close().await;
        }
    }
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let (exit_data_path_probe_tx, exit_data_path_probe_rx) = mpsc::unbounded_channel();

    tracing::info!("性能监控已启用");

    let tasks = if embedded.is_some() {
        RuntimeTasks {
            ipc_task: None,
            config_reload_task: None,
        }
    } else {
        spawn_runtime_tasks_ext(
            config_path,
            &config,
            &p2p,
            &stats,
            assigned_ip,
            enable_ipc,
            Some(control_tx),
        )
    };

    // 主事件循环
    let mut heartbeat_interval =
        tokio::time::interval(Duration::from_secs(config.p2p.heartbeat_interval));
    heartbeat_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    tracing::info!(
        "客户端启动就绪: 网络 [{}] 接口: {}",
        network_name.unwrap_or("default"),
        config.tun.name
    );

    let tun_io = RuntimeTunIo::new(&config, &assigned_ips, tun, &stats, native_packet_device);
    let mut exit_proxy_virtual_cidrs = Vec::new();
    if let Ok(Some(network)) = parse_optional_ipv6_cidr(
        config.network.virtual_network.as_deref(),
        "network.virtual_network",
    ) {
        exit_proxy_virtual_cidrs.push(IpNet::V6(network));
    }
    if let Ok(v4_net) = virtual_ipv4_network_for(&assigned_ips) {
        exit_proxy_virtual_cidrs.push(IpNet::V4(v4_net));
    }
    let exit_proxy_authorizer = Arc::new(
        crate::routing::honk_proxy::exit_server::ExitProxyAuthorizer::new(
            exit_node_manager.enabled_flag(),
            exit_node_manager.draining_flag(),
            exit_node_manager.allow_lan_access_flag(),
            exit_node_manager.allowed_clients_handle(),
            exit_node_manager.session_cancel(),
            p2p.clone(),
            exit_contribution_gate.clone(),
            exit_proxy_virtual_cidrs,
            assigned_ips.clone(),
        ),
    );
    let exit_proxy_server = crate::routing::honk_proxy::ExitProxyServer::start(
        assigned_ips.clone(),
        exit_proxy_authorizer,
    )
    .await;
    let (honk_tun_tx, honk_tun_rx) = mpsc::channel::<Vec<u8>>(4096);
    let honk_proxy = crate::routing::honk_proxy::HonkProxyBridge::start(
        config.tun.mtu,
        honk_tun_tx,
    );
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    let relay_recovery_path = if outbound.relay_handle().await.is_some() {
        PathRecoveryState::Connected
    } else {
        PathRecoveryState::Disconnected
    };
    let file_network = file_runtime
        .as_ref()
        .map(|runtime| FileNetworkDataPlane::new(runtime.clone()));
    let local_node_id = NodeId::from_public_key(&relay_identity.public_key_bytes());
    let file_origin_store = FileOriginStore::at(
        &file_store_root,
        network_id
            .as_ref()
            .map(NetworkId::as_str)
            .unwrap_or("default"),
    );
    let mut file_origin = FileNetworkOrigin::with_store(local_node_id, file_origin_store);
    if let Err(error) = file_origin.restore_paused(unix_time_ms()) {
        tracing::warn!(error = %error, "恢复暂停的 File 续传失败，已忽略本地续传日志");
    }
    let runtime = ClientRuntime {
        embedded_network,
        signaling,
        p2p,
        fallback,
        file_network,
        file_origin,
        file_browser: FileNetworkBrowser::new(),
        file_transfer_status: FileTransferStatusCache::new(),
        identity: relay_identity,
        network_id,
        outbound,
        relay_selection,
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        route_manager,
        #[cfg(target_os = "linux")]
        exit_forwarder,
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        peer_route_manager,
        #[cfg(target_os = "linux")]
        exit_drain_deadline: None,
        local_exit_runtime_problem: None,
        recovery_events,
        recovery_trigger_tx,
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
        exit_recovery_path: PathRecoveryState::Unknown,
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
        relay_recovery_path,
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
        exit_connection_watchdog: None,
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
        pending_exit_readiness: None,
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        exit_data_path_validation_in_progress: false,
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        exit_data_path_probe_tx,
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        exit_data_path_probe_rx: Some(exit_data_path_probe_rx),
        tun_io,
        assigned_ip,
        assigned_ips,
        stats,
        route_engine,
        traffic_policy_observer: {
            let mut observer =
                crate::traffic_policy_runtime::TrafficPolicyObservationCollector::new();
            observer.activate(unix_time_ms());
            observer
        },
        active_traffic_policy: None,
        exit_node_manager,
        exit_proxy_server,
        honk_proxy,
        honk_tun_rx,
        exit_contribution_gate,
        exit_selection_gate,
        exit_selection_blocked: false,
        configured_exit_node,
        heartbeat_interval,
        config_path: config_path.to_string(),
        config,
        local_exit_enabled,
        control_rx,
        nat_report,
        p2p_candidates,
        node_state,
        node_state_updates: None,
        file_member_directory_refresh_attempt: Mutex::new(None),
        traffic_session: TrafficSessionSnapshot::default(),
        local_exit_snapshot: None,
        local_exit_availability_report_interval: {
            let mut interval = tokio::time::interval(EXIT_AVAILABILITY_REPORT_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval
        },
        exit_contribution_member_refresh_task: None,
        exit_contribution_directory_updates: None,
        ipc_task: tasks.ipc_task,
        config_reload_task: tasks.config_reload_task,
        relay_reconnect_task: None,
        relay_grant_renewal_task: None,
        relay_reconnect_failures: 0,
        relay_reconnect_next_at: None,
        coordinator_takeover_wakeup: None,
    };
    initializing_p2p.engine.take();
    Ok(runtime)
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn resolve_websocket_endpoints(url: &str) -> Result<Vec<SocketAddr>> {
    crate::coordinator_bootstrap::resolve_coordinator_endpoints(url).await
}

struct RuntimeTasks {
    ipc_task: Option<JoinHandle<()>>,
    config_reload_task: Option<JoinHandle<()>>,
}

fn load_identity(config: &ClientConfig) -> Result<Identity> {
    let identity =
        Identity::load_or_generate(&config.private_key_path).context("无法加载客户端身份")?;
    tracing::info!("客户端 ID: {}", identity.client_id());
    Ok(identity)
}

async fn create_p2p_engine(
    config: &ClientConfig,
) -> Result<(P2pEngine, punching::NatDetectionReport, Vec<SocketAddr>)> {
    fuckipv6_secure_session::configure_crypto_workers(config.p2p.crypto_workers)
        .map_err(anyhow::Error::msg)
        .context("无法配置数据面加密 worker")?;
    let (p2p, report) = match P2pEngine::new_with_nat_detection_and_limits(
        &config.p2p.nat_detection,
        config.p2p.listen_port,
        config.p2p.inbound_queue_capacity,
        config.p2p.udp_batch_size,
    )
    .await
    {
        Ok(result) => result,
        Err(err) if config.p2p.listen_port != 0 => {
            tracing::warn!(
                "配置的 P2P 监听端口 {} 绑定失败，自动回退到随机可用端口: {err:#}",
                config.p2p.listen_port
            );
            P2pEngine::new_with_nat_detection_and_limits(
                &config.p2p.nat_detection,
                0,
                config.p2p.inbound_queue_capacity,
                config.p2p.udp_batch_size,
            )
            .await
            .context("无法创建 P2P 引擎 (随机端口)")?
        }
        Err(err) => return Err(err).context("无法创建 P2P 引擎"),
    };
    p2p.set_fallback_threshold(config.p2p.fallback_threshold.clone())
        .await;
    tracing::info!("P2P 引擎监听地址: {}", p2p.local_addr());
    let candidates =
        punching::gather_candidate_endpoints(p2p.local_addr().port(), &report.mapped_addresses)
            .await;
    Ok((p2p, report, candidates))
}

async fn connect_signaling(
    config: &ClientConfig,
    identity: Identity,
    p2p: &P2pEngine,
    report: &punching::NatDetectionReport,
    candidates: Vec<SocketAddr>,
) -> Result<SignalingClient> {
    tracing::info!("NAT 类型检测结果: {}", report.nat_type.description());

    tracing::info!(
        "本地收集到 {} 个 ICE 候选端点: {:?}",
        candidates.len(),
        candidates
    );
    tracing::info!("正在连接协调服务器: {}", config.coordinator_url);

    let connect_url =
        crate::coordinator_bootstrap::coordinator_connect_url(&config.coordinator_url).await;
    if connect_url != config.coordinator_url {
        tracing::warn!(
            url = %connect_url,
            "系统 DNS 暂不可用，使用缓存的协调服务器 IP 连接"
        );
    }
    let signaling = SignalingClient::connect_with_candidates(
        &connect_url,
        identity,
        p2p.local_addr().port(),
        report.nat_type,
        candidates,
    )
    .await
    .context("无法连接到协调服务器")?;

    tracing::info!("已连接到协调服务器");
    Ok(signaling)
}

async fn wait_for_assigned_ips(signaling: &SignalingClient) -> Result<VirtualIps> {
    tracing::info!("等待获取虚拟 IP 地址 (双栈/单栈)...");

    for _ in 0..200 {
        if let Some(ips) = signaling.assigned_virtual_ips().await {
            return Ok(ips);
        }
        if let Some(ip) = signaling.assigned_ip().await {
            return Ok(VirtualIps::from_ipv6(ip));
        }
        sleep(Duration::from_millis(25)).await;
    }

    anyhow::bail!("无法获取虚拟 IP 地址");
}

#[allow(dead_code)]
async fn wait_for_assigned_ip(signaling: &SignalingClient) -> Result<Ipv6Addr> {
    let ips = wait_for_assigned_ips(signaling).await?;
    Ok(ips.primary_ipv6())
}

async fn configure_local_ips(p2p: &P2pEngine, assigned_ips: &VirtualIps) {
    tracing::info!("已分配虚拟 IP: {:?}", assigned_ips);
    // PeerInfo::virtual_ip is always the IPv6 overlay address. Bind the same
    // address family locally so both sides derive an identical v2 endpoint
    // context instead of mixing 10.8.0.x with fd00::100x.
    if assigned_ips.ipv6.is_some() {
        p2p.set_local_ip(assigned_ips.primary_ipv6()).await;
    } else if let Some(ip) = assigned_ips.primary_ip() {
        p2p.set_local_ip(ip).await;
    }
}

#[allow(dead_code)]
async fn configure_local_ip(p2p: &P2pEngine, assigned_ip: Ipv6Addr) {
    tracing::info!("已分配虚拟 IP: {}", assigned_ip);
    p2p.set_local_ip(assigned_ip).await;
}

async fn create_tun_device(config: &ClientConfig, assigned_ips: &VirtualIps) -> Result<TunDevice> {
    tracing::info!("正在创建 TUN 设备: {}", config.tun.name);

    let tun = TunDevice::create_dual_stack(&config.tun.name, assigned_ips, 24, 64, config.tun.mtu)
        .await
        .context("无法创建 TUN 设备")?;

    tracing::info!("TUN 设备已创建: {}", config.tun.name);
    Ok(tun)
}

async fn create_packet_device(
    config: &ClientConfig,
    assigned_ips: &VirtualIps,
    injected: Option<Box<dyn PacketDevice>>,
) -> Result<Box<dyn PacketDevice>> {
    if let Some(device) = injected {
        anyhow::ensure!(
            device.mtu() == config.tun.mtu,
            "Injected packet device MTU differs from runtime configuration"
        );
        return Ok(device);
    }
    Ok(Box::new(create_tun_device(config, assigned_ips).await?))
}

#[allow(clippy::too_many_arguments)]
fn spawn_runtime_tasks_ext(
    config_path: &str,
    config: &ClientConfig,
    p2p: &P2pEngine,
    stats: &StatsCollector,
    assigned_ip: Ipv6Addr,
    enable_ipc: bool,
    control_tx: Option<mpsc::UnboundedSender<ipc::RuntimeCommand>>,
) -> RuntimeTasks {
    let ipc_task = if enable_ipc {
        Some(match control_tx {
            Some(control_tx) => {
                ipc::spawn_server_with_control(stats.clone(), p2p.clone(), assigned_ip, control_tx)
            }
            None => ipc::spawn_server(stats.clone(), p2p.clone(), assigned_ip),
        })
    } else {
        None
    };
    let config_reload_task = crate::config_reload::spawn_config_watcher(
        config_path.to_string(),
        config.clone(),
        p2p.clone(),
    );
    RuntimeTasks {
        ipc_task,
        config_reload_task: Some(config_reload_task),
    }
}

#[allow(dead_code)]
fn spawn_runtime_tasks(
    config_path: &str,
    config: &ClientConfig,
    p2p: &P2pEngine,
    stats: &StatsCollector,
    assigned_ip: Ipv6Addr,
) -> RuntimeTasks {
    spawn_runtime_tasks_ext(config_path, config, p2p, stats, assigned_ip, true, None)
}

#[derive(Debug, Clone)]
struct RelayAttemptState {
    health: RelayHealthStatus,
    consecutive_failures: u32,
    /// Monotonic attempt timestamp immune to NTP/wall-clock step-backs.
    last_attempt_instant: Option<Instant>,
    latency_ms: Option<u32>,
}

#[derive(Debug, Default)]
struct RelaySelectionTracker {
    states: HashMap<String, RelayAttemptState>,
}

impl RelaySelectionTracker {
    fn relay_id(endpoint: &RelayEndpoint) -> Option<String> {
        let provider_node_id = endpoint.provider_node_id.as_ref()?;
        Some(format!("{provider_node_id}@{}", endpoint.addr))
    }

    fn candidate(
        &self,
        relay_id: &str,
        now_unix_ms: u64,
        policy: &RelaySelectionPolicy,
    ) -> RelayCandidate {
        let now_mono = Instant::now();
        let state = self.states.get(relay_id);
        let mut health = state
            .map(|state| state.health)
            .unwrap_or(RelayHealthStatus::Degraded);
        let consecutive_failures = state
            .map(|state| state.consecutive_failures)
            .unwrap_or_default();
        let elapsed_ms = state.and_then(|state| {
            state.last_attempt_instant.map(|last| {
                u64::try_from(now_mono.saturating_duration_since(last).as_millis())
                    .unwrap_or(u64::MAX)
            })
        });
        let mut last_attempt_at_unix_ms =
            elapsed_ms.map(|elapsed| now_unix_ms.saturating_sub(elapsed));

        // After the switch cooldown expires, allow one bounded recovery probe
        // only when consecutive failures have not exceeded the configured cap
        // (keeping the real failure count so a broken relay cannot jump ahead
        // of healthy standbys every 5s).
        if consecutive_failures > 0
            && consecutive_failures <= policy.max_consecutive_failures
            && elapsed_ms.is_some_and(|elapsed| elapsed >= policy.switch_cooldown_ms)
        {
            health = RelayHealthStatus::Degraded;
            last_attempt_at_unix_ms = None;
        }

        RelayCandidate {
            relay_id: relay_id.to_string(),
            authorized: true,
            health,
            observed_at_unix_ms: now_unix_ms,
            load_percent: u8::MAX,
            latency_ms: state.and_then(|state| state.latency_ms),
            consecutive_failures,
            last_attempt_at_unix_ms,
            loop_detected: false,
        }
    }

    fn mark_connected(&mut self, relay_id: &str, latency_ms: u32) {
        let state = self
            .states
            .entry(relay_id.to_string())
            .or_insert_with(|| RelayAttemptState {
                health: RelayHealthStatus::Degraded,
                consecutive_failures: 0,
                last_attempt_instant: None,
                latency_ms: None,
            });
        state.health = RelayHealthStatus::Degraded;
        state.consecutive_failures = 0;
        state.last_attempt_instant = None;
        state.latency_ms = Some(latency_ms);
    }

    fn mark_forwarding_success(&mut self, relay_id: &str) {
        let state = self
            .states
            .entry(relay_id.to_string())
            .or_insert_with(|| RelayAttemptState {
                health: RelayHealthStatus::Healthy,
                consecutive_failures: 0,
                last_attempt_instant: None,
                latency_ms: None,
            });
        state.health = RelayHealthStatus::Healthy;
        state.consecutive_failures = 0;
        state.last_attempt_instant = None;
    }

    fn mark_failure(&mut self, relay_id: &str, _now_unix_ms: u64) {
        let state = self
            .states
            .entry(relay_id.to_string())
            .or_insert_with(|| RelayAttemptState {
                health: RelayHealthStatus::Unavailable,
                consecutive_failures: 0,
                last_attempt_instant: None,
                latency_ms: None,
            });
        state.health = RelayHealthStatus::Unavailable;
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        state.last_attempt_instant = Some(Instant::now());
        // Clear stale low latency so a failing relay never outranks healthy
        // standbys during failover.
        state.latency_ms = None;
    }

    /// Drop stale entries and clear failure/cooldown state for freshly pushed
    /// endpoints (e.g. after a Relay restart rotates its TLS pin).
    fn sync_endpoints_and_reset_cooldowns(&mut self, endpoints: &[RelayEndpoint]) {
        let active_ids: std::collections::HashSet<String> = endpoints
            .iter()
            .filter_map(Self::relay_id)
            .collect();
        self.states.retain(|relay_id, _| active_ids.contains(relay_id));
        for relay_id in active_ids {
            if let Some(state) = self.states.get_mut(&relay_id) {
                state.consecutive_failures = 0;
                state.last_attempt_instant = None;
                if state.health == RelayHealthStatus::Unavailable {
                    state.health = RelayHealthStatus::Degraded;
                }
            }
        }
    }

    fn min_remaining_cooldown_ms(
        &self,
        relay_ids: &[&str],
        _now_unix_ms: u64,
        switch_cooldown_ms: u64,
    ) -> Option<u64> {
        let now_mono = Instant::now();
        relay_ids
            .iter()
            .filter_map(|relay_id| self.states.get(*relay_id))
            .filter_map(|state| state.last_attempt_instant)
            .filter_map(|last_attempt| {
                let elapsed = u64::try_from(now_mono.saturating_duration_since(last_attempt).as_millis())
                    .unwrap_or(u64::MAX);
                (elapsed < switch_cooldown_ms).then_some(switch_cooldown_ms.saturating_sub(elapsed))
            })
            .min()
    }
}

#[derive(Clone)]
struct RelayConnectCandidate {
    endpoint: RelayEndpoint,
    grant: RelayMemberGrant,
    candidate: RelayCandidate,
}

struct ConnectedRelay {
    client: QuicRelayClient,
    relay_id: String,
    provider_node_id: NodeId,
    endpoint: RelayEndpoint,
}

enum RelayConnectResult {
    Connected(ConnectedRelay),
    NoEndpoints,
    NoGrants,
    Cooldown { retry_after_ms: u64 },
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayReconnectOutcome {
    Connected,
    SkippedNoEndpoints,
    SkippedMembershipBlocked,
    SkippedCooldown { retry_after_ms: u64 },
    Failed,
}

fn relay_connect_candidates(
    tracker: &RelaySelectionTracker,
    endpoints: &[RelayEndpoint],
    grants: &[RelayMemberGrant],
    identity: &Identity,
    now_unix_ms: u64,
    policy: &RelaySelectionPolicy,
) -> Vec<RelayConnectCandidate> {
    let consumer_node_id = NodeId::from_public_key(&identity.public_key());
    endpoints
        .iter()
        .filter_map(|endpoint| {
            let grant = relay_grant_for_endpoint(grants, identity, endpoint)?.clone();
            if grant.consumer_node_id != consumer_node_id {
                return None;
            }
            let relay_id = RelaySelectionTracker::relay_id(endpoint)?;
            let candidate = tracker.candidate(&relay_id, now_unix_ms, policy);
            Some(RelayConnectCandidate {
                endpoint: endpoint.clone(),
                grant,
                candidate,
            })
        })
        .collect()
}

async fn connect_quic_relay(
    signaling: &SignalingClient,
    identity: &Identity,
    assigned_ip: Ipv6Addr,
    network_id: Option<&NetworkId>,
    node_snapshot: Option<&NodeSnapshot>,
    tracker: &RwLock<RelaySelectionTracker>,
) -> Option<ConnectedRelay> {
    match connect_quic_relay_detailed(
        signaling,
        identity,
        assigned_ip,
        network_id,
        node_snapshot,
        tracker,
    )
    .await
    {
        RelayConnectResult::Connected(relay) => Some(relay),
        _ => None,
    }
}

async fn connect_quic_relay_detailed(
    signaling: &SignalingClient,
    identity: &Identity,
    assigned_ip: Ipv6Addr,
    network_id: Option<&NetworkId>,
    node_snapshot: Option<&NodeSnapshot>,
    tracker: &RwLock<RelaySelectionTracker>,
) -> RelayConnectResult {
    let endpoints = signaling.relay_endpoints().await;
    if endpoints.is_empty() {
        tracing::debug!("协调端未下发 QUIC 中继 endpoint，使用信令中继 fallback");
        return RelayConnectResult::NoEndpoints;
    }

    let now_unix_ms = unix_time_ms();
    let grants = match (network_id, node_snapshot) {
        (Some(network_id), Some(snapshot)) => {
            issue_relay_member_grants(
                &endpoints,
                identity,
                network_id,
                snapshot,
                now_unix_ms,
            )
            .await
        }
        _ => {
            tracing::warn!(
                diagnostic_id = "relay.grant.authorization_context_missing",
                "缺少可信本地策略或网络上下文，拒绝连接 QUIC 中继"
            );
            Vec::new()
        }
    };
    if grants.is_empty() {
        tracing::debug!("没有可用的 Relay 使用方签名授权，使用信令中继 fallback");
        return RelayConnectResult::NoGrants;
    }

    let policy = RelaySelectionPolicy {
        max_attempts: RELAY_SELECTION_MAX_ATTEMPTS,
        max_health_age_ms: RELAY_SELECTION_HEALTH_MAX_AGE_MS,
        max_consecutive_failures: RELAY_SELECTION_MAX_CONSECUTIVE_FAILURES,
        allow_fallback: true,
        switch_cooldown_ms: RELAY_SELECTION_SWITCH_COOLDOWN_MS,
    };
    let (connect_candidates, outcome, cooldown_retry_after_ms) = {
        let tracker = tracker.read().await;
        let connect_candidates = relay_connect_candidates(
            &tracker,
            &endpoints,
            &grants,
            identity,
            now_unix_ms,
            &policy,
        );
        let outcome = match select_relay_candidate(
            &connect_candidates
                .iter()
                .map(|candidate| candidate.candidate.clone())
                .collect::<Vec<_>>(),
            &policy,
            now_unix_ms,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::warn!(
                    diagnostic_id = "relay.selection.invalid_candidate",
                    error = %error,
                    "Relay 候选选择失败，使用信令中继 fallback"
                );
                return RelayConnectResult::Failed;
            }
        };
        let cooldown_ids: Vec<&str> = outcome
            .denied
            .iter()
            .filter(|denial| denial.reason == RelayAuthorizationDenial::Cooldown)
            .map(|denial| denial.relay_id.as_str())
            .collect();
        let cooldown_retry_after_ms = tracker.min_remaining_cooldown_ms(
            &cooldown_ids,
            now_unix_ms,
            policy.switch_cooldown_ms,
        );
        (connect_candidates, outcome, cooldown_retry_after_ms)
    };

    if !outcome.is_usable() {
        let denied = outcome
            .denied
            .iter()
            .map(|denial| format!("{}={:?}", denial.relay_id, denial.reason))
            .collect::<Vec<_>>()
            .join(",");
        if let Some(retry_after_ms) = cooldown_retry_after_ms {
            tracing::debug!(
                diagnostic_id = %outcome.reason,
                denied = %denied,
                retry_after_ms,
                "QUIC Relay 候选处于短时冷却期，冷却结束后重试"
            );
            return RelayConnectResult::Cooldown { retry_after_ms };
        }
        tracing::warn!(
            diagnostic_id = %outcome.reason,
            denied = %denied,
            "没有满足授权、健康、冷却和环路约束的 QUIC Relay 候选，使用信令中继 fallback"
        );
        return RelayConnectResult::Failed;
    }

    let attempts_allowed = outcome.attempts_allowed.max(1) as usize;
    for (attempt_index, selected) in outcome.candidates.iter().take(attempts_allowed).enumerate() {
        let Some(connect_candidate) = connect_candidates
            .iter()
            .find(|candidate| candidate.candidate.relay_id == selected.relay_id)
        else {
            tracing::warn!(
                diagnostic_id = "relay.selection.candidate_mapping_lost",
                relay_id = %selected.relay_id,
                "Relay 候选映射失效，停止本次选路并降级"
            );
            return RelayConnectResult::Failed;
        };
        let Some(provider_node_id) = connect_candidate.endpoint.provider_node_id.clone() else {
            tracing::warn!(
                diagnostic_id = "relay.selection.provider_identity_missing",
                relay_id = %selected.relay_id,
                "Relay 候选缺少提供方身份，停止本次选路并降级"
            );
            return RelayConnectResult::Failed;
        };
        let started_at = Instant::now();
        let result = tokio::time::timeout(
            RELAY_CONNECT_ATTEMPT_TIMEOUT,
            QuicRelayClient::connect(
                connect_candidate.endpoint.addr,
                connect_candidate.endpoint.public_key_pin,
                &connect_candidate.endpoint.server_name,
                identity,
                assigned_ip,
                &connect_candidate.grant,
            ),
        )
        .await;
        let completed_at_unix_ms = unix_time_ms();
        match result {
            Ok(Ok(client)) => {
                let latency_ms =
                    u32::try_from(started_at.elapsed().as_millis()).unwrap_or(u32::MAX);
                tracker
                    .write()
                    .await
                    .mark_connected(&selected.relay_id, latency_ms);
                tracing::info!(
                    diagnostic_id = "relay.selection.connected",
                    relay_id = %selected.relay_id,
                    address = %connect_candidate.endpoint.addr,
                    attempt = attempt_index + 1,
                    attempts_allowed,
                    latency_ms,
                    "已连接 QUIC 中继；在真实转发验证前保持 degraded"
                );
                return RelayConnectResult::Connected(ConnectedRelay {
                    client,
                    relay_id: selected.relay_id.clone(),
                    provider_node_id,
                    endpoint: connect_candidate.endpoint.clone(),
                });
            }
            Ok(Err(error)) => {
                tracker
                    .write()
                    .await
                    .mark_failure(&selected.relay_id, completed_at_unix_ms);
                tracing::warn!(
                    diagnostic_id = "relay.selection.attempt_failed",
                    relay_id = %selected.relay_id,
                    address = %connect_candidate.endpoint.addr,
                    attempt = attempt_index + 1,
                    attempts_allowed,
                    error = %error,
                    "QUIC Relay 连接失败，按显式回退策略尝试下一候选"
                );
            }
            Err(_) => {
                tracker
                    .write()
                    .await
                    .mark_failure(&selected.relay_id, completed_at_unix_ms);
                tracing::warn!(
                    diagnostic_id = "relay.selection.attempt_timeout",
                    relay_id = %selected.relay_id,
                    address = %connect_candidate.endpoint.addr,
                    attempt = attempt_index + 1,
                    attempts_allowed,
                    timeout = ?RELAY_CONNECT_ATTEMPT_TIMEOUT,
                    "QUIC Relay 连接超时，按显式回退策略尝试下一候选"
                );
            }
        }
    }

    tracing::warn!(
        diagnostic_id = "relay.selection.exhausted",
        attempts_allowed,
        "QUIC Relay 候选已在有限预算内耗尽，使用信令中继 fallback"
    );
    RelayConnectResult::Failed
}

#[derive(Debug, Clone, Copy)]
struct RelayGrantAuthorization {
    role: NetworkRole,
    revision: u64,
}

async fn relay_grant_authorization(
    snapshot: &NodeSnapshot,
    identity: &Identity,
    network_id: &NetworkId,
    _now_unix_ms: u64,
) -> Option<RelayGrantAuthorization> {
    let node_id = NodeId::from_public_key(&identity.public_key());
    let membership = snapshot.memberships.iter().find(|membership| {
        membership.network_id == network_id.as_str() && membership.node_id == node_id.as_str()
    })?;
    if !membership.state.can_access_network_resources() {
        let joining = matches!(
            membership.state,
            MembershipState::Discovered
                | MembershipState::Applying
                | MembershipState::PendingApproval
                | MembershipState::Accepted
                | MembershipState::KeyReady
                | MembershipState::Connecting
        );
        if joining {
            tracing::debug!(
                diagnostic_id = "relay.grant.membership_inactive",
                state = ?membership.state,
                "成员关系尚未进入可访问状态，暂不签发 Relay 使用授权"
            );
        } else {
            tracing::warn!(
                diagnostic_id = "relay.grant.membership_inactive",
                state = ?membership.state,
                "本机成员关系不允许访问网络资源，拒绝签发 Relay 使用授权"
            );
        }
        return None;
    }

    let role = match membership.role {
        MembershipRole::Owner => NetworkRole::Owner,
        MembershipRole::Administrator => NetworkRole::Administrator,
        MembershipRole::Member => NetworkRole::Member,
    };
    Some(RelayGrantAuthorization {
        role,
        revision: membership
            .local_policy_revision
            .max(membership.network_policy_revision.unwrap_or(0))
            .max(1),
    })
}

fn relay_membership_blocks_connection(
    snapshot: &NodeSnapshot,
    identity: &Identity,
    network_id: &NetworkId,
) -> bool {
    let node_id = NodeId::from_public_key(&identity.public_key());
    snapshot
        .memberships
        .iter()
        .find(|membership| {
            membership.network_id == network_id.as_str() && membership.node_id == node_id.as_str()
        })
        .is_some_and(|membership| !membership.state.can_access_network_resources())
}

async fn issue_relay_member_grants(
    endpoints: &[RelayEndpoint],
    identity: &Identity,
    network_id: &NetworkId,
    snapshot: &NodeSnapshot,
    now_unix_ms: u64,
) -> Vec<RelayMemberGrant> {
    let Some(authorization) =
        relay_grant_authorization(snapshot, identity, network_id, now_unix_ms).await
    else {
        return Vec::new();
    };
    if authorization.role == NetworkRole::TemporaryCoordinator {
        tracing::warn!(
            diagnostic_id = "relay.grant.temporary_coordinator_denied",
            "临时 Coordinator 不能签发扩大既有成员授权的 Relay 使用授权"
        );
        return Vec::new();
    }

    let expires_at_unix_ms = now_unix_ms
        .saturating_add(u64::try_from(RELAY_MEMBER_GRANT_TTL.as_millis()).unwrap_or(u64::MAX));
    let mut grants = Vec::new();
    for endpoint in endpoints {
        let Some(provider_node_id) = endpoint.provider_node_id.clone() else {
            tracing::warn!(
                diagnostic_id = "relay.grant.provider_identity_missing",
                address = %endpoint.addr,
                "Relay endpoint 缺少提供方身份，拒绝签发授权"
            );
            continue;
        };
        let mut nonce = [0u8; 16];
        if let Err(error) = getrandom::fill(&mut nonce) {
            tracing::error!(%error, "无法生成 Relay 使用授权 nonce");
            continue;
        }
        match RelayMemberGrant::new(
            network_id.clone(),
            provider_node_id,
            identity,
            hex_encode(&nonce),
            authorization.revision,
            now_unix_ms,
            expires_at_unix_ms,
            RelayLimitPolicy::default(),
        ) {
            Ok(grant) => grants.push(grant),
            Err(error) => tracing::warn!(
                diagnostic_id = "relay.grant.sign_failed",
                error = %error,
                "无法签发 Relay 使用授权"
            ),
        }
    }
    grants
}

fn relay_grant_for_endpoint<'a>(
    grants: &'a [RelayMemberGrant],
    identity: &Identity,
    endpoint: &RelayEndpoint,
) -> Option<&'a RelayMemberGrant> {
    let provider_node_id = endpoint.provider_node_id.as_ref()?;
    let consumer_node_id = NodeId::from_public_key(&identity.public_key());
    grants.iter().find(|grant| {
        &grant.provider_node_id == provider_node_id && grant.consumer_node_id == consumer_node_id
    })
}

fn relay_grant_renewal_due(expires_at_unix_ms: u64, now_unix_ms: u64) -> bool {
    let renew_ahead_ms =
        u64::try_from(RELAY_MEMBER_GRANT_RENEW_AHEAD.as_millis()).unwrap_or(u64::MAX);
    now_unix_ms.saturating_add(renew_ahead_ms) >= expires_at_unix_ms
}

fn relay_reconnect_backoff(failures: u32) -> Duration {
    let shift = failures.min(4);
    RELAY_RECONNECT_BASE_BACKOFF
        .saturating_mul(1u32 << shift)
        .min(RELAY_RECONNECT_MAX_BACKOFF)
}

fn renewed_relay_grant<'a>(
    grants: &'a [RelayMemberGrant],
    current: &RelayMemberGrant,
) -> Option<&'a RelayMemberGrant> {
    grants.iter().find(|grant| {
        grant.network_id == current.network_id
            && grant.provider_node_id == current.provider_node_id
            && grant.consumer_node_id == current.consumer_node_id
            && grant.issued_at_unix_ms >= current.issued_at_unix_ms
            && grant.expires_at_unix_ms > current.expires_at_unix_ms
            && grant.nonce != current.nonce
    })
}

pub(crate) type DisconnectReply = tokio::sync::oneshot::Sender<std::result::Result<(), String>>;

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn refresh_linux_recovery_paths(runtime: &mut ClientRuntime) {
    runtime.exit_recovery_path = match runtime.route_engine.routing_mode() {
        fuckipv6_common::RoutingMode::MeshOnly => PathRecoveryState::Unknown,
        fuckipv6_common::RoutingMode::BypassMainland
        | fuckipv6_common::RoutingMode::GlobalProxy => {
            if let Some(exit_node_id) = runtime.intended_exit() {
                let exit_ip = runtime
                    .p2p
                    .resolve_exit_peer_ip_by_node_id(&exit_node_id)
                    .await;
                let established = match exit_ip {
                    Some(exit_ip) => runtime.p2p.has_established_session_by_ip(exit_ip).await,
                    None => false,
                };
                exit_path_from_session_evidence(exit_ip, established)
            } else {
                PathRecoveryState::Disconnected
            }
        }
    };
    runtime.relay_recovery_path = if runtime.outbound.relay_handle().await.is_some() {
        PathRecoveryState::Connected
    } else {
        PathRecoveryState::Disconnected
    };
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn exit_path_from_session_evidence(
    exit_ip: Option<IpAddr>,
    session_established: bool,
) -> PathRecoveryState {
    if exit_ip.is_some() && session_established {
        PathRecoveryState::Connected
    } else {
        PathRecoveryState::Disconnected
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
async fn drive_exit_connection_watchdog(runtime: &mut ClientRuntime) {
    let Some(watchdog_target) = runtime
        .exit_connection_watchdog
        .as_ref()
        .map(|watchdog| watchdog.target.clone())
    else {
        return;
    };
    let Some(intended_exit) = runtime.intended_exit() else {
        runtime.exit_connection_watchdog = None;
        return;
    };
    if watchdog_target != intended_exit
        || (runtime.exit_selection_gate.pending_exit().is_none()
            && runtime.traffic_session.state.may_carry_traffic())
        || runtime.traffic_session.state == TrafficProtectionState::FailClosed
    {
        runtime.exit_connection_watchdog = None;
        return;
    }

    let exit_ip = runtime
        .p2p
        .resolve_exit_peer_ip_by_node_id(&intended_exit)
        .await;
    let session_established = match exit_ip {
        Some(exit_ip) => runtime.p2p.has_established_session_by_ip(exit_ip).await,
        None => false,
    };
    runtime.exit_recovery_path = if session_established {
        PathRecoveryState::Connected
    } else {
        PathRecoveryState::Disconnected
    };

    let now_unix_ms = unix_time_ms();
    let action = runtime
        .exit_connection_watchdog
        .as_mut()
        .expect("watchdog was checked above")
        .observe(now_unix_ms, session_established);
    match action {
        ExitConnectionWatchdogAction::Wait => {}
        ExitConnectionWatchdogAction::Validate(trigger) => {
            if !runtime.recovery_trigger_tx.try_trigger(trigger) {
                tracing::warn!(
                    diagnostic_id = "recovery.trigger_queue_unavailable",
                    trigger = ?trigger,
                    "Exit 已建立 Secure Session，但恢复验证无法排队"
                );
                runtime
                    .enter_fail_closed(
                        TrafficFailureKind::ConnectionTimeout,
                        now_unix_ms,
                        "traffic.session.validation_schedule_failed",
                    )
                    .await;
            }
        }
        ExitConnectionWatchdogAction::TimedOut => {
            tracing::warn!(
                exit = %intended_exit,
                timeout_secs = runtime.config.p2p.connect_timeout,
                "Exit 未在连接截止时间内完成 Secure Session，请求失败关闭恢复"
            );
            if !runtime
                .recovery_trigger_tx
                .try_trigger(RecoveryTrigger::ExitConnectionTimeout)
            {
                tracing::warn!(
                    diagnostic_id = "recovery.trigger_queue_unavailable",
                    "Exit 连接超时恢复无法排队，直接失败关闭"
                );
                runtime
                    .enter_fail_closed(
                        TrafficFailureKind::ConnectionTimeout,
                        now_unix_ms,
                        "traffic.session.connection_timeout_schedule_failed",
                    )
                    .await;
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
async fn drive_exit_connection_watchdog(runtime: &mut ClientRuntime) {
    let _ = runtime;
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
async fn exit_has_direct_p2p_session(runtime: &ClientRuntime) -> bool {
    let Some(target) = runtime.intended_exit() else {
        return false;
    };
    let Some(exit_ip) = runtime.p2p.resolve_exit_peer_ip_by_node_id(&target).await else {
        return false;
    };
    runtime.p2p.has_active_peer_by_ip(exit_ip).await
        && runtime.p2p.has_established_session_by_ip(exit_ip).await
}

#[cfg(target_os = "android")]
async fn handle_android_recovery_trigger(runtime: &mut ClientRuntime, trigger: RecoveryTrigger) {
    match trigger {
        RecoveryTrigger::ExitDisconnected => {
            runtime.reconcile_exit_selection(unix_time_ms()).await;
            if runtime.traffic_session.state == TrafficProtectionState::FailClosed
                || runtime.exit_selection_gate.pending_exit().is_some()
            {
                return;
            }
        }
        RecoveryTrigger::ExitConnectionTimeout => {
            runtime.exit_connection_watchdog = None;
            runtime.exit_selection_gate.discard_pending_exit();
        }
        RecoveryTrigger::RelayDisconnected => {
            runtime.relay_recovery_path = PathRecoveryState::Disconnected;
            schedule_relay_reconnect_if_needed(runtime).await;
            if runtime.route_engine.routing_mode() == fuckipv6_common::RoutingMode::MeshOnly
                || runtime.intended_exit().is_none()
                || exit_has_direct_p2p_session(runtime).await
            {
                tracing::info!(
                    diagnostic_id = "recovery.relay_disconnected.exit_unaffected",
                    "QUIC 中继已断开，当前无依赖中继的 Exit 路径，保持现有流量不断并等待中继重连"
                );
                return;
            }
        }
        _ => {}
    }

    if runtime.route_engine.routing_mode() == fuckipv6_common::RoutingMode::MeshOnly {
        runtime.exit_selection_blocked = false;
        runtime.pending_exit_readiness = None;
        runtime.exit_connection_watchdog = None;
        return;
    }

    let expected_exit = runtime.intended_exit();
    if !runtime.begin_exit_recovery(trigger, unix_time_ms()).await {
        return;
    }

    let Some(target) = expected_exit else {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::NetworkSelectionUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.target_missing",
            )
            .await;
        return;
    };
    if runtime.intended_exit().as_ref() != Some(&target) {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.target_changed",
            )
            .await;
        return;
    }

    let Some(exit_ip) = runtime.p2p.resolve_exit_peer_ip_by_node_id(&target).await else {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.peer_missing",
            )
            .await;
        return;
    };
    if !runtime.p2p.has_established_session_by_ip(exit_ip).await {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ConnectionTimeout,
                unix_time_ms(),
                "recovery.exit_readiness.session_missing",
            )
            .await;
        return;
    }

    let mut nonce = [0u8; 16];
    if getrandom::fill(&mut nonce).is_err() {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ConnectionTimeout,
                unix_time_ms(),
                "recovery.exit_readiness.nonce_failed",
            )
            .await;
        return;
    }
    let targets = default_recovery_probes();
    let frame = match ExitReadinessFrame::request(nonce, targets.clone()) {
        Ok(frame) => frame,
        Err(error) => {
            tracing::error!(error = %error, "Android 无法构建 Exit readiness 请求");
            runtime
                .enter_fail_closed(
                    TrafficFailureKind::ConnectionTimeout,
                    unix_time_ms(),
                    "recovery.exit_readiness.request_invalid",
                )
                .await;
            return;
        }
    };
    let payload = match encode_exit_readiness_frame(&frame) {
        Ok(payload) => payload,
        Err(error) => {
            tracing::error!(error = %error, "Android 无法编码 Exit readiness 请求");
            runtime
                .enter_fail_closed(
                    TrafficFailureKind::ConnectionTimeout,
                    unix_time_ms(),
                    "recovery.exit_readiness.encode_failed",
                )
                .await;
            return;
        }
    };
    let deadline = Instant::now() + EXIT_READINESS_TIMEOUT;
    runtime.pending_exit_readiness = Some(PendingExitReadiness {
        target: target.clone(),
        nonce,
        targets,
        deadline,
    });
    let local_src = match exit_ip {
        IpAddr::V4(_) => runtime
            .assigned_ips
            .ipv4
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(runtime.assigned_ip)),
        IpAddr::V6(_) => IpAddr::V6(runtime.assigned_ip),
    };
    let outbound = OutboundPacket::owned(local_src, exit_ip, payload);
    match runtime.outbound.submit(outbound) {
        OutboundSubmitOutcome::Queued => {
            tracing::info!(
                exit = %target,
                "Android 已向所选 Exit 发送认证 readiness 请求"
            );
        }
        outcome => {
            if outcome == OutboundSubmitOutcome::QueueFull {
                runtime.stats.record_outbound_queue_full();
            }
            runtime.stats.record_p2p_send_error().await;
            runtime
                .enter_fail_closed(
                    TrafficFailureKind::ConnectionTimeout,
                    unix_time_ms(),
                    "recovery.exit_readiness.send_failed",
                )
                .await;
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn current_linux_recovery_route_context(
    runtime: &ClientRuntime,
) -> TrafficFailureRouteContext {
    let mode = runtime.route_engine.routing_mode();
    if mode == fuckipv6_common::RoutingMode::MeshOnly {
        return linux_recovery_route_context(mode, None, None);
    }
    let Some(selected_exit_id) = runtime.intended_exit() else {
        return TrafficFailureRouteContext::new(TrafficAction::Reject);
    };
    let fixed_exit = runtime
        .exit_selection_gate
        .resolution(unix_time_ms())
        .ok()
        .and_then(|resolution| resolution.fixed_exit);
    linux_recovery_route_context(mode, Some(&selected_exit_id), fixed_exit.as_ref())
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn invalidate_linux_recovery_path(
    trigger: RecoveryTrigger,
    exit_path: &mut PathRecoveryState,
    relay_path: &mut PathRecoveryState,
) {
    match trigger {
        RecoveryTrigger::ExitDisconnected
        | RecoveryTrigger::ExitConnectionTimeout
        | RecoveryTrigger::ExitMigration => {
            *exit_path = PathRecoveryState::Disconnected;
        }
        RecoveryTrigger::RelayDisconnected | RecoveryTrigger::HandshakeInterrupted => {
            *relay_path = PathRecoveryState::Disconnected;
        }
        RecoveryTrigger::RuntimeDisconnected => {}
        RecoveryTrigger::SleepWake | RecoveryTrigger::NetworkChanged | RecoveryTrigger::Manual => {}
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn linux_recovery_route_context(
    mode: fuckipv6_common::RoutingMode,
    selected_exit: Option<&NodeId>,
    fixed_exit: Option<&NodeId>,
) -> TrafficFailureRouteContext {
    if mode == fuckipv6_common::RoutingMode::MeshOnly {
        return TrafficFailureRouteContext::new(TrafficAction::Direct);
    }
    match selected_exit {
        Some(exit_node_id) => TrafficFailureRouteContext {
            requested_action: TrafficAction::Exit(exit_node_id.clone()),
            fixed_exit: fixed_exit.cloned(),
            fixed_network: None,
        },
        None => TrafficFailureRouteContext::new(TrafficAction::Reject),
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn linux_recovery_expectations(
    mode: fuckipv6_common::RoutingMode,
    global_proxy_active: bool,
) -> RecoveryExpectations {
    let mesh_only = mode == fuckipv6_common::RoutingMode::MeshOnly;
    RecoveryExpectations {
        routes_required: !mesh_only,
        dns_required: !mesh_only && global_proxy_active,
        exit_path_required: !mesh_only,
        relay_path_required: false,
        ..RecoveryExpectations::default()
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn linux_recovery_request(
    mode: fuckipv6_common::RoutingMode,
    global_proxy_active: bool,
    trigger: RecoveryTrigger,
    route_context: TrafficFailureRouteContext,
) -> RecoveryRequest {
    RecoveryRequest::new(trigger, route_context, TrafficFailurePolicy::fail_closed())
        .with_expectations(linux_recovery_expectations(mode, global_proxy_active))
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn linux_recovery_audit_root(config_path: &str) -> std::path::PathBuf {
    Path::new(config_path)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn log_linux_recovery_report(report: &RecoveryReport) {
    let failed_probe = report
        .probes
        .iter()
        .find(|probe| probe.failed_stage.is_some() || probe.error_code.is_some());
    let failed_probe_stage = failed_probe.and_then(|probe| probe.failed_stage);
    let probe_error_code = failed_probe
        .and_then(|probe| probe.error_code.as_deref())
        .unwrap_or("none");
    if report.is_success() {
        tracing::info!(
            diagnostic_id = %report.diagnostic_id,
            trigger = ?report.trigger,
            status = ?report.status,
            duration_ms = report.duration_ms(),
            error_code = report.error_code.as_deref().unwrap_or("none"),
            tun_recreated = report.repair.tun_recreated,
            routes_restored = report.repair.routes_restored,
            residual_routes_removed = report.repair.residual_routes_removed,
            duplicate_routes_removed = report.repair.duplicate_routes_removed,
            stale_interface_routes_removed = report.repair.stale_interface_routes_removed,
            dns_reconfigured = report.repair.dns_reconfigured,
            failed_probe_stage = ?failed_probe_stage,
            probe_error_code,
            "Linux 网络自动恢复完成"
        );
    } else {
        tracing::warn!(
            diagnostic_id = %report.diagnostic_id,
            trigger = ?report.trigger,
            status = ?report.status,
            duration_ms = report.duration_ms(),
            error_code = report.error_code.as_deref().unwrap_or("none"),
            tun_recreated = report.repair.tun_recreated,
            routes_restored = report.repair.routes_restored,
            residual_routes_removed = report.repair.residual_routes_removed,
            duplicate_routes_removed = report.repair.duplicate_routes_removed,
            stale_interface_routes_removed = report.repair.stale_interface_routes_removed,
            dns_reconfigured = report.repair.dns_reconfigured,
            failed_probe_stage = ?failed_probe_stage,
            probe_error_code,
            "Linux 网络自动恢复未完全成功，失效路径保持失败关闭"
        );
    }
}

fn recovery_started_reason_code(trigger: RecoveryTrigger) -> &'static str {
    match trigger {
        RecoveryTrigger::SleepWake => "recovery.sleep_wake.started",
        RecoveryTrigger::NetworkChanged => "recovery.network_changed.started",
        RecoveryTrigger::ExitDisconnected => "recovery.exit_disconnected.started",
        RecoveryTrigger::ExitConnectionTimeout => "recovery.connection_timeout.started",
        RecoveryTrigger::ExitMigration => "recovery.exit_migration.started",
        RecoveryTrigger::RelayDisconnected => "recovery.relay_disconnected.started",
        RecoveryTrigger::HandshakeInterrupted => "recovery.handshake_interrupted.started",
        RecoveryTrigger::RuntimeDisconnected => "recovery.runtime_disconnected.started",
        RecoveryTrigger::Manual => "recovery.manual.started",
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn recovery_failure_reason_code(trigger: RecoveryTrigger) -> &'static str {
    match trigger {
        RecoveryTrigger::SleepWake => "recovery.sleep_wake.failed_closed",
        RecoveryTrigger::NetworkChanged => "recovery.network_changed.failed_closed",
        RecoveryTrigger::ExitDisconnected => "recovery.exit_unavailable.failed_closed",
        RecoveryTrigger::ExitConnectionTimeout => "recovery.connection_timeout.failed_closed",
        RecoveryTrigger::ExitMigration => "recovery.exit_migration.failed_closed",
        RecoveryTrigger::RelayDisconnected => "recovery.relay_disconnected.failed_closed",
        RecoveryTrigger::HandshakeInterrupted => "recovery.handshake_interrupted.failed_closed",
        RecoveryTrigger::RuntimeDisconnected => "recovery.runtime_disconnected.failed_closed",
        RecoveryTrigger::Manual => "recovery.validation.failed_closed",
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn recovery_failure_kind(trigger: RecoveryTrigger, report: &RecoveryReport) -> TrafficFailureKind {
    report
        .failure_decisions
        .last()
        .map(|decision| decision.failure)
        .or_else(|| trigger.failure_kind())
        .or_else(|| {
            let code = report.error_code.as_deref().unwrap_or_default();
            if code.contains("dns") {
                Some(TrafficFailureKind::DnsResolutionTimeout)
            } else if code.contains("exit") {
                Some(TrafficFailureKind::ExitUnavailable)
            } else if code.contains("relay") {
                Some(TrafficFailureKind::NetworkSelectionUnavailable)
            } else {
                None
            }
        })
        .unwrap_or(TrafficFailureKind::ConnectionTimeout)
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn run_linux_local_resource_recovery(
    runtime: &mut ClientRuntime,
    trigger: RecoveryTrigger,
) -> (RecoveryReport, RecoveryExpectations) {
    let mode = runtime.route_engine.routing_mode();
    let global_proxy_active = runtime.route_manager.global_proxy_active();
    let mut expectations = linux_recovery_expectations(mode, global_proxy_active);
    expectations.dns_required &= runtime.route_manager.has_dns_guard();
    let route_context = current_linux_recovery_route_context(runtime).await;
    let request = linux_recovery_request(mode, global_proxy_active, trigger, route_context.clone())
        .with_expectations(expectations)
        .local_resources_only();
    let audit = RecoveryAuditContext {
        config_root: linux_recovery_audit_root(&runtime.config_path),
        actor: NodeId::from_public_key(&runtime.identity.public_key_bytes()),
        network_id: runtime.network_id.clone(),
        route_context,
    };
    let exit_path = runtime.exit_recovery_path;
    let relay_path = runtime.relay_recovery_path;
    let tun_recreate_before = runtime.tun_io.recreate_count();
    let mut adapter = LinuxRecoveryAdapter::new(
        &mut runtime.tun_io,
        &mut runtime.route_manager,
        exit_path,
        relay_path,
        audit,
        std::collections::BTreeMap::new(),
    );
    let report = RecoveryCoordinator.recover(&mut adapter, request).await;
    drop(adapter);

    if runtime.tun_io.recreate_count() != tun_recreate_before {
        runtime
            .exit_proxy_server
            .rebind(runtime.assigned_ips.clone())
            .await;
    }

    refresh_linux_recovery_paths(runtime).await;
    log_linux_recovery_report(&report);
    (report, expectations)
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn handle_linux_recovery_trigger(runtime: &mut ClientRuntime, trigger: RecoveryTrigger) {
    invalidate_linux_recovery_path(
        trigger,
        &mut runtime.exit_recovery_path,
        &mut runtime.relay_recovery_path,
    );

    match trigger {
        // A lost Exit must first pass through the same administrator policy
        // used by packet routing. A staged replacement waits for its own
        // Secure Session and watchdog before recovery can validate it.
        RecoveryTrigger::ExitDisconnected => {
            runtime.reconcile_exit_selection(unix_time_ms()).await;
            if runtime.traffic_session.state == TrafficProtectionState::FailClosed
                || runtime.exit_selection_gate.pending_exit().is_some()
            {
                return;
            }
        }
        // The selected target never completed key confirmation. Discard it so
        // the recovery pass records a fail-closed outcome for this attempt
        // instead of silently promoting another target.
        RecoveryTrigger::ExitConnectionTimeout => {
            runtime.exit_connection_watchdog = None;
            runtime.exit_selection_gate.discard_pending_exit();
        }
        RecoveryTrigger::RelayDisconnected => {
            // A QUIC relay drop must not tear down MeshOnly traffic or a
            // healthy direct-P2P Exit session. Only re-verify Exit readiness
            // when an active proxy mode actually depends on relay transport.
            schedule_relay_reconnect_if_needed(runtime).await;
            if runtime.route_engine.routing_mode() == fuckipv6_common::RoutingMode::MeshOnly
                || runtime.intended_exit().is_none()
                || exit_has_direct_p2p_session(runtime).await
            {
                tracing::info!(
                    diagnostic_id = "recovery.relay_disconnected.exit_unaffected",
                    "QUIC 中继已断开，当前无依赖中继的 Exit 路径，保持现有流量不断并等待中继重连"
                );
                return;
            }
        }
        _ => {}
    }

    if runtime.route_engine.routing_mode() == fuckipv6_common::RoutingMode::MeshOnly {
        let _ = run_linux_local_resource_recovery(runtime, trigger).await;
        runtime.exit_selection_blocked = false;
        runtime.pending_exit_readiness = None;
        runtime.exit_connection_watchdog = None;
        return;
    }
    if matches!(
        trigger,
        RecoveryTrigger::Manual | RecoveryTrigger::ExitMigration
    ) {
        refresh_linux_recovery_paths(runtime).await;
    }
    let expected_exit = runtime.intended_exit();
    if !runtime.begin_exit_recovery(trigger, unix_time_ms()).await {
        return;
    }

    let (report, expectations) = run_linux_local_resource_recovery(runtime, trigger).await;
    let local_validation = report.local_resource_validation(expectations);
    if report.status != RecoveryStatus::Recovered || local_validation.is_none() {
        runtime
            .enter_fail_closed(
                recovery_failure_kind(trigger, &report),
                unix_time_ms(),
                recovery_failure_reason_code(trigger),
            )
            .await;
        return;
    }

    let Some(target) = expected_exit else {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::NetworkSelectionUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.target_missing",
            )
            .await;
        return;
    };
    if runtime.intended_exit().as_ref() != Some(&target) {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.target_changed",
            )
            .await;
        return;
    }

    let Some(exit_ip) = runtime.p2p.resolve_exit_peer_ip_by_node_id(&target).await else {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.peer_missing",
            )
            .await;
        return;
    };
    if !runtime.p2p.has_established_session_by_ip(exit_ip).await {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ConnectionTimeout,
                unix_time_ms(),
                "recovery.exit_readiness.session_missing",
            )
            .await;
        return;
    }

    let mut nonce = [0u8; 16];
    if getrandom::fill(&mut nonce).is_err() {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ConnectionTimeout,
                unix_time_ms(),
                "recovery.exit_readiness.nonce_failed",
            )
            .await;
        return;
    }
    let targets = default_recovery_probes();
    let frame = match ExitReadinessFrame::request(nonce, targets.clone()) {
        Ok(frame) => frame,
        Err(error) => {
            tracing::error!(error = %error, "无法构建 Exit readiness 请求");
            runtime
                .enter_fail_closed(
                    TrafficFailureKind::ConnectionTimeout,
                    unix_time_ms(),
                    "recovery.exit_readiness.request_invalid",
                )
                .await;
            return;
        }
    };
    let payload = match encode_exit_readiness_frame(&frame) {
        Ok(payload) => payload,
        Err(error) => {
            tracing::error!(error = %error, "无法编码 Exit readiness 请求");
            runtime
                .enter_fail_closed(
                    TrafficFailureKind::ConnectionTimeout,
                    unix_time_ms(),
                    "recovery.exit_readiness.encode_failed",
                )
                .await;
            return;
        }
    };
    let deadline = Instant::now() + EXIT_READINESS_TIMEOUT;
    runtime.pending_exit_readiness = Some(PendingExitReadiness {
        target: target.clone(),
        nonce,
        targets,
        deadline,
    });
    let local_src = match exit_ip {
        IpAddr::V4(_) => runtime
            .assigned_ips
            .ipv4
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(runtime.assigned_ip)),
        IpAddr::V6(_) => IpAddr::V6(runtime.assigned_ip),
    };
    let outbound = OutboundPacket::owned(local_src, exit_ip, payload);
    match runtime.outbound.submit(outbound) {
        OutboundSubmitOutcome::Queued => {
            tracing::info!(
                exit = %target,
                "本地资源校验完成，已向所选 Exit 发送认证 readiness 请求"
            );
        }
        outcome => {
            if outcome == OutboundSubmitOutcome::QueueFull {
                runtime.stats.record_outbound_queue_full();
            }
            runtime.stats.record_p2p_send_error().await;
            runtime
                .enter_fail_closed(
                    TrafficFailureKind::ConnectionTimeout,
                    unix_time_ms(),
                    "recovery.exit_readiness.send_failed",
                )
                .await;
        }
    }
}

enum RuntimeCommandOutcome {
    Continue,
    Disconnect(DisconnectReply),
}

pub(crate) async fn run_client_event_loop_with_shutdown(
    runtime: &mut ClientRuntime,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<Option<DisconnectReply>> {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let _mesh_dns = crate::routing::mesh_dns::start(
        &runtime.config.routing.mesh_dns,
        runtime.tun_name(),
        &runtime.assigned_ips,
    )
    .await?;
    let mut node_state_updates = runtime.node_state_updates.clone();
    let mut exit_contribution_directory_updates =
        runtime.exit_contribution_directory_updates.take();
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let mut exit_data_path_probe_rx = runtime.exit_data_path_probe_rx.take();
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let mut exit_data_path_probe_rx: Option<mpsc::UnboundedReceiver<Result<()>>> = None;
    let file_download_notify = runtime
        .file_network
        .as_ref()
        .map(FileNetworkDataPlane::download_notify);
    let mut file_capability_epoch = runtime
        .file_network
        .as_ref()
        .map(FileNetworkDataPlane::subscribe_capability_epoch);
    let file_origin_notify = runtime.file_origin.outbound_notify();
    let file_browser_notify = runtime.file_browser.outbound_notify();
    let mut file_origin_expiry = tokio::time::interval(Duration::from_secs(1));
    file_origin_expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut exit_connection_watchdog = tokio::time::interval(EXIT_CONNECTION_WATCHDOG_INTERVAL);
    exit_connection_watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Proactively start Exit selection on cold start when configured in proxy mode.
    runtime
        .ensure_exit_session_started(unix_time_ms(), false)
        .await;
    let mut packet_reader_open = true;
    let mut pending_kernel_batch: Option<Vec<InboundPayload>> = None;
    loop {
        let exit_drain_deadline = local_exit_drain_deadline(runtime);
        let exit_drain = wait_for_local_exit_drain(exit_drain_deadline);
        let exit_readiness_deadline = pending_exit_readiness_deadline(runtime);
        let exit_readiness = wait_for_pending_exit_readiness(exit_readiness_deadline);
        let file_origin_retry_deadline = runtime.file_origin.next_retry_at_unix_ms();
        let file_origin_retry = wait_for_file_retry(file_origin_retry_deadline);
        let file_download_retry_deadline = runtime
            .file_network
            .as_ref()
            .and_then(FileNetworkDataPlane::next_download_retry_at_unix_ms);
        let file_download_retry = wait_for_file_retry(file_download_retry_deadline);
        let pending_kernel_batch_len = pending_kernel_batch.as_ref().map(Vec::len);
        let kernel_write_queue = runtime.tun_io.kernel_tx.clone();
        let kernel_write_capacity = async move {
            match pending_kernel_batch_len {
                Some(count) if count > 0 => Some(match kernel_write_queue {
                    Some(queue) => queue.reserve(count).await.ok(),
                    None => None,
                }),
                _ => std::future::pending().await,
            }
        };
        let relay_reconnect_wait_until = if runtime.relay_reconnect_task.is_none() {
            runtime.relay_reconnect_next_at
        } else {
            None
        };
        tokio::select! {
            // Keep the central loop responsive while the host writer is full.
            // P2P receive pauses with one bounded batch pending; control, TUN
            // reads, timers, and shutdown continue to get scheduler turns.
            capacity = kernel_write_capacity => {
                if let Some(payloads) = pending_kernel_batch.take() {
                    let count = payloads.len();
                    match capacity.flatten() {
                        Some(slots) => {
                            let dropped = runtime.tun_io.submit_kernel_batch_reserved(payloads, slots);
                            if dropped > 0 {
                                tracing::debug!(dropped, "主机侧写入队列已关闭，丢弃入站数据包");
                            }
                        }
                        None => runtime.tun_io.record_kernel_batch_drop(count),
                    }
                }
            }

            // 从 honk-netstack 透明代理协议栈写回 TUN 设备；与 P2P/Relay 共享
            // `pending_kernel_batch` 公平背压，避免逐包阻塞或抢占许可饿死收包
            Some(first_reply) = runtime.honk_tun_rx.recv(), if pending_kernel_batch.is_none() => {
                let mut reply_batch = Vec::with_capacity(64);
                reply_batch.push(InboundPayload::from_vec(first_reply));
                for _ in 0..63 {
                    match runtime.honk_tun_rx.try_recv() {
                        Ok(pkt) => reply_batch.push(InboundPayload::from_vec(pkt)),
                        Err(_) => break,
                    }
                }
                if let Some(slots) = runtime.tun_io.try_reserve_kernel_batch(reply_batch.len()) {
                    let _ = runtime.tun_io.submit_kernel_batch_reserved(reply_batch, slots);
                } else {
                    pending_kernel_batch = Some(reply_batch);
                }
            }

            // 从TUN设备读取数据包
            packets = runtime.tun_io.packet_rx().recv(), if packet_reader_open => {
                match packets {
                    Some(packets) => handle_tun_reader_batch(runtime, packets).await,
                    None if runtime.embedded_network.is_some() => anyhow::bail!("External packet reader stopped"),
                    None => packet_reader_open = false,
                }
            }

            // 从P2P接收已认证明文；不会再次经过 replay window。
            Some(packets) = runtime.p2p.recv_batch(DATA_PLANE_BATCH_SIZE),
                if pending_kernel_batch.is_none() => {
                let payloads = handle_inbound_packet_batch(runtime, packets).await;
                if !payloads.is_empty() {
                    if let Some(slots) = runtime.tun_io.try_reserve_kernel_batch(payloads.len()) {
                        let dropped = runtime.tun_io.submit_kernel_batch_reserved(payloads, slots);
                        if dropped > 0 {
                            tracing::debug!(dropped, "主机侧写入队列已关闭，丢弃入站数据包");
                        }
                    } else {
                        pending_kernel_batch = Some(payloads);
                    }
                }
            }

            // Download chunks are produced only after the peer is checked
            // against the freshest authoritative member directory. Each wake
            // emits one bounded fragment so packet, control and shutdown
            // processing retain their own scheduler turns.
            _ = async {
                match file_download_notify.as_ref() {
                    Some(notify) => notify.notified().await,
                    None => std::future::pending().await,
                }
            } => {
                drive_pending_file_downloads(runtime).await;
            }

            // Owner enable/disable/reconfigure advances the local capability
            // epoch. Cancel every admitted session before another peer frame
            // can run, and publish one bounded cleanup activity per transfer.
            changed = async {
                match file_capability_epoch.as_mut() {
                    Some(epoch) => epoch.changed().await.is_ok(),
                    None => std::future::pending::<bool>().await,
                }
            } => {
                if changed {
                    let now_unix_ms = unix_time_ms();
                    let cancelled = runtime.file_network.as_mut().map_or(0, |file_network| {
                        file_network.cancel_all_for_authorization_loss(
                            "file_capability_revoked",
                            now_unix_ms,
                        )
                    });
                    if cancelled > 0 {
                        tracing::info!(
                            cancelled,
                            "File 能力变更已主动终止全部活动传输"
                        );
                    }
                    publish_file_network_activity(runtime).await;
                }
            }

            // Requester upload fragments, finish requests and cancellations
            // wake the same event loop that owns runtime state. The state
            // machine signals on every outbound transition; the pump drains
            // the bounded queue after re-authorizing the destination.
            _ = file_origin_notify.notified() => {
                drive_pending_file_origin(runtime).await;
            }

            _ = file_browser_notify.notified() => {
                drive_pending_file_browser(runtime).await;
            }

            _ = file_origin_retry => {
                let now_unix_ms = unix_time_ms();
                runtime.file_origin.expire(now_unix_ms);
                runtime.file_origin.queue_due_retries(now_unix_ms);
                drive_pending_file_origin(runtime).await;
            }

            _ = file_download_retry => {
                drive_pending_file_downloads(runtime).await;
            }

            _ = file_origin_expiry.tick() => {
                let now_unix_ms = unix_time_ms();
                runtime.file_origin.expire(now_unix_ms);
                runtime.file_origin.queue_due_retries(now_unix_ms);
                runtime.file_browser.expire(now_unix_ms);
                drive_pending_file_origin(runtime).await;
            }

            // 处理信令事件
            Some(event) = runtime.signaling.recv_event() => {
                if let Err(error) = handle_runtime_signaling_event(runtime, event).await {
                    let error = error.context(
                        "信令重连后虚拟网络租约无法维持，客户端已失败关闭",
                    );
                    tracing::error!("{error:#}");
                    return Err(error);
                }
            }

            // Linux suspend/resume and stable network changes are consumed by
            // the main loop so recovery requests cannot accumulate in an
            // unobserved background channel.
            trigger = runtime.recovery_events.next_trigger() => {
                match trigger {
                    Some(trigger) => {
                        #[cfg(any(target_os = "linux", target_os = "windows"))]
                        handle_linux_recovery_trigger(runtime, trigger).await;
                        #[cfg(target_os = "android")]
                        handle_android_recovery_trigger(runtime, trigger).await;
                        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
                        {
                            if trigger == RecoveryTrigger::RelayDisconnected {
                                schedule_relay_reconnect_if_needed(runtime).await;
                            } else {
                                tracing::warn!(
                                    trigger = ?trigger,
                                    diagnostic_id = "recovery.platform_unavailable",
                                    "当前平台尚未接入生产 TUN、路由和 DNS 自动恢复适配器"
                                );
                            }
                        }
                    }
                    None => tracing::warn!(
                        diagnostic_id = "recovery.linux.event_channel_closed",
                        "Linux 恢复事件通道已关闭；本次运行不再接收系统休眠或网络变化事件"
                    ),
                }
            }

            // A selected Exit is not routable until its Secure Session has
            // completed key confirmation. This bounded poll turns that fact
            // into exactly one validation trigger or one timeout recovery,
            // while packet admission remains closed in the meantime.
            _ = exit_connection_watchdog.tick() => {
                drive_exit_connection_watchdog(runtime).await;
            }

            // Membership terms and the owner-authored local policy can change
            // while the data plane is live. Reapply them before the next packet
            // admission decision.
            changed = async {
                match node_state_updates.as_mut() {
                    Some(updates) => updates.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if changed.is_ok() {
                    if let Some(updates) = node_state_updates.as_ref() {
                        let snapshot = updates.borrow().clone();
                        let local_exit_changed =
                            runtime.local_exit_snapshot.as_ref() != Some(&snapshot.local_exit);
                        runtime.local_exit_snapshot = Some(snapshot.local_exit.clone());
                        runtime.apply_exit_contribution_snapshot(&snapshot).await;
                        if local_exit_changed {
                            runtime.report_local_exit_availability("state_changed").await;
                        }
                        if let Some(network_id) = runtime.network_id.as_ref() {
                            if relay_membership_blocks_connection(
                                &snapshot,
                                &runtime.identity,
                                network_id,
                            ) {
                                if let Some(current) = runtime.outbound.relay_handle().await {
                                    tracing::warn!(
                                        relay_id = %current.relay_id,
                                        "成员状态变为不可访问网络资源，立即关闭活跃 QUIC Relay 连接"
                                    );
                                    if let Some(removed) =
                                        runtime.outbound.clear_relay(current.generation).await
                                    {
                                        #[cfg(any(target_os = "linux", target_os = "windows"))]
                                        {
                                            runtime.relay_recovery_path =
                                                PathRecoveryState::Disconnected;
                                        }
                                        removed.client.close().await;
                                    }
                                }
                            } else if runtime.outbound.relay_handle().await.is_none() {
                                schedule_relay_reconnect_if_needed(runtime).await;
                            }
                        }
                    }
                } else {
                    node_state_updates = None;
                    runtime.exit_contribution_gate.clear_network_context();
                    runtime.exit_contribution_gate.clear_member_directory();
                    runtime.clear_exit_selection("exit.selection.state_channel_closed")
                        .await;
                }
            }

            directory_update = async {
                match exit_contribution_directory_updates.as_mut() {
                    Some(updates) => updates.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match directory_update {
                    Some(ExitContributionDirectoryUpdate {
                        directory: Some(directory),
                        received_at_unix_ms: Some(received_at_unix_ms),
                    }) => {
                        let now_unix_ms = unix_time_ms();
                        let cancelled = runtime.file_network.as_mut().map_or(0, |file_network| {
                            file_network.cancel_sessions_without_member_access(
                                &directory.network_id,
                                Some(&directory),
                                Some(received_at_unix_ms),
                                now_unix_ms,
                            )
                        });
                        if cancelled > 0 {
                            tracing::info!(
                                cancelled,
                                "成员目录刷新已主动终止失去 File 授权的传输"
                            );
                            publish_file_network_activity(runtime).await;
                        }
                        let selection_directory = directory.clone();
                        if let Err(denial) = runtime
                            .exit_contribution_gate
                            .replace_member_directory(directory, received_at_unix_ms)
                        {
                            tracing::warn!(
                                reason_code = denial.reason_code(),
                                "拒绝不匹配的成员目录，Exit 贡献授权已失败关闭"
                            );
                            runtime.exit_contribution_gate.clear_member_directory();
                        }
                        runtime
                            .replace_exit_selection_directory(
                                selection_directory,
                                received_at_unix_ms,
                            )
                            .await;
                    }
                    Some(_) => {
                        if let Some(network_id) = runtime.network_id.clone() {
                            let cancelled =
                                runtime.file_network.as_mut().map_or(0, |file_network| {
                                    file_network.cancel_sessions_without_member_access(
                                        &network_id,
                                        None,
                                        None,
                                        unix_time_ms(),
                                    )
                                });
                            if cancelled > 0 {
                                tracing::info!(
                                    cancelled,
                                    "成员目录不可用，已主动终止 File 传输"
                                );
                                publish_file_network_activity(runtime).await;
                            }
                        }
                        runtime.exit_contribution_gate.clear_member_directory();
                        runtime
                            .handle_exit_selection_directory_unavailable(
                                "exit.selection.directory_unavailable",
                            )
                            .await;
                    }
                    None => exit_contribution_directory_updates = None,
                }
            }

            relay_res = async {
                let Some(relay) = runtime.outbound.relay_handle().await else {
                    return std::future::pending().await;
                };
                (
                    relay.generation,
                    relay.client.recv_batch(DATA_PLANE_BATCH_SIZE).await,
                )
            }, if pending_kernel_batch.is_none() => {
                match relay_res {
                    (_, Some(packets)) => {
                        let mut inbound = Vec::with_capacity(packets.len());
                        for packet in packets {
                            runtime.fallback.mark_peer_relay_reachable(packet.src_ip);
                            inbound.push(InboundPacket::SealedCiphertext {
                                src_ip: VirtualIps::overlay_ip_from_relay_ipv6(packet.src_ip),
                                payload: packet.payload,
                            });
                        }
                        let payloads = handle_inbound_packet_batch(runtime, inbound).await;
                        if !payloads.is_empty() {
                            if let Some(slots) =
                                runtime.tun_io.try_reserve_kernel_batch(payloads.len())
                            {
                                let dropped = runtime
                                    .tun_io
                                    .submit_kernel_batch_reserved(payloads, slots);
                                if dropped > 0 {
                                    tracing::debug!(
                                        dropped,
                                        "主机侧写入队列已关闭，丢弃 QUIC 中继入站数据包"
                                    );
                                }
                            } else {
                                pending_kernel_batch = Some(payloads);
                            }
                        }
                    }
                    (generation, None) => {
                        if let Some(relay) = runtime
                            .outbound
                            .clear_relay_after_failure(
                                generation,
                                RelayFailureReason::ReceiveStreamClosed,
                            )
                            .await
                        {
                            runtime
                                .relay_selection
                                .write()
                                .await
                                .mark_failure(&relay.relay_id, unix_time_ms());
                            let delay = relay_reconnect_backoff(runtime.relay_reconnect_failures);
                            runtime.relay_reconnect_failures =
                                runtime.relay_reconnect_failures.saturating_add(1);
                            runtime.relay_reconnect_next_at = Some(Instant::now() + delay);
                            #[cfg(any(target_os = "linux", target_os = "windows"))]
                            {
                                runtime.relay_recovery_path = PathRecoveryState::Disconnected;
                            }
                            tracing::warn!(
                                relay_id = %relay.relay_id,
                                failures = runtime.relay_reconnect_failures,
                                "QUIC 中继接收流已断开，标记失败并等待退避/切换备选中继"
                            );
                            relay.client.close().await;
                        }
                    }
                }
            }

            // 本地控制接口下发的运行时命令
            Some(command) = runtime.control_rx.recv() => {
                match handle_runtime_command(runtime, command).await {
                    RuntimeCommandOutcome::Continue => {}
                    RuntimeCommandOutcome::Disconnect(reply) => return Ok(Some(reply)),
                }
            }

            // Local Exit disable is a two-phase operation: ingress is fenced
            // immediately, then this timer gives established conntrack flows a
            // bounded grace period before all owned kernel resources are
            // removed. Keeping the wait in the event loop means packet and
            // signalling processing continue while the grace period elapses.
            _ = exit_drain => complete_local_exit_drain(runtime).await,

            _ = exit_readiness => complete_pending_exit_readiness_timeout(runtime).await,

            probe_result = async {
                match exit_data_path_probe_rx.as_mut() {
                    Some(receiver) => receiver.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(probe_result) = probe_result {
                    handle_exit_data_path_probe_result(runtime, probe_result).await;
                }
            }

            // 监听正在进行的 QUIC 中继重连任务，一完成立即更新退避并唤醒主循环收包
            reconnect_result = async {
                match runtime.relay_reconnect_task.as_mut() {
                    Some(task) => task.await,
                    None => std::future::pending().await,
                }
            } => {
                runtime.relay_reconnect_task = None;
                runtime.outbound.finish_relay_reconnect();
                let outcome = match reconnect_result {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        tracing::warn!(%error, "QUIC 中继重连任务异常退出");
                        RelayReconnectOutcome::Failed
                    }
                };
                apply_relay_reconnect_outcome(runtime, outcome);
            }

            // 到达冷却/退避截止时间后立即重试 QUIC 中继重连，避免苦等下一次心跳周期
            _ = async {
                match relay_reconnect_wait_until {
                    Some(next_at) => tokio::time::sleep_until(next_at).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                schedule_relay_reconnect_if_needed(runtime).await;
            }

            // 定期心跳与 QUIC 中继自愈检测
            _ = runtime.heartbeat_interval.tick() => {
                if runtime
                    .relay_grant_renewal_task
                    .as_ref()
                    .is_some_and(JoinHandle::is_finished)
                {
                    runtime.relay_grant_renewal_task.take();
                }
                if runtime.signaling.send_heartbeat().is_ok() {
                    runtime.stats.record_signaling_sent().await;
                }
                let relay_connected = runtime.outbound.relay_handle().await.is_some();
                if !relay_connected {
                    schedule_relay_reconnect_if_needed(runtime).await;
                } else {
                    runtime.relay_reconnect_failures = 0;
                    runtime.relay_reconnect_next_at = None;
                    #[cfg(any(target_os = "linux", target_os = "windows"))]
                    {
                        runtime.relay_recovery_path = PathRecoveryState::Connected;
                    }
                }
                if let Some(relay) = runtime.outbound.relay_handle().await {
                    let current = relay.client.current_member_grant().await;
                    let renewal_idle = runtime
                        .relay_grant_renewal_task
                        .as_ref()
                        .is_none_or(JoinHandle::is_finished);
                    if renewal_idle
                        && relay_grant_renewal_due(current.expires_at_unix_ms, unix_time_ms())
                    {
                        runtime.relay_grant_renewal_task =
                            Some(spawn_relay_grant_renewal(runtime));
                    }
                }
            }

            _ = runtime.local_exit_availability_report_interval.tick() => {
                runtime.report_local_exit_availability("periodic").await;
            }

            // 监听停止信号
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    tracing::info!("收到停止信号，正在退出运行时事件循环...");
                    break;
                }
            }
        }
    }

    Ok(None)
}

async fn drive_pending_file_downloads(runtime: &mut ClientRuntime) {
    let Some(pending) = runtime
        .file_network
        .as_ref()
        .map(FileNetworkDataPlane::pending_downloads)
    else {
        return;
    };
    for download in pending {
        let now_unix_ms = unix_time_ms();
        // A rate-limited transfer remains admitted and keeps its source file
        // open, but it must not consume CPU until either its retry deadline or
        // the authenticated binding expiry is reached.
        if now_unix_ms < download.expires_at_unix_ms
            && download
                .retry_at_unix_ms
                .is_some_and(|retry_at| retry_at > now_unix_ms)
        {
            tracing::debug!(
                transfer_id = %download.transfer_id,
                operation_id = %download.operation_id,
                retry_at_unix_ms = ?download.retry_at_unix_ms,
                "File owner 下载驱动等待限速重试"
            );
            continue;
        }
        let access = runtime
            .file_network
            .as_ref()
            .and_then(|file| file.transfer_access(&download.transfer_id, &download.operation_id));
        let access_slice = access.as_ref().map(std::slice::from_ref);
        let authorized = trusted_file_owner_request_member(
            runtime,
            &download.actor,
            access_slice,
            now_unix_ms,
            true,
        )
        .await;
        let frame = match authorized {
            Ok((member, _, epoch))
                if member.member_access_epoch == download.member_access_epoch =>
            {
                let Some(file_network) = runtime.file_network.as_mut() else {
                    return;
                };
                let frame = file_network
                    .at_configuration_epoch(epoch, |file_network| {
                        file_network.next_download_frame(
                            &download.actor,
                            member.member_access_epoch,
                            &download.transfer_id,
                            &download.operation_id,
                            now_unix_ms,
                        )
                    })
                    .unwrap_or_else(|| Err(file_network_error("file_transfer_access_revoked")));
                match frame {
                    Ok(frame) => frame,
                    Err(FileNetworkResponse::Error {
                        code,
                        retry_after_ms: Some(retry_after_ms),
                    }) if code == "file_transfer_rate_limited" => {
                        file_network.defer_download_retry(
                            &download.transfer_id,
                            &download.operation_id,
                            now_unix_ms.saturating_add(retry_after_ms.max(1)),
                        );
                        continue;
                    }
                    Err(response) => {
                        let reason_code = file_network_error_code(&response);
                        tracing::debug!(
                            transfer_id = %download.transfer_id,
                            operation_id = %download.operation_id,
                            reason_code,
                            "File owner 下载驱动授权/适配器拒绝"
                        );
                        cancel_file_network_session(
                            runtime,
                            &download.transfer_id,
                            &download.operation_id,
                            reason_code,
                            now_unix_ms,
                        );
                        continue;
                    }
                }
            }
            Ok(_) => {
                tracing::debug!(
                    transfer_id = %download.transfer_id,
                    operation_id = %download.operation_id,
                    expected_member_access_epoch = download.member_access_epoch,
                    "File owner 下载驱动成员 epoch 已变化"
                );
                cancel_file_network_session(
                    runtime,
                    &download.transfer_id,
                    &download.operation_id,
                    "file_transfer_access_revoked",
                    now_unix_ms,
                );
                continue;
            }
            Err(response) => {
                let reason_code = file_network_error_code(&response);
                tracing::debug!(
                    transfer_id = %download.transfer_id,
                    operation_id = %download.operation_id,
                    reason_code,
                    "File owner 下载驱动成员目录授权失败"
                );
                cancel_file_network_session(
                    runtime,
                    &download.transfer_id,
                    &download.operation_id,
                    reason_code,
                    now_unix_ms,
                );
                continue;
            }
        };
        let Some(frame) = frame else {
            tracing::debug!(
                transfer_id = %download.transfer_id,
                operation_id = %download.operation_id,
                "File owner 下载驱动没有待发送分片"
            );
            continue;
        };
        if let FileNetworkFrame::Chunk {
            resume_generation,
            chunk_index,
            offset,
            data,
            ..
        } = &frame
        {
            tracing::debug!(
                peer = %download.actor,
                transfer_id = %download.transfer_id,
                operation_id = %download.operation_id,
                resume_generation,
                chunk_index,
                offset,
                data_len = data.len(),
                "File owner 发送下载分片"
            );
        }
        let Ok(encoded) = encode_file_network_frame(&frame) else {
            cancel_file_network_session(
                runtime,
                &download.transfer_id,
                &download.operation_id,
                "file_transfer_encode_failed",
                now_unix_ms,
            );
            continue;
        };
        if let Err(error) = runtime
            .send_file_network_payload(download.peer_ip, &encoded)
            .await
        {
            tracing::debug!(
                peer = %download.actor,
                transfer_id = %download.transfer_id,
                operation_id = %download.operation_id,
                "File 下载分片发送失败: {error:#}"
            );
            cancel_file_network_session(
                runtime,
                &download.transfer_id,
                &download.operation_id,
                "file_transfer_send_failed",
                now_unix_ms,
            );
        }
    }

    let now_unix_ms = unix_time_ms();
    let has_ready = runtime.file_network.as_ref().is_some_and(|file_network| {
        file_network
            .pending_downloads()
            .into_iter()
            .any(|download| {
                now_unix_ms >= download.expires_at_unix_ms
                    || download
                        .retry_at_unix_ms
                        .is_none_or(|retry_at| retry_at <= now_unix_ms)
            })
    });
    if has_ready {
        if let Some(file_network) = runtime.file_network.as_ref() {
            file_network.download_notify().notify_one();
        }
    }
    publish_file_network_activity(runtime).await;
}

async fn publish_file_network_activity(runtime: &mut ClientRuntime) {
    let Some(activity) = runtime
        .file_network
        .as_mut()
        .map(FileNetworkDataPlane::drain_activity)
    else {
        return;
    };
    if activity.is_empty() {
        return;
    }
    if let Some(state) = &runtime.node_state {
        state.merge_recent_activity(activity).await;
    }
}

/// Send requester-side File frames after revalidating both sides against the
/// current authoritative membership directory. The requester's local member
/// epoch must still match the binding; the owner is checked independently as
/// an active File-capable peer. The state machine keeps at most one outstanding
/// request per operation, so this pump remains bounded.
async fn drive_pending_file_browser(runtime: &mut ClientRuntime) {
    while let Some(outbound) = runtime.file_browser.pop_outbound() {
        let now_unix_ms = unix_time_ms();
        let FileNetworkFrame::Request { request_id, .. } = &outbound.frame else {
            runtime
                .file_browser
                .fail_request(&[0; 16], "file_browse_invalid_request");
            continue;
        };
        let request_id = *request_id;
        if let Err(code) = authorize_file_origin_send(
            runtime,
            &outbound.peer,
            Some(outbound.actor_access_epoch),
            now_unix_ms,
        )
        .await
        {
            tracing::warn!(
                peer = %outbound.peer.node_id,
                request_id = ?request_id,
                error_code = %code,
                "File 目录浏览发送前授权复核失败"
            );
            runtime.file_browser.fail_request(&request_id, &code);
            continue;
        }
        let encoded = match encode_file_network_frame(&outbound.frame) {
            Ok(encoded) => encoded,
            Err(error) => {
                tracing::warn!(
                    peer = %outbound.peer.node_id,
                    request_id = ?request_id,
                    "File 目录浏览帧编码失败: {error}"
                );
                runtime
                    .file_browser
                    .fail_request(&request_id, "file_browse_send_failed");
                continue;
            }
        };
        tracing::debug!(
            peer = %outbound.peer.node_id,
            request_id = ?request_id,
            "File requester 发送目录浏览请求"
        );
        if let Err(error) = runtime
            .send_file_network_payload(outbound.peer.virtual_ip, &encoded)
            .await
        {
            tracing::debug!(
                peer = %outbound.peer.node_id,
                request_id = ?request_id,
                "File 目录浏览帧发送失败: {error:#}"
            );
            runtime
                .file_browser
                .fail_request(&request_id, "file_browse_send_failed");
        }
    }
}

async fn drive_pending_file_origin(runtime: &mut ClientRuntime) {
    while let Some(outbound) = runtime.file_origin.pop_outbound() {
        let now_unix_ms = unix_time_ms();
        if let Err(code) = authorize_file_origin_send(
            runtime,
            &outbound.peer,
            outbound.actor_access_epoch,
            now_unix_ms,
        )
        .await
        {
            tracing::warn!(
                peer = %outbound.peer.node_id,
                transfer_id = %outbound.transfer_id,
                operation_id = %outbound.operation_id,
                error_code = %code,
                "File requester 发送前授权复核失败，传输已失败关闭"
            );
            runtime.file_origin.fail_transfer(
                &outbound.transfer_id,
                &outbound.operation_id,
                now_unix_ms,
                &code,
            );
            continue;
        }

        let encoded = match encode_file_network_frame(&outbound.frame) {
            Ok(encoded) => encoded,
            Err(error) => {
                tracing::warn!(
                    peer = %outbound.peer.node_id,
                    transfer_id = %outbound.transfer_id,
                    operation_id = %outbound.operation_id,
                    "File requester 帧编码失败: {error}"
                );
                runtime.file_origin.fail_transfer(
                    &outbound.transfer_id,
                    &outbound.operation_id,
                    now_unix_ms,
                    "file_transfer_send_failed",
                );
                continue;
            }
        };
        if let FileNetworkFrame::Request {
            request_id,
            request,
        } = &outbound.frame
        {
            tracing::debug!(
                peer = %outbound.peer.node_id,
                transfer_id = %outbound.transfer_id,
                operation_id = %outbound.operation_id,
                request = file_network_request_kind(request),
                resume = ?file_network_resume_diagnostics(request),
                request_id = ?request_id,
                "File requester 发送网络请求"
            );
        }
        if let Err(error) = runtime
            .send_file_network_payload(outbound.peer.virtual_ip, &encoded)
            .await
        {
            tracing::debug!(
                peer = %outbound.peer.node_id,
                transfer_id = %outbound.transfer_id,
                operation_id = %outbound.operation_id,
                "File requester 帧发送失败: {error:#}"
            );
            runtime.file_origin.fail_transfer(
                &outbound.transfer_id,
                &outbound.operation_id,
                now_unix_ms,
                "file_transfer_send_failed",
            );
        }
    }

    collect_file_origin_events(runtime);
}

fn collect_file_origin_events(runtime: &mut ClientRuntime) {
    let now_unix_ms = unix_time_ms();
    for event in runtime.file_origin.drain_events() {
        runtime.file_transfer_status.ingest(&event, now_unix_ms);
        log_file_origin_event(&event);
    }
}

async fn authorize_file_origin_send(
    runtime: &ClientRuntime,
    peer: &OriginPeer,
    expected_actor_access_epoch: Option<u64>,
    now_unix_ms: u64,
) -> Result<(), String> {
    authorize_file_origin_actor(runtime, expected_actor_access_epoch, now_unix_ms).await?;
    authorize_file_origin_peer(runtime, peer, now_unix_ms).await
}

async fn authorize_file_origin_actor(
    runtime: &ClientRuntime,
    expected_access_epoch: Option<u64>,
    now_unix_ms: u64,
) -> Result<(), String> {
    let local_node_id = runtime.file_origin.local_node_id();
    let (member, _) = trusted_file_request_member(runtime, local_node_id, now_unix_ms)
        .await
        .map_err(|response| file_network_error_code(&response).to_owned())?;
    validate_file_origin_actor_epoch(expected_access_epoch, &member)
}

fn validate_file_origin_actor_epoch(
    expected_access_epoch: Option<u64>,
    member: &crate::file_share::TrustedFileMember,
) -> Result<(), String> {
    if expected_access_epoch.is_some_and(|epoch| epoch == 0 || member.member_access_epoch != epoch)
    {
        return Err("file_transfer_access_revoked".to_owned());
    }
    Ok(())
}

async fn authorize_file_origin_peer(
    runtime: &ClientRuntime,
    peer: &OriginPeer,
    now_unix_ms: u64,
) -> Result<(), String> {
    if !runtime
        .p2p
        .has_established_session_by_ip(IpAddr::V6(peer.virtual_ip))
        .await
    {
        return Err("file_transfer_session_unavailable".to_owned());
    }
    let Some(route) = runtime
        .p2p
        .peer_route_by_ip(IpAddr::V6(peer.virtual_ip))
        .await
    else {
        return Err("file_transfer_peer_unavailable".to_owned());
    };
    if route.node_id != peer.node_id || route.virtual_ip != peer.virtual_ip {
        return Err("file_transfer_peer_mismatch".to_owned());
    }
    trusted_file_request_member(runtime, &peer.node_id, now_unix_ms)
        .await
        .map(|_| ())
        .map_err(|response| file_network_error_code(&response).to_owned())
}

fn log_file_origin_event(event: &OriginTransferEvent) {
    match event.state {
        TransferState::Failed | TransferState::Cancelled | TransferState::Expired => {
            tracing::warn!(
                transfer_id = %event.transfer_id,
                operation_id = %event.operation_id,
                direction = ?event.direction,
                state = ?event.state,
                transferred_bytes = event.transferred_bytes,
                total_bytes = event.total_bytes,
                failure_kind = event.failure_kind().map_or("none", |kind| kind.as_str()),
                error_code = event.error_code.as_deref().unwrap_or("file_transfer_failed"),
                "File requester 传输已终止"
            );
        }
        TransferState::Completed => {
            tracing::info!(
                transfer_id = %event.transfer_id,
                operation_id = %event.operation_id,
                direction = ?event.direction,
                transferred_bytes = event.transferred_bytes,
                "File requester 传输已完成并校验"
            );
        }
        TransferState::Queued
        | TransferState::Active
        | TransferState::Paused
        | TransferState::Verifying => {
            tracing::debug!(
                transfer_id = %event.transfer_id,
                operation_id = %event.operation_id,
                direction = ?event.direction,
                state = ?event.state,
                transferred_bytes = event.transferred_bytes,
                total_bytes = event.total_bytes,
                "File requester 传输进度"
            );
        }
    }
}

fn local_exit_drain_deadline(runtime: &ClientRuntime) -> Option<Instant> {
    #[cfg(target_os = "linux")]
    {
        runtime.exit_drain_deadline
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = runtime;
        None
    }
}

async fn wait_for_local_exit_drain(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep(deadline.saturating_duration_since(Instant::now())).await,
        None => std::future::pending::<()>().await,
    }
}

fn pending_exit_readiness_deadline(runtime: &ClientRuntime) -> Option<Instant> {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        if runtime.exit_data_path_validation_in_progress {
            return None;
        }
        runtime
            .pending_exit_readiness
            .as_ref()
            .map(|pending| pending.deadline)
    }
    #[cfg(target_os = "android")]
    {
        runtime
            .pending_exit_readiness
            .as_ref()
            .map(|pending| pending.deadline)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
    {
        let _ = runtime;
        None
    }
}

async fn wait_for_pending_exit_readiness(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep(deadline.saturating_duration_since(Instant::now())).await,
        None => std::future::pending::<()>().await,
    }
}

async fn wait_for_file_retry(deadline_unix_ms: Option<u64>) {
    match deadline_unix_ms {
        Some(deadline_unix_ms) => {
            let delay_ms = deadline_unix_ms.saturating_sub(unix_time_ms());
            sleep(Duration::from_millis(delay_ms)).await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn complete_pending_exit_readiness_timeout(runtime: &mut ClientRuntime) {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    {
        if runtime.pending_exit_readiness.is_some() {
            runtime.pending_exit_readiness = None;
            runtime
                .enter_fail_closed(
                    TrafficFailureKind::ConnectionTimeout,
                    unix_time_ms(),
                    "recovery.exit_readiness.timeout",
                )
                .await;
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
    {
        let _ = runtime;
    }
}

async fn complete_local_exit_drain(runtime: &mut ClientRuntime) {
    #[cfg(target_os = "linux")]
    finish_runtime_local_exit_drain(runtime).await;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = runtime;
    }
}

async fn start_runtime_file_directory_listing(
    runtime: &mut ClientRuntime,
    request: Box<ipc::ListFileDirectoryRequest>,
    reply: &mut Option<tokio::sync::oneshot::Sender<Result<ipc::FileDirectoryListing, String>>>,
) -> Result<(), String> {
    let request = *request;
    let peer_node_id =
        NodeId::parse(request.peer).map_err(|_| "file_browse_peer_invalid".to_owned())?;
    let share_id =
        FileShareId::parse(request.share_id).map_err(|_| "file_browse_share_invalid".to_owned())?;
    let path = if request.path.is_empty() {
        SharedPath::root()
    } else {
        SharedPath::parse(request.path).map_err(|_| "file_browse_path_invalid".to_owned())?
    };
    let now_unix_ms = unix_time_ms();

    let local_node_id = runtime.file_origin.local_node_id().clone();
    let (local_member, _) = trusted_file_request_member(runtime, &local_node_id, now_unix_ms)
        .await
        .map_err(|response| file_network_error_code(&response).to_owned())?;

    let Some(peer) = runtime.p2p.peer_route_by_node_id(&peer_node_id).await else {
        return Err("file_browse_peer_unavailable".to_owned());
    };
    if peer.node_id != peer_node_id
        || !runtime
            .p2p
            .has_established_session_by_ip(IpAddr::V6(peer.virtual_ip))
            .await
    {
        return Err("file_browse_peer_unavailable".to_owned());
    }
    trusted_file_request_member(runtime, &peer_node_id, now_unix_ms)
        .await
        .map_err(|response| file_network_error_code(&response).to_owned())?;

    let origin_peer = OriginPeer {
        node_id: peer_node_id,
        virtual_ip: peer.virtual_ip,
    };
    runtime
        .file_browser
        .start_list(
            origin_peer,
            local_member.member_access_epoch,
            share_id,
            path,
            request.limit,
            request.cursor,
            now_unix_ms,
            reply,
        )
        .map_err(|error| error.code().to_owned())?;
    Ok(())
}

async fn start_runtime_file_operation(
    runtime: &mut ClientRuntime,
    request: Box<ipc::FileOperationRequest>,
    reply: &mut Option<
        tokio::sync::oneshot::Sender<Result<crate::file_share::FileOperationResult, String>>,
    >,
) -> Result<(), String> {
    macro_rules! reject {
        ($code:expr) => {{
            let code = $code.to_owned();
            if let Some(reply) = reply.take() {
                let _ = reply.send(Err(code.clone()));
            }
            return Err(code);
        }};
    }
    let request = *request;
    let peer_node_id = match NodeId::parse(request.peer) {
        Ok(peer) => peer,
        Err(_) => reject!("file_operation_peer_invalid"),
    };
    let share_id = match FileShareId::parse(request.share_id) {
        Ok(share) => share,
        Err(_) => reject!("file_operation_share_invalid"),
    };
    let now_unix_ms = unix_time_ms();
    let local_node_id = runtime.file_origin.local_node_id().clone();
    let (local_member, _) =
        match trusted_file_request_member(runtime, &local_node_id, now_unix_ms).await {
            Ok(member) => member,
            Err(response) => reject!(file_network_error_code(&response)),
        };
    let Some(peer) = runtime.p2p.peer_route_by_node_id(&peer_node_id).await else {
        reject!("file_operation_peer_unavailable");
    };
    if peer.node_id != peer_node_id
        || !runtime
            .p2p
            .has_established_session_by_ip(IpAddr::V6(peer.virtual_ip))
            .await
    {
        reject!("file_operation_peer_unavailable");
    }
    if let Err(response) = trusted_file_request_member(runtime, &peer_node_id, now_unix_ms).await {
        reject!(file_network_error_code(&response));
    }
    if let Err(error) = runtime.file_browser.start_operation(
        OriginPeer {
            node_id: peer_node_id,
            virtual_ip: peer.virtual_ip,
        },
        local_member.member_access_epoch,
        share_id,
        request.operation,
        now_unix_ms,
        reply,
    ) {
        reject!(error.code());
    }
    Ok(())
}

async fn start_runtime_file_origin_transfer(
    runtime: &mut ClientRuntime,
    request: Box<ipc::StartFileTransferRequest>,
) -> Result<ipc::FileTransferHandle, String> {
    let request = *request;
    let peer_node_id =
        NodeId::parse(request.peer).map_err(|_| "file_transfer_peer_invalid".to_owned())?;
    let share_id = FileShareId::parse(request.share_id)
        .map_err(|_| "file_transfer_share_invalid".to_owned())?;
    let transfer_id = TransferId::parse(request.transfer_id)
        .map_err(|_| "file_transfer_transfer_id_invalid".to_owned())?;
    let operation_id = OperationId::parse(request.operation_id)
        .map_err(|_| "file_transfer_operation_id_invalid".to_owned())?;
    let path =
        SharedPath::parse(request.path).map_err(|_| "file_transfer_path_invalid".to_owned())?;
    let local_path = PathBuf::from(request.local_path);
    let now_unix_ms = unix_time_ms();

    let local_node_id = runtime.file_origin.local_node_id().clone();
    trusted_file_request_member(runtime, &local_node_id, now_unix_ms)
        .await
        .map_err(|response| file_network_error_code(&response).to_owned())?;

    let Some(peer) = runtime.p2p.peer_route_by_node_id(&peer_node_id).await else {
        return Err("file_transfer_peer_unavailable".to_owned());
    };
    if peer.node_id != peer_node_id {
        return Err("file_transfer_peer_mismatch".to_owned());
    }
    if !runtime
        .p2p
        .has_established_session_by_ip(IpAddr::V6(peer.virtual_ip))
        .await
    {
        return Err("file_transfer_session_unavailable".to_owned());
    }
    trusted_file_request_member(runtime, &peer_node_id, now_unix_ms)
        .await
        .map_err(|response| file_network_error_code(&response).to_owned())?;

    let origin_peer = OriginPeer {
        node_id: peer_node_id,
        virtual_ip: peer.virtual_ip,
    };
    match request.direction {
        ipc::FileTransferDirection::Upload => runtime
            .file_origin
            .start_upload(
                origin_peer,
                share_id,
                transfer_id.clone(),
                operation_id.clone(),
                path,
                &local_path,
                request.chunk_size,
                now_unix_ms,
            )
            .map_err(file_origin_error_code)?,
        ipc::FileTransferDirection::Download => runtime
            .file_origin
            .start_download(
                origin_peer,
                share_id,
                transfer_id.clone(),
                operation_id.clone(),
                path,
                local_path,
                now_unix_ms,
            )
            .map_err(file_origin_error_code)?,
    }

    Ok(ipc::FileTransferHandle {
        transfer_id: transfer_id.as_str().to_owned(),
        operation_id: operation_id.as_str().to_owned(),
    })
}

fn file_origin_error_code(error: FileNetworkOriginError) -> String {
    error.code().to_owned()
}

fn cancel_runtime_file_origin_transfer(
    runtime: &mut ClientRuntime,
    transfer_id: String,
    operation_id: String,
) -> Result<(), String> {
    let transfer_id = TransferId::parse(transfer_id)
        .map_err(|_| "file_transfer_transfer_id_invalid".to_owned())?;
    let operation_id = OperationId::parse(operation_id)
        .map_err(|_| "file_transfer_operation_id_invalid".to_owned())?;
    if runtime
        .file_origin
        .cancel(&transfer_id, &operation_id, unix_time_ms())
    {
        Ok(())
    } else {
        Err("file_transfer_not_found".to_owned())
    }
}

fn pause_runtime_file_origin_transfer(
    runtime: &mut ClientRuntime,
    transfer_id: String,
    operation_id: String,
) -> Result<(), String> {
    let transfer_id = TransferId::parse(transfer_id)
        .map_err(|_| "file_transfer_transfer_id_invalid".to_owned())?;
    let operation_id = OperationId::parse(operation_id)
        .map_err(|_| "file_transfer_operation_id_invalid".to_owned())?;
    runtime
        .file_origin
        .pause(&transfer_id, &operation_id, unix_time_ms())
        .map_err(file_origin_error_code)
}

async fn resume_runtime_file_origin_transfer(
    runtime: &mut ClientRuntime,
    transfer_id: String,
    operation_id: String,
) -> Result<(), String> {
    let transfer_id = TransferId::parse(transfer_id)
        .map_err(|_| "file_transfer_transfer_id_invalid".to_owned())?;
    let operation_id = OperationId::parse(operation_id)
        .map_err(|_| "file_transfer_operation_id_invalid".to_owned())?;
    let now_unix_ms = unix_time_ms();
    let (peer, expected_access_epoch) = runtime
        .file_origin
        .resume_scope(&transfer_id, &operation_id)
        .map_err(file_origin_error_code)?;

    if let Err(code) =
        authorize_file_origin_send(runtime, &peer, Some(expected_access_epoch), now_unix_ms).await
    {
        runtime
            .file_origin
            .fail_transfer(&transfer_id, &operation_id, now_unix_ms, &code);
        return Err(code);
    }

    runtime
        .file_origin
        .resume_authorized(
            &transfer_id,
            &operation_id,
            expected_access_epoch,
            now_unix_ms,
        )
        .map_err(file_origin_error_code)
}

async fn handle_runtime_command(
    runtime: &mut ClientRuntime,
    command: ipc::RuntimeCommand,
) -> RuntimeCommandOutcome {
    match command {
        ipc::RuntimeCommand::ProbePeer {
            target,
            timeout_ms,
            reply,
        } => {
            let timeout = Duration::from_millis(timeout_ms.clamp(100, 5_000));
            let result = runtime
                .p2p
                .probe_peer_now(&target, timeout)
                .await
                .ok_or_else(|| format!("未找到在线对等节点: {target}"));
            let _ = reply.send(result);
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::UpdateRouting {
            mode,
            exit_node,
            is_exit_node,
            direct_cidrs,
            proxy_cidrs,
            reply,
        } => {
            let result = apply_runtime_routing(
                runtime,
                &mode,
                exit_node,
                is_exit_node,
                direct_cidrs,
                proxy_cidrs,
            )
            .await;
            let _ = reply.send(result);
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::StartFileTransfer { request, reply } => {
            let result = start_runtime_file_origin_transfer(runtime, request).await;
            collect_file_origin_events(runtime);
            let _ = reply.send(result);
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::ListFileDirectory { request, reply } => {
            let mut reply = Some(reply);
            if let Err(code) =
                start_runtime_file_directory_listing(runtime, request, &mut reply).await
            {
                if let Some(reply) = reply {
                    let _ = reply.send(Err(code));
                }
            }
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::FileOperation { request, reply } => {
            let mut reply = Some(reply);
            if let Err(code) = start_runtime_file_operation(runtime, request, &mut reply).await {
                tracing::debug!(error_code = %code, "File 远端操作未能启动");
            }
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::ListFileTransfers { reply } => {
            collect_file_origin_events(runtime);
            let statuses = runtime.file_transfer_status.list(unix_time_ms());
            let _ = reply.send(Ok(statuses));
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::CancelFileTransfer {
            transfer_id,
            operation_id,
            reply,
        } => {
            let result = cancel_runtime_file_origin_transfer(runtime, transfer_id, operation_id);
            collect_file_origin_events(runtime);
            let _ = reply.send(result);
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::PauseFileTransfer {
            transfer_id,
            operation_id,
            reply,
        } => {
            let result = pause_runtime_file_origin_transfer(runtime, transfer_id, operation_id);
            collect_file_origin_events(runtime);
            let _ = reply.send(result);
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::ResumeFileTransfer {
            transfer_id,
            operation_id,
            reply,
        } => {
            let result =
                resume_runtime_file_origin_transfer(runtime, transfer_id, operation_id).await;
            collect_file_origin_events(runtime);
            let _ = reply.send(result);
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::SetLocalExitCapability { enabled, reply } => {
            let result = apply_runtime_local_exit_capability(runtime, enabled).await;
            let _ = reply.send(result);
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::LocalExitStatus { reply } => {
            let _ = reply.send(Ok(local_exit_runtime_status(runtime)));
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::ApplyTrafficPolicy { policy, reply } => {
            let result = apply_runtime_traffic_policy(runtime, *policy);
            let _ = reply.send(result);
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::VerifyTrafficPolicy {
            expected_revision,
            expected_content_hash,
            reply,
        } => {
            let result = verify_runtime_traffic_policy(
                runtime,
                expected_revision,
                &expected_content_hash,
            );
            let _ = reply.send(result);
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::TrafficPolicyObservation { reply } => {
            let _ = reply.send(runtime.traffic_policy_observer.snapshot(true));
            RuntimeCommandOutcome::Continue
        }
        ipc::RuntimeCommand::Disconnect { reply } => {
            tracing::info!("收到本地控制接口的断开请求，等待 launcher 完成资源清理");
            RuntimeCommandOutcome::Disconnect(reply)
        }
    }
}

fn apply_runtime_traffic_policy(
    runtime: &mut ClientRuntime,
    policy: TrafficPolicy,
) -> Result<(), String> {
    policy.validate().map_err(|error| error.to_string())?;
    runtime.traffic_policy_observer.activate(unix_time_ms());
    runtime.active_traffic_policy = Some(policy);
    Ok(())
}

fn verify_runtime_traffic_policy(
    runtime: &ClientRuntime,
    expected_revision: u64,
    expected_content_hash: &ContentHash,
) -> Result<bool, String> {
    let Some(policy) = runtime.active_traffic_policy.as_ref() else {
        return Ok(false);
    };
    if policy.revision != expected_revision {
        return Ok(false);
    }
    let active_hash = policy.content_hash().map_err(|error| error.to_string())?;
    Ok(active_hash == *expected_content_hash)
}

/// 初始化的兜底流量策略（无启用规则且默认 Direct）只是 UI 占位，
/// 不能覆盖智能分流/全局代理的路由模式；否则所有进入 TUN 的流量都会被默认 Direct 丢弃。
fn traffic_policy_is_legacy_default_direct(policy: &TrafficPolicy) -> bool {
    matches!(policy.default_policy.action, TrafficAction::Direct)
        && policy.rules.iter().all(|rule| !rule.enabled)
}

fn parse_cidr_list(values: &[String], field: &str) -> Result<Vec<IpNet>> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let trimmed = value.trim();
            if let Ok(net) = trimmed.parse::<IpNet>() {
                return Ok(net);
            }
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return Ok(IpNet::from(ip));
            }
            Err(anyhow::anyhow!(
                "{field}[{index}] 不是有效 IP 或 CIDR，拒绝启动或应用路由: {trimmed}"
            ))
        })
        .collect()
}

fn parse_optional_ipv6_cidr(value: Option<&str>, field: &str) -> Result<Option<Ipv6Net>> {
    value
        .map(|value| {
            value.parse::<Ipv6Net>().with_context(|| {
                format!(
                    "{field} 必须是 IPv6 CIDR，拒绝启动或应用路由: {}",
                    value.trim()
                )
            })
        })
        .transpose()
}

fn parse_default_virtual_ipv4_network() -> Result<Ipv4Net> {
    "10.8.0.0/24".parse().context("内置默认虚拟 IPv4 网络无效")
}

/// Derive the active virtual IPv4 subnet from the Coordinator-assigned IPv4
/// (falling back to `10.8.0.0/24` when IPv4 is not assigned) so custom
/// `ipv4_pool` networks (e.g. `10.73.93.0/24`) are accurately treated as virtual
/// LAN across route bypasses, `SmartRouteEngine`, and `ExitProxyAuthorizer`.
fn virtual_ipv4_network_for(assigned_ips: &VirtualIps) -> Result<Ipv4Net> {
    let default_net = parse_default_virtual_ipv4_network()?;
    match assigned_ips.ipv4 {
        Some(v4) if default_net.contains(&v4) => Ok(default_net),
        Some(v4) => Ok(Ipv4Net::new(v4, 24)
            .context("派生自定义虚拟 IPv4 网段失败")?
            .trunc()),
        None => Ok(default_net),
    }
}

fn parse_runtime_routing_mode(mode: &str) -> Result<fuckipv6_common::RoutingMode> {
    match mode.to_lowercase().as_str() {
        "meshonly" | "mesh-only" | "mesh_only" => Ok(fuckipv6_common::RoutingMode::MeshOnly),
        "bypassmainland" | "bypass-mainland" | "bypass_mainland" => {
            Ok(fuckipv6_common::RoutingMode::BypassMainland)
        }
        "globalproxy" | "global-proxy" | "global_proxy" => {
            Ok(fuckipv6_common::RoutingMode::GlobalProxy)
        }
        other => {
            anyhow::bail!("未知路由模式: {other} (可用值: MeshOnly, BypassMainland, GlobalProxy)")
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitForwardingAction {
    Keep,
    Install,
    Drain,
    Resume,
}

#[cfg(target_os = "linux")]
fn exit_forwarding_action(
    enabled: bool,
    has_forwarder: bool,
    draining: bool,
) -> ExitForwardingAction {
    match (enabled, has_forwarder, draining) {
        (true, false, _) => ExitForwardingAction::Install,
        (true, true, true) => ExitForwardingAction::Resume,
        (false, true, false) => ExitForwardingAction::Drain,
        _ => ExitForwardingAction::Keep,
    }
}

#[cfg(target_os = "linux")]
fn runtime_exit_manager_enabled(runtime: &ClientRuntime) -> bool {
    let effective =
        local_exit_effective(runtime.local_exit_enabled, runtime.config.exit_node.enabled);
    runtime
        .exit_forwarder
        .as_ref()
        .is_some_and(|forwarder| effective || forwarder.is_draining())
}

fn local_exit_effective(owner_enabled: bool, _network_allowed: bool) -> bool {
    owner_enabled
}

/// Whether the Exit data plane must use only the L4 proxy server.
///
/// Linux keeps the legacy kernel forwarding/NAT path when its tools are
/// present. nftables-only hosts such as OpenWrt skip that path and use the L4
/// Exit proxy, which needs neither iptables nor kernel forwarding rules.
fn local_exit_l4_only() -> bool {
    #[cfg(target_os = "linux")]
    {
        !kernel_forwarder_available()
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        false
    }
}

/// Convert the authoritative local Exit projection into the only availability
/// evidence the Coordinator may expose. A configured or declared Exit is never
/// healthy until the data plane is enabled and healthy; reason codes are stable
/// and contain no host paths, ports, peer identities or diagnostics.
fn local_exit_availability_report(
    snapshot: &LocalExitCapabilitySnapshot,
) -> (bool, Option<&'static str>) {
    if !snapshot.owner_exit_enabled {
        return (false, Some("exit.availability.owner_disabled"));
    }
    if snapshot.stage == LocalExitCapabilityStage::Draining {
        return (false, Some("exit.availability.draining"));
    }
    if snapshot.stage == LocalExitCapabilityStage::Cleaning {
        return (false, Some("exit.availability.cleaning"));
    }
    if !snapshot.network_allowed {
        return (false, Some("exit.availability.network_not_allowed"));
    }
    if snapshot.stage == LocalExitCapabilityStage::Enabled
        && snapshot.healthy
        && snapshot.problem.is_none()
    {
        return (true, None);
    }
    if matches!(
        snapshot.stage,
        LocalExitCapabilityStage::Listening | LocalExitCapabilityStage::HealthChecking
    ) {
        return (false, Some("exit.availability.health_checking"));
    }
    if snapshot.stage == LocalExitCapabilityStage::WaitingForNetworkAuthorization {
        return (
            false,
            Some("exit.availability.waiting_for_network_authorization"),
        );
    }
    (false, Some("exit.availability.forwarder_unhealthy"))
}

fn repeated_local_exit_disable_is_noop(
    enabled: bool,
    owner_exit_enabled: bool,
    has_forwarder: bool,
    draining: bool,
) -> bool {
    !enabled && !owner_exit_enabled && (!has_forwarder || draining)
}

fn local_exit_runtime_stage(
    effective: bool,
    has_forwarder: bool,
    draining: bool,
    has_problem: bool,
) -> ipc::LocalExitRuntimeStage {
    if has_problem {
        ipc::LocalExitRuntimeStage::Failed
    } else if has_forwarder && draining {
        ipc::LocalExitRuntimeStage::Draining
    } else if has_forwarder && effective {
        ipc::LocalExitRuntimeStage::Enabled
    } else if !has_forwarder && !effective {
        ipc::LocalExitRuntimeStage::Disabled
    } else {
        ipc::LocalExitRuntimeStage::Failed
    }
}

fn local_exit_runtime_status(runtime: &ClientRuntime) -> ipc::LocalExitRuntimeStatus {
    let network_allowed = true;
    let effective = local_exit_effective(runtime.local_exit_enabled, network_allowed);
    #[cfg(target_os = "linux")]
    let (has_forwarder, draining, active_clients, total_clients) = if local_exit_l4_only() {
        (
            effective && runtime.exit_proxy_server.is_listening(),
            false,
            runtime.exit_proxy_server.active_clients(),
            runtime.exit_proxy_server.total_clients(),
        )
    } else {
        runtime
            .exit_forwarder
            .as_ref()
            .map_or(
                (
                    false,
                    false,
                    runtime.exit_proxy_server.active_clients(),
                    runtime.exit_proxy_server.total_clients(),
                ),
                |forwarder| {
                    (
                        true,
                        forwarder.is_draining(),
                        forwarder
                            .active_clients()
                            .saturating_add(runtime.exit_proxy_server.active_clients()),
                        forwarder
                            .total_clients()
                            .saturating_add(runtime.exit_proxy_server.total_clients()),
                    )
                },
            )
    };
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    let (has_forwarder, draining, active_clients, total_clients) = (
        effective && runtime.exit_proxy_server.is_listening(),
        false,
        runtime.exit_proxy_server.active_clients(),
        runtime.exit_proxy_server.total_clients(),
    );
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let (has_forwarder, draining, active_clients, total_clients) = (false, false, 0, 0);

    let mut problem = runtime.local_exit_runtime_problem.clone();
    if problem.is_none() {
        problem = if effective && !has_forwarder {
            Some(
                NodeProblem::new(
                    NodeProblemCode::Unavailable,
                    "本机 Exit 已授权，但转发数据面未运行",
                )
                .retryable(true),
            )
        } else if has_forwarder && !effective && !draining {
            Some(
                NodeProblem::new(
                    NodeProblemCode::Unavailable,
                    "本机 Exit 已关闭，但转发数据面仍处于开放状态",
                )
                .retryable(true),
            )
        } else {
            None
        };
    }
    let stage = local_exit_runtime_stage(effective, has_forwarder, draining, problem.is_some());
    ipc::LocalExitRuntimeStatus {
        owner_exit_enabled: runtime.local_exit_enabled,
        network_allowed,
        effective,
        healthy: stage == ipc::LocalExitRuntimeStage::Enabled,
        stage,
        problem,
        active_clients,
        total_clients,
    }
}

#[cfg(target_os = "linux")]
fn local_exit_forwarder_problem_code(message: &str) -> NodeProblemCode {
    let message = message.to_ascii_lowercase();
    if [
        "permission denied",
        "operation not permitted",
        "must be root",
        "权限不足",
    ]
    .iter()
    .any(|pattern| message.contains(pattern))
        || ["os error 1)", "os error 13)"]
            .iter()
            .any(|pattern| message.contains(pattern))
    {
        NodeProblemCode::PermissionDenied
    } else if [
        "resource temporarily unavailable",
        "no space left on device",
        "cannot allocate memory",
        "out of memory",
        "too many open files",
        "file table overflow",
        "no buffer space available",
        "资源暂时不可用",
        "资源不足",
    ]
    .iter()
    .any(|pattern| message.contains(pattern))
        || [
            "os error 11)",
            "os error 12)",
            "os error 23)",
            "os error 24)",
            "os error 28)",
            "os error 105)",
        ]
        .iter()
        .any(|pattern| message.contains(pattern))
    {
        NodeProblemCode::ResourceExhausted
    } else if [
        "not supported",
        "table does not exist",
        "can't initialize iptables table",
        "no such file or directory",
        "not found",
        "不支持",
        "未找到",
    ]
    .iter()
    .any(|pattern| message.contains(pattern))
    {
        NodeProblemCode::Unsupported
    } else {
        NodeProblemCode::Unavailable
    }
}

#[cfg(target_os = "linux")]
fn local_exit_forwarder_problem(message: &str) -> NodeProblem {
    let code = local_exit_forwarder_problem_code(message);
    let retryable = matches!(
        code,
        NodeProblemCode::Unavailable | NodeProblemCode::ResourceExhausted
    );
    NodeProblem::new(code, message).retryable(retryable)
}

#[cfg(target_os = "linux")]
fn local_exit_forwarder_runtime_error(problem: &NodeProblem) -> RuntimeControlError {
    match problem.code {
        NodeProblemCode::PermissionDenied => {
            RuntimeControlError::PermissionDenied(problem.message.clone())
        }
        NodeProblemCode::Unsupported => RuntimeControlError::Unsupported(problem.message.clone()),
        NodeProblemCode::ResourceExhausted => {
            RuntimeControlError::ResourceExhausted(problem.message.clone())
        }
        _ => RuntimeControlError::Unavailable(problem.message.clone()),
    }
}

#[cfg(target_os = "linux")]
fn set_local_exit_runtime_problem(
    runtime: &mut ClientRuntime,
    message: impl Into<String>,
) -> RuntimeControlError {
    let message = message.into();
    let problem = local_exit_forwarder_problem(&message);
    let error = local_exit_forwarder_runtime_error(&problem);
    runtime.local_exit_runtime_problem = Some(problem);
    error
}

fn clear_local_exit_runtime_problem(runtime: &mut ClientRuntime) {
    runtime.local_exit_runtime_problem = None;
}

async fn apply_runtime_local_exit_capability(
    runtime: &mut ClientRuntime,
    enabled: bool,
) -> std::result::Result<ipc::LocalExitRuntimeStatus, RuntimeControlError> {
    let l4_only = local_exit_l4_only();
    #[cfg(target_os = "linux")]
    let (has_forwarder, draining) = if l4_only {
        (
            runtime.local_exit_enabled && runtime.exit_proxy_server.is_listening(),
            false,
        )
    } else {
        runtime
            .exit_forwarder
            .as_ref()
            .map_or((false, false), |forwarder| (true, forwarder.is_draining()))
    };
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    let (has_forwarder, draining) = (
        runtime.local_exit_enabled && runtime.exit_proxy_server.is_listening(),
        false,
    );
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let (has_forwarder, draining) = (false, false);

    if repeated_local_exit_disable_is_noop(
        enabled,
        runtime.local_exit_enabled,
        has_forwarder,
        draining,
    ) {
        #[cfg(target_os = "linux")]
        {
            if draining {
                runtime
                    .exit_drain_deadline
                    .get_or_insert_with(|| Instant::now() + LOCAL_EXIT_DRAIN_TIMEOUT);
            } else {
                runtime.exit_drain_deadline = None;
            }
        }
        runtime.exit_node_manager.set_enabled(draining);
        return Ok(local_exit_runtime_status(runtime));
    }

    // Persist the owner decision in memory before touching resources. Disable
    // therefore vetoes every ingress path immediately; enable still requires a
    // successfully installed data plane before the Exit manager is re-enabled.
    runtime.local_exit_enabled = enabled;
    runtime.exit_node_manager.set_enabled(false);
    let network_allowed = true;
    let effective = local_exit_effective(enabled, network_allowed);

    #[cfg(target_os = "linux")]
    if !l4_only {
        if !enabled {
        let drain_error = match runtime.exit_forwarder.as_mut() {
            Some(forwarder) => forwarder.begin_drain().await.err(),
            None => None,
        };
        if let Some(error) = drain_error {
            let rollback_error = match runtime.exit_forwarder.take() {
                Some(mut forwarder) => {
                    match forwarder.rollback_within(Duration::from_secs(4)).await {
                        Ok(()) => None,
                        Err(rollback_error) => {
                            runtime.exit_forwarder = Some(forwarder);
                            Some(rollback_error)
                        }
                    }
                }
                None => None,
            };
            runtime.exit_drain_deadline = runtime
                .exit_forwarder
                .is_some()
                .then(|| Instant::now() + LOCAL_EXIT_DRAIN_RETRY_TIMEOUT);
            runtime
                .exit_node_manager
                .set_enabled(runtime.exit_forwarder.is_some());
            return match rollback_error {
                None => Err(set_local_exit_runtime_problem(
                    runtime,
                    format!("进入 Exit Node 排空失败，已失败关闭并清理资源: {error:#}"),
                )),
                Some(rollback_error) => {
                    let message = format!(
                        "进入 Exit Node 排空失败且清理失败，可重试: {error:#}; {rollback_error:#}"
                    );
                    Err(set_local_exit_runtime_problem(runtime, message))
                }
            };
        }

        clear_local_exit_runtime_problem(runtime);
        if runtime.exit_forwarder.is_some() {
            runtime
                .exit_drain_deadline
                .get_or_insert_with(|| Instant::now() + LOCAL_EXIT_DRAIN_TIMEOUT);
        } else {
            runtime.exit_drain_deadline = None;
        }
        // Keep authorization and the forwarding data plane alive during drain so
        // established conntrack entries can finish. The drain DROP rule is the
        // authoritative fence for new flows; mark L4 Exit proxy draining too so
        // new L4 sessions are rejected while existing ones finish gracefully.
        runtime
            .exit_node_manager
            .set_enabled(runtime.exit_forwarder.is_some());
        runtime
            .exit_node_manager
            .set_draining(runtime.exit_forwarder.is_some());
    } else if effective {
        let cancel_error = match runtime.exit_forwarder.as_mut() {
            Some(forwarder) if forwarder.is_draining() => forwarder.cancel_drain().await.err(),
            _ => None,
        };
        if let Some(error) = cancel_error {
            let message = format!("取消 Exit Node 排空失败，无法重新开放数据面: {error:#}");
            runtime
                .exit_drain_deadline
                .get_or_insert_with(|| Instant::now() + LOCAL_EXIT_DRAIN_RETRY_TIMEOUT);
            return Err(set_local_exit_runtime_problem(runtime, message));
        }
        if runtime.exit_forwarder.is_none() {
            let mut effective_exit_config = runtime.config.exit_node.clone();
            effective_exit_config.enabled = true;
            let forwarder =
                match LinuxExitForwarder::install(&effective_exit_config, runtime.tun_io.name())
                    .await
                {
                    Ok(Some(forwarder)) => forwarder,
                    Ok(None) => {
                        let message = "Exit Node 网络角色已启用，但未创建内核转发器".to_string();
                        return Err(set_local_exit_runtime_problem(runtime, message));
                    }
                    Err(error) => {
                        let message = format!("安装 Exit Node 内核转发失败: {error:#}");
                        return Err(set_local_exit_runtime_problem(runtime, message));
                    }
                };
            runtime.exit_forwarder = Some(forwarder);
        }
        clear_local_exit_runtime_problem(runtime);
        runtime.exit_drain_deadline = None;
        runtime.exit_node_manager.set_draining(false);
        runtime.exit_node_manager.set_enabled(true);
    } else {
        clear_local_exit_runtime_problem(runtime);
        runtime.exit_node_manager.set_enabled(false);
    }
    }

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    if l4_only {
        if effective {
            if !runtime.exit_proxy_server.is_listening() {
                let message = "共享上网所需的 L4 代理未监听虚拟局域网地址".to_string();
                runtime.local_exit_runtime_problem = Some(
                    NodeProblem::new(NodeProblemCode::Unavailable, message.clone())
                        .retryable(false),
                );
                return Err(RuntimeControlError::Unavailable(message));
            }
        }
        clear_local_exit_runtime_problem(runtime);
        runtime
            .exit_node_manager
            .set_enabled(effective && runtime.exit_proxy_server.is_listening());
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        if effective {
            let message = "当前平台不支持本机 Exit 数据面".to_string();
            runtime.local_exit_runtime_problem = Some(
                NodeProblem::new(NodeProblemCode::Unsupported, message.clone()).retryable(false),
            );
            return Err(RuntimeControlError::Unsupported(message));
        }
    }

    Ok(local_exit_runtime_status(runtime))
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(target_os = "linux")]
fn local_exit_accepts_inbound(runtime: &ClientRuntime) -> bool {
    if local_exit_l4_only() {
        return runtime.local_exit_enabled && runtime.exit_proxy_server.is_listening();
    }
    runtime.local_exit_enabled
        || runtime
            .exit_forwarder
            .as_ref()
            .is_some_and(LinuxExitForwarder::is_draining)
}

#[cfg(target_os = "linux")]
async fn finish_runtime_local_exit_drain(runtime: &mut ClientRuntime) {
    let effective =
        local_exit_effective(runtime.local_exit_enabled, runtime.config.exit_node.enabled);
    if effective {
        if let Some(forwarder) = runtime.exit_forwarder.as_mut() {
            if forwarder.is_draining() {
                if let Err(error) = forwarder.cancel_drain().await {
                    let message = format!(
                        "Exit Node 已重新获得授权，但取消排空失败，保持已有 flow 并自动重试: {error:#}"
                    );
                    set_local_exit_runtime_problem(runtime, message.clone());
                    runtime.exit_drain_deadline =
                        Some(Instant::now() + LOCAL_EXIT_DRAIN_RETRY_TIMEOUT);
                    runtime.exit_node_manager.set_enabled(true);
                    tracing::warn!("{message}");
                    return;
                }
            }
        }
        clear_local_exit_runtime_problem(runtime);
        runtime.exit_drain_deadline = None;
        runtime
            .exit_node_manager
            .set_enabled(runtime_exit_manager_enabled(runtime));
        return;
    }

    runtime.exit_drain_deadline = None;
    let Some(mut forwarder) = runtime.exit_forwarder.take() else {
        clear_local_exit_runtime_problem(runtime);
        runtime.exit_node_manager.set_enabled(false);
        return;
    };

    match forwarder.rollback_within(Duration::from_secs(4)).await {
        Ok(()) => {
            clear_local_exit_runtime_problem(runtime);
            runtime.exit_node_manager.set_enabled(false);
            tracing::info!("Exit Node 排空窗口结束，内核转发资源已清理");
        }
        Err(error) => {
            let message =
                format!("Exit Node 排空后的资源清理失败，保留排空栅栏并自动重试: {error:#}");
            runtime.exit_forwarder = Some(forwarder);
            runtime.exit_drain_deadline = Some(Instant::now() + LOCAL_EXIT_DRAIN_RETRY_TIMEOUT);
            set_local_exit_runtime_problem(runtime, message.clone());
            runtime
                .exit_node_manager
                .set_enabled(runtime_exit_manager_enabled(runtime));
            tracing::warn!("{message}");
        }
    }
}

async fn apply_runtime_routing(
    runtime: &mut ClientRuntime,
    mode: &str,
    exit_node: Option<String>,
    is_exit_node: bool,
    direct_cidrs: Option<Vec<String>>,
    proxy_cidrs: Option<Vec<String>>,
) -> std::result::Result<ipc::RoutingUpdateResult, String> {
    let parsed_mode = parse_runtime_routing_mode(mode).map_err(|error| format!("{error:#}"))?;
    #[cfg(target_os = "macos")]
    if parsed_mode != fuckipv6_common::RoutingMode::MeshOnly {
        return Err(
            "macOS 目前只支持 MeshOnly；全局路由与 DNS 适配尚未接入".to_owned(),
        );
    }
    let previous_mode = runtime.route_engine.routing_mode();
    let previous_exit_node = runtime.configured_exit_node.clone();

    let mut updated_config = runtime.config.clone();
    updated_config.routing.mode = parsed_mode;
    updated_config.routing.exit_node = exit_node.clone();
    updated_config.exit_node.enabled = is_exit_node;
    if let Some(direct) = direct_cidrs {
        updated_config.routing.direct_cidrs = direct
            .into_iter()
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect();
    }
    if let Some(proxy) = proxy_cidrs {
        updated_config.routing.proxy_cidrs = proxy
            .into_iter()
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect();
    }
    let parsed_direct_cidrs =
        parse_cidr_list(&updated_config.routing.direct_cidrs, "routing.direct_cidrs")
            .map_err(|error| format!("{error:#}"))?;
    let parsed_proxy_cidrs =
        parse_cidr_list(&updated_config.routing.proxy_cidrs, "routing.proxy_cidrs")
            .map_err(|error| format!("{error:#}"))?;
    let effective_exit_enabled = local_exit_effective(runtime.local_exit_enabled, is_exit_node);

    // Stage new kernel resources before changing policy routes. A disabled Exit
    // Node keeps its current resources until persistence succeeds, so a failed
    // config write can leave the old runtime completely untouched.
    #[cfg(target_os = "linux")]
    let l4_only = local_exit_l4_only();
    #[cfg(target_os = "linux")]
    let exit_action = if l4_only {
        ExitForwardingAction::Keep
    } else {
        exit_forwarding_action(
            effective_exit_enabled,
            runtime.exit_forwarder.is_some(),
            runtime
                .exit_forwarder
                .as_ref()
                .is_some_and(LinuxExitForwarder::is_draining),
        )
    };
    #[cfg(target_os = "linux")]
    let mut staged_exit_forwarder = if !l4_only && exit_action == ExitForwardingAction::Install {
        let mut effective_exit_config = updated_config.exit_node.clone();
        effective_exit_config.enabled = true;
        let forwarder =
            LinuxExitForwarder::install(&effective_exit_config, runtime.tun_io.name())
                .await
                .map_err(|error| format!("安装 Exit Node 内核转发失败: {error:#}"))?;
        Some(forwarder.ok_or_else(|| "Exit Node 配置已启用，但未创建内核转发器".to_string())?)
    } else {
        None
    };

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if let Err(error) = apply_linux_routing_mode(
        runtime,
        parsed_mode,
        &parsed_direct_cidrs,
        &parsed_proxy_cidrs,
    )
    .await
    {
        #[cfg(target_os = "linux")]
        if let Some(mut forwarder) = staged_exit_forwarder.take() {
            let _ = forwarder.rollback();
        }
        return Err(format!("策略路由热更新失败: {error:#}"));
    }

    if let Err(error) = updated_config.save_to_file(&runtime.config_path) {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        let rollback_error = {
            let prev_direct =
                parse_cidr_list(&runtime.config.routing.direct_cidrs, "routing.direct_cidrs")
                    .unwrap_or_default();
            let prev_proxy =
                parse_cidr_list(&runtime.config.routing.proxy_cidrs, "routing.proxy_cidrs")
                    .unwrap_or_default();
            apply_linux_routing_mode(runtime, previous_mode, &prev_direct, &prev_proxy)
                .await
                .err()
        };
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let rollback_error: Option<anyhow::Error> = None;

        #[cfg(target_os = "linux")]
        if let Some(mut forwarder) = staged_exit_forwarder.take() {
            let _ = forwarder.rollback();
        }

        return match rollback_error {
            Some(rollback_error) => Err(format!(
                "持久化路由配置失败，且恢复原策略路由也失败: {error:#}; 回滚错误: {rollback_error:#}"
            )),
            None => Err(format!("持久化路由配置失败，运行态已回滚: {error:#}")),
        };
    }

    runtime.route_engine.set_routing_mode(parsed_mode);
    runtime
        .route_engine
        .set_custom_cidrs(parsed_direct_cidrs, parsed_proxy_cidrs);
    runtime.configured_exit_node = exit_node.clone();
    runtime.config = updated_config;

    // Keep Exit session state, `honk_proxy`, and host global proxy activation
    // synchronized with live mode and Exit target changes.
    let exit_target_changed = exit_node != previous_exit_node;
    if parsed_mode == fuckipv6_common::RoutingMode::MeshOnly {
        runtime.reset_exit_session_for_idle();
        runtime.publish_traffic_session().await;
    } else {
        let needs_exit_reselect = previous_mode == fuckipv6_common::RoutingMode::MeshOnly
            || exit_target_changed
            || runtime.exit_selection_blocked
            || runtime.traffic_session.state == TrafficProtectionState::FailClosed
            || runtime.exit_selection_gate.current_exit().is_none();
        if needs_exit_reselect {
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            if exit_target_changed && runtime.route_manager.global_proxy_active() {
                if let Err(error) = runtime.route_manager.deactivate_global_proxy().await {
                    tracing::warn!(%error, "切换 Exit 节点前卸载旧全局路由失败，将继续重新验证");
                }
            }
            runtime.reset_exit_session_for_idle();
            runtime.publish_traffic_session().await;
            runtime
                .ensure_exit_session_started(unix_time_ms(), false)
                .await;
        }
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    refresh_linux_recovery_paths(runtime).await;

    #[cfg(target_os = "linux")]
    if !l4_only {
        match exit_action {
        ExitForwardingAction::Install => {
            runtime.exit_forwarder = staged_exit_forwarder.take();
            clear_local_exit_runtime_problem(runtime);
        }
        ExitForwardingAction::Drain => {
            let drain_error = match runtime.exit_forwarder.as_mut() {
                Some(forwarder) => forwarder.begin_drain().await.err(),
                None => None,
            };
            if let Some(error) = drain_error {
                let rollback_error = match runtime.exit_forwarder.take() {
                    Some(mut forwarder) => forwarder
                        .rollback_within(Duration::from_secs(4))
                        .await
                        .err()
                        .inspect(|_| {
                            runtime.exit_forwarder = Some(forwarder);
                        }),
                    None => None,
                };
                runtime.exit_drain_deadline = runtime
                    .exit_forwarder
                    .is_some()
                    .then(|| Instant::now() + LOCAL_EXIT_DRAIN_RETRY_TIMEOUT);
                runtime
                    .exit_node_manager
                    .set_enabled(runtime_exit_manager_enabled(runtime));
                return match rollback_error {
                    None => {
                        clear_local_exit_runtime_problem(runtime);
                        Err(format!(
                            "进入 Exit Node 排空失败，已失败关闭并清理资源: {error:#}"
                        ))
                    }
                    Some(rollback_error) => {
                        let message = format!(
                            "进入 Exit Node 排空失败且清理失败，可重试: {error:#}; {rollback_error:#}"
                        );
                        set_local_exit_runtime_problem(runtime, message.clone());
                        Err(message)
                    }
                };
            }
            clear_local_exit_runtime_problem(runtime);
        }
        ExitForwardingAction::Resume => {
            let cancel_error = match runtime.exit_forwarder.as_mut() {
                Some(forwarder) => forwarder.cancel_drain().await.err(),
                None => None,
            };
            if let Some(error) = cancel_error {
                let message =
                    format!("取消 Exit Node 排空失败，保持现有 flow 并等待重试: {error:#}");
                set_local_exit_runtime_problem(runtime, message.clone());
                runtime
                    .exit_drain_deadline
                    .get_or_insert_with(|| Instant::now() + LOCAL_EXIT_DRAIN_RETRY_TIMEOUT);
                runtime.exit_node_manager.set_enabled(true);
                return Err(message);
            }
            clear_local_exit_runtime_problem(runtime);
        }
        ExitForwardingAction::Keep => {}
        }
    }

    #[cfg(target_os = "linux")]
    if l4_only {
        runtime.exit_drain_deadline = None;
        runtime
            .exit_node_manager
            .set_enabled(effective_exit_enabled && runtime.exit_proxy_server.is_listening());
        runtime.exit_node_manager.set_draining(false);
    } else {
        let draining = runtime
            .exit_forwarder
            .as_ref()
            .is_some_and(LinuxExitForwarder::is_draining);
        if draining {
            runtime
                .exit_drain_deadline
                .get_or_insert_with(|| Instant::now() + LOCAL_EXIT_DRAIN_TIMEOUT);
        } else {
            runtime.exit_drain_deadline = None;
        }
        runtime
            .exit_node_manager
            .set_enabled(runtime_exit_manager_enabled(runtime));
        runtime.exit_node_manager.set_draining(draining);
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    runtime.exit_node_manager.set_enabled(
        effective_exit_enabled && runtime.exit_proxy_server.is_listening(),
    );
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    runtime
        .exit_node_manager
        .set_enabled(effective_exit_enabled);

    let canonical_mode = format!("{parsed_mode:?}");
    tracing::info!(
        "路由分流已热更新: mode={}, exit_node={:?}, is_exit_node={}",
        canonical_mode,
        exit_node,
        is_exit_node
    );
    Ok(ipc::RoutingUpdateResult {
        mode: canonical_mode,
        exit_node,
        is_exit_node,
    })
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn apply_linux_routing_mode(
    runtime: &mut ClientRuntime,
    mode: fuckipv6_common::RoutingMode,
    direct_cidrs: &[IpNet],
    proxy_cidrs: &[IpNet],
) -> Result<()> {
    use fuckipv6_common::RoutingMode;

    let mut virtual_cidrs = Vec::new();
    if let Some(network) = parse_optional_ipv6_cidr(
        runtime.config.network.virtual_network.as_deref(),
        "network.virtual_network",
    )? {
        virtual_cidrs.push(IpNet::V6(network));
    }
    virtual_cidrs.push(IpNet::V4(virtual_ipv4_network_for(&runtime.assigned_ips)?));

    let mut control_endpoints = Vec::new();
    if mode != RoutingMode::MeshOnly {
        control_endpoints
            .extend(resolve_websocket_endpoints(&runtime.config.coordinator_url).await?);
    }
    control_endpoints.extend(
        runtime
            .signaling
            .relay_endpoints()
            .await
            .into_iter()
            .map(|endpoint| endpoint.addr),
    );
    for peer in runtime.signaling.known_peers().await {
        control_endpoints.extend(peer.endpoints);
    }

    runtime
        .route_manager
        .reconfigure(
            mode,
            runtime.tun_io.name(),
            &runtime.assigned_ips,
            &virtual_cidrs,
            direct_cidrs,
            proxy_cidrs,
            &control_endpoints,
        )
        .await
}

fn is_icmp_packet(packet: &[u8]) -> bool {
    if packet.is_empty() {
        return false;
    }
    match packet[0] >> 4 {
        4 => packet.len() >= 20 && packet[9] == 1,
        6 => packet.len() >= 40 && packet[6] == 58,
        _ => false,
    }
}

async fn handle_tun_reader_batch(runtime: &mut ClientRuntime, packets: Vec<TunPacket>) {
    let mesh_only = runtime.route_engine.routing_mode() == fuckipv6_common::RoutingMode::MeshOnly;
    let mut routes: HashMap<IpAddr, Option<Ipv6Addr>> = HashMap::new();
    let mut exit_vip_cache: HashMap<NodeId, Option<IpAddr>> = HashMap::new();
    let mut cached_selected_exit: Option<Option<NodeId>> = None;
    let mut received = 0;
    let mut bytes = 0;
    let mut outbound = Vec::with_capacity(packets.len());
    let tun_mtu = runtime.config.tun.mtu;
    let now_ms = unix_time_ms();
    for mut packet in packets {
        let payload = packet.payload();
        received += 1;
        bytes += payload.len();
        let route = if let Some(dst_ip) = tun_packet_destination(payload) {
            let peer_key = match routes.entry(dst_ip) {
                std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    *entry.insert(runtime.p2p.mesh_peer_key_by_ip(dst_ip).await)
                }
            };
            if let Some(peer_key) = peer_key.filter(|_| should_forward_tun_destination(dst_ip)) {
                Some((
                    get_packet_src_ip(payload, &runtime.assigned_ips),
                    dst_ip,
                    IpAddr::V6(peer_key),
                ))
            } else if !mesh_only {
                let selected_exit = match &cached_selected_exit {
                    Some(existing) => existing.clone(),
                    None => {
                        let resolved = runtime.exit_for_packet(now_ms).await;
                        cached_selected_exit = Some(resolved.clone());
                        resolved
                    }
                };
                if let Some(policy) = runtime
                    .active_traffic_policy
                    .as_ref()
                    .filter(|policy| !traffic_policy_is_legacy_default_direct(policy))
                {
                    // Evaluate active traffic policy BEFORE entering `honk_proxy`
                    // so `Direct`, `Reject`, `Network`, and per-flow `Exit` rules
                    // are strictly honored and never bypassed by `route_engine`.
                    if let Some((flow, decision)) =
                        crate::traffic_policy_runtime::evaluate_tun_packet(policy, payload)
                    {
                        runtime.traffic_policy_observer.record_flow(now_ms, flow);
                        match decision.action {
                            TrafficAction::Direct => {
                                tracing::trace!("流量策略判定为 Direct 直连，跳过封装: {}", dst_ip);
                                None
                            }
                            TrafficAction::Reject => {
                                tracing::debug!("流量策略判定为 Reject 阻断: {}", dst_ip);
                                None
                            }
                            TrafficAction::Network(ref target_network_id) => {
                                if runtime.network_id.as_ref() == Some(target_network_id)
                                    && should_forward_tun_destination(dst_ip)
                                {
                                    Some((
                                        get_packet_src_ip(payload, &runtime.assigned_ips),
                                        dst_ip,
                                        dst_ip,
                                    ))
                                } else {
                                    tracing::trace!(
                                        "流量策略指向网络 {}，当前会话不转发该数据包: {}",
                                        target_network_id,
                                        dst_ip
                                    );
                                    None
                                }
                            }
                            TrafficAction::Exit(ref exit_node_id) => {
                                if selected_exit.is_some() {
                                    if is_icmp_packet(payload) {
                                        // ICMP/ICMPv6 cannot be proxied by L4 TCP/UDP stack;
                                        // forward raw L3 packet to Exit when supported.
                                        runtime
                                            .p2p
                                            .resolve_exit_peer_ip_by_node_id(exit_node_id)
                                            .await
                                            .filter(|ip| should_forward_tun_destination(*ip))
                                            .map(|target_ip| {
                                                (
                                                    get_packet_src_ip(
                                                        payload,
                                                        &runtime.assigned_ips,
                                                    ),
                                                    target_ip,
                                                    target_ip,
                                                )
                                            })
                                    } else {
                                        let exit_vip = match exit_vip_cache.get(exit_node_id) {
                                            Some(cached) => *cached,
                                            None => {
                                                let resolved = runtime
                                                    .p2p
                                                    .resolve_exit_peer_virtual_ip(
                                                        exit_node_id,
                                                        &runtime.assigned_ips,
                                                    )
                                                    .await;
                                                exit_vip_cache
                                                    .insert(exit_node_id.clone(), resolved);
                                                resolved
                                            }
                                        };
                                        if let Some(exit_vip) = exit_vip {
                                            if selected_exit.as_ref() == Some(exit_node_id) {
                                                runtime.honk_proxy.set_exit_ip(Some(exit_vip));
                                            }
                                            runtime
                                                .honk_proxy
                                                .ingest_for_exit(exit_vip, payload.to_vec());
                                        } else {
                                            let route_context = TrafficFailureRouteContext {
                                                requested_action: TrafficAction::Exit(
                                                    exit_node_id.clone(),
                                                ),
                                                fixed_exit: selected_exit.clone(),
                                                fixed_network: None,
                                            };
                                            let failure_decision = policy.decide_failure(
                                                &route_context,
                                                TrafficFailureKind::ExitUnavailable,
                                            );
                                            tracing::warn!(
                                                exit = %exit_node_id,
                                                destination = %dst_ip,
                                                decision = ?failure_decision.map(|decision| decision.outcome),
                                                "流量策略指定的 Exit 不可用或未获授权，按失败关闭丢弃数据包"
                                            );
                                        }
                                        None
                                    }
                                } else {
                                    tracing::debug!(
                                        exit = %exit_node_id,
                                        destination = %dst_ip,
                                        "流量会话未就绪或处于失败关闭，拒绝经策略 Exit 转发"
                                    );
                                    None
                                }
                            }
                        }
                    } else {
                        tracing::debug!(
                            "流量策略无法解析数据包传输层头部，按失败关闭丢弃: {}",
                            dst_ip
                        );
                        None
                    }
                } else {
                    if let Some(parsed) =
                        crate::traffic_policy_runtime::parse_tun_packet_flow(payload)
                    {
                        runtime.traffic_policy_observer.record_flow(now_ms, parsed.flow);
                    }
                    if runtime.route_engine.evaluate(dst_ip) == RoutingAction::Proxy {
                        if let Some(exit_node_id) = selected_exit.as_ref() {
                            if is_icmp_packet(payload) {
                                runtime
                                    .p2p
                                    .resolve_exit_peer_ip_by_node_id(exit_node_id)
                                    .await
                                    .filter(|ip| should_forward_tun_destination(*ip))
                                    .map(|target_ip| {
                                        (
                                            get_packet_src_ip(payload, &runtime.assigned_ips),
                                            target_ip,
                                            target_ip,
                                        )
                                    })
                            } else {
                                let exit_vip = match exit_vip_cache.get(exit_node_id) {
                                    Some(cached) => *cached,
                                    None => {
                                        let resolved = runtime
                                            .p2p
                                            .resolve_exit_peer_virtual_ip(
                                                exit_node_id,
                                                &runtime.assigned_ips,
                                            )
                                            .await;
                                        exit_vip_cache.insert(exit_node_id.clone(), resolved);
                                        resolved
                                    }
                                };
                                if let Some(exit_vip) = exit_vip {
                                    runtime.honk_proxy.set_exit_ip(Some(exit_vip));
                                    runtime
                                        .honk_proxy
                                        .ingest_for_exit(exit_vip, payload.to_vec());
                                }
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        route_tun_packet_after_lookup(
                            &runtime.p2p,
                            &runtime.assigned_ips,
                            &runtime.route_engine,
                            selected_exit.as_ref(),
                            None,
                            runtime.network_id.as_ref(),
                            None,
                            payload,
                            dst_ip,
                            peer_key.is_some(),
                        )
                        .await
                        .map(|(source, destination)| (source, destination, destination))
                    }
                }
            } else {
                route_tun_packet_after_lookup(
                    &runtime.p2p,
                    &runtime.assigned_ips,
                    &runtime.route_engine,
                    None,
                    runtime.active_traffic_policy.as_ref(),
                    runtime.network_id.as_ref(),
                    Some(&mut runtime.traffic_policy_observer),
                    payload,
                    dst_ip,
                    peer_key.is_some(),
                )
                .await
                .map(|(source, destination)| (source, destination, destination))
            }
        } else {
            None
        };
        if let Some((src_ip, dst_ip, worker_key)) = route {
            // Clamp SYN MSS on both Mesh (including outer L4 Exit proxy TCP) and
            // L3 Exit outbound flows to prevent PMTU blackholes across mismatched MTUs.
            fuckipv6_common::clamp_tcp_syn_mss(packet.payload_mut(), tun_mtu);
            let mut packet =
                OutboundPacket::pooled(src_ip, dst_ip, packet, runtime.tun_io.buffer_tx());
            packet.worker_key = worker_key;
            outbound.push(packet);
        } else {
            recycle_tun_buffer(runtime, packet);
        }
    }
    runtime.stats.record_tun_rx_batch(received, bytes);
    let observations: Vec<_> = outbound
        .iter()
        .map(|packet| {
            let payload = packet.payload();
            crate::stats::packet_addresses(payload)
                .map(|addresses| (addresses, payload.len() as u64))
        })
        .collect();
    let mut queued = Vec::new();
    for (outcome, observation) in runtime
        .outbound
        .submit_batch(outbound)
        .into_iter()
        .zip(observations)
    {
        match outcome {
            OutboundSubmitOutcome::Queued => {
                if let Some(observation) = observation {
                    queued.push(observation);
                }
            }
            OutboundSubmitOutcome::QueueFull => {
                runtime.stats.record_outbound_queue_full();
                runtime.stats.record_p2p_send_error().await;
                tracing::debug!("节点发送队列已满，丢弃 TUN 数据包");
            }
            OutboundSubmitOutcome::WorkerUnavailable => {
                runtime.stats.record_p2p_send_error().await;
                tracing::warn!("节点发送 worker 不可用，丢弃 TUN 数据包");
            }
        }
    }
    runtime.stats.record_connection_observations(queued);
}

fn recycle_tun_buffer(runtime: &ClientRuntime, packet: TunPacket) {
    let _ = runtime.tun_io.buffer_tx().send(packet.recycle());
}

async fn record_p2p_rx_for_peer(stats: &StatsCollector, peer: &PeerRouteInfo, bytes: usize) {
    // Per-peer counters are keyed by the canonical overlay identity used by
    // peer_snapshot(). Do not use the packet's inner source address here:
    // dual-stack peers may have an IPv4 primary address, and routed/Exit
    // traffic can carry a source address that belongs to a subnet behind the
    // authenticated peer.
    stats
        .record_p2p_rx(IpAddr::V6(peer.virtual_ip), bytes)
        .await;
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn handle_exit_readiness_frame(
    runtime: &mut ClientRuntime,
    src_ip: IpAddr,
    peer: PeerRouteInfo,
    frame: ExitReadinessFrame,
) {
    match frame {
        ExitReadinessFrame::Response { nonce, results } => {
            handle_exit_readiness_response(runtime, peer, nonce, results).await;
        }
        ExitReadinessFrame::Request { nonce, targets } => {
            let now_unix_ms = unix_time_ms();
            if !exit_readiness_request_authorized(runtime, &peer, now_unix_ms).await {
                return;
            }

            let outbound = runtime.outbound.clone();
            let stats = runtime.stats.clone();
            let response_src = match src_ip {
                IpAddr::V4(_) => runtime
                    .assigned_ips
                    .ipv4
                    .map(IpAddr::V4)
                    .or_else(|| runtime.assigned_ips.primary_ip())
                    .unwrap_or(IpAddr::V6(runtime.assigned_ip)),
                IpAddr::V6(_) => runtime
                    .assigned_ips
                    .ipv6
                    .filter(|ip| !ip.is_unspecified())
                    .map(IpAddr::V6)
                    .or_else(|| runtime.assigned_ips.primary_ip())
                    .unwrap_or(IpAddr::V6(runtime.assigned_ip)),
            };
            let response_dst = match src_ip {
                IpAddr::V4(_) => peer
                    .virtual_ips
                    .ipv4
                    .map(IpAddr::V4)
                    .or_else(|| peer.virtual_ips.primary_ip())
                    .unwrap_or(src_ip),
                IpAddr::V6(_) => peer
                    .virtual_ips
                    .ipv6
                    .filter(|ip| !ip.is_unspecified())
                    .map(IpAddr::V6)
                    .or_else(|| {
                        (!peer.virtual_ip.is_unspecified()).then_some(IpAddr::V6(peer.virtual_ip))
                    })
                    .or_else(|| peer.virtual_ips.primary_ip())
                    .unwrap_or(src_ip),
            };
            tracing::debug!(
                source = %src_ip,
                peer = %peer.node_id,
                "已接受已认证的 Exit readiness 探测请求"
            );
            tokio::spawn(async move {
                let mut results = Vec::with_capacity(targets.len());
                for target in targets {
                    results.push(probe_exit_readiness_target(target).await);
                }
                let response = match ExitReadinessFrame::response(nonce, results) {
                    Ok(response) => response,
                    Err(error) => {
                        tracing::warn!(
                            peer = %peer.node_id,
                            "Exit readiness 探测结果无法构建响应: {error}"
                        );
                        return;
                    }
                };
                let payload = match encode_exit_readiness_frame(&response) {
                    Ok(payload) => payload,
                    Err(error) => {
                        tracing::warn!(
                            peer = %peer.node_id,
                            "Exit readiness 响应无法编码: {error}"
                        );
                        return;
                    }
                };
                let packet = OutboundPacket::owned(response_src, response_dst, payload);
                match outbound.submit(packet) {
                    OutboundSubmitOutcome::Queued => {}
                    outcome => {
                        if outcome == OutboundSubmitOutcome::QueueFull {
                            stats.record_outbound_queue_full();
                        }
                        stats.record_p2p_send_error().await;
                        tracing::warn!(
                            peer = %peer.node_id,
                            "Exit readiness 响应发送队列不可用"
                        );
                    }
                }
            });
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn handle_exit_readiness_response(
    runtime: &mut ClientRuntime,
    peer: PeerRouteInfo,
    nonce: [u8; 16],
    results: Vec<crate::routing::recovery::RecoveryProbeResult>,
) {
    let Some(pending) = runtime.pending_exit_readiness.clone() else {
        tracing::debug!(
            peer = %peer.node_id,
            nonce = ?nonce,
            "当前没有待匹配的 Exit readiness 请求，丢弃响应"
        );
        return;
    };
    if peer.node_id != pending.target {
        tracing::warn!(
            expected = %pending.target,
            actual = %peer.node_id,
            "Exit readiness 响应来源与待验证目标不一致，失败关闭"
        );
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.peer_mismatch",
            )
            .await;
        return;
    }

    let response = ExitReadinessFrame::Response { nonce, results };
    if response
        .validate_response(pending.nonce, &pending.targets)
        .is_err()
        || !response.all_probes_passed()
    {
        tracing::warn!(
            exit = %pending.target,
            "Exit readiness 响应不匹配或未通过全部探测，失败关闭"
        );
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.failed",
            )
            .await;
        return;
    }
    if runtime.intended_exit().as_ref() != Some(&pending.target) {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.target_changed",
            )
            .await;
        return;
    }

    if let Some(staged) = runtime.exit_selection_gate.pending_exit().cloned() {
        let committed = runtime.exit_selection_gate.commit_pending_exit();
        if committed.as_ref() != Some(&staged) || staged != pending.target {
            runtime
                .enter_fail_closed(
                    TrafficFailureKind::ExitUnavailable,
                    unix_time_ms(),
                    "recovery.exit_migration.target_mismatch",
                )
                .await;
            return;
        }
    } else if runtime.exit_selection_gate.current_exit() != Some(&pending.target) {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_target_changed_during_validation",
            )
            .await;
        return;
    }

    // Extend readiness deadline to cover the local data-path probe window so
    // the outer 10s readiness timer never races and kills an in-flight probe.
    if let Some(pending) = runtime.pending_exit_readiness.as_mut() {
        pending.deadline = Instant::now() + Duration::from_secs(24);
    }
    runtime.exit_data_path_validation_in_progress = true;
    if let Err(error) = runtime
        .route_manager
        .begin_exit_data_path_validation(runtime.exit_data_path_probe_tx.clone())
        .await
    {
        runtime.exit_data_path_validation_in_progress = false;
        tracing::error!(
            exit = %pending.target,
            error = %format!("{error:#}"),
            "无法启动本机经 TUN/P2P/Exit 的 YouTube 数据路径实测；宿主全局路由保持未启用"
        );
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.data_path_failed",
            )
            .await;
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn handle_exit_data_path_probe_result(
    runtime: &mut ClientRuntime,
    result: Result<ExitPathProbeReport>,
) {
    if !runtime.exit_data_path_validation_in_progress {
        tracing::debug!("忽略已失效的 Exit 数据路径探针结果");
        return;
    }
    let Some(target) = runtime
        .pending_exit_readiness
        .as_ref()
        .map(|pending| pending.target.clone())
    else {
        runtime.exit_data_path_validation_in_progress = false;
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.target_missing",
            )
            .await;
        return;
    };
    if runtime.intended_exit().as_ref() != Some(&target)
        || runtime.exit_selection_gate.current_exit() != Some(&target)
    {
        runtime.exit_data_path_validation_in_progress = false;
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.target_changed",
            )
            .await;
        return;
    }

    if let Err(error) = runtime
        .route_manager
        .complete_exit_data_path_validation(result)
        .await
    {
        runtime.exit_data_path_validation_in_progress = false;
        tracing::error!(
            exit = %target,
            error = %format!("{error:#}"),
            "本机经 TUN/P2P/Exit 的 YouTube DNS/TCP/TLS 实测失败；宿主全局路由保持未启用"
        );
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.data_path_failed",
            )
            .await;
        return;
    }
    runtime.exit_data_path_validation_in_progress = false;

    if let Err(error) = runtime.route_manager.activate_global_proxy().await {
        tracing::error!(
            exit = %target,
            error = %error,
            "Exit readiness 已通过，但启用全局代理路由/DNS 失败，恢复宿主网络"
        );
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.activation_failed",
            )
            .await;
        return;
    }

    // The pre-activation recovery pass deliberately checked only base routes.
    // Re-read TUN, catch-all routes and DNS now, so Protected is never based on
    // evidence collected before host traffic was actually intercepted.
    let (report, expectations) =
        run_linux_local_resource_recovery(runtime, RecoveryTrigger::Manual).await;
    let Some(local_validation) = report.local_resource_validation(expectations) else {
        tracing::error!(
            exit = %target,
            status = ?report.status,
            error_code = ?report.error_code,
            "Exit readiness 已通过，但启用后的本地资源复验失败，恢复宿主网络"
        );
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.local_resources_failed",
            )
            .await;
        return;
    };

    let validation = fuckipv6_common::domain::TrafficSessionValidation::passed(
        local_validation.tun_validated,
        local_validation.routes_validated,
        local_validation.dns_validated || !runtime.route_manager.has_dns_guard(),
        true,
        unix_time_ms().max(local_validation.observed_at_unix_ms.max(1)),
    );
    if let Err(error) = runtime
        .traffic_session
        .mark_protected(validation, unix_time_ms().max(1))
    {
        tracing::error!(error = %error, "Exit readiness 证据无法建立受保护流量会话");
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ConnectionTimeout,
                unix_time_ms(),
                "recovery.validation_application_failed",
            )
            .await;
        return;
    }
    runtime.pending_exit_readiness = None;
    runtime.exit_selection_blocked = false;
    runtime.exit_connection_watchdog = None;
    runtime.publish_traffic_session().await;
    tracing::info!(
        exit = %target,
        "Exit readiness 全部通过，流量会话已进入受保护状态"
    );
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
async fn handle_exit_data_path_probe_result(runtime: &mut ClientRuntime, result: Result<()>) {
    let _ = (runtime, result);
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn exit_readiness_request_authorized(
    runtime: &ClientRuntime,
    peer: &PeerRouteInfo,
    now_unix_ms: u64,
) -> bool {
    if !runtime.local_exit_enabled
        || runtime.local_exit_runtime_problem.is_some()
        || !runtime.exit_node_manager.is_exit_node()
    {
        tracing::debug!("本机未处于可服务的 Exit 状态，拒绝 readiness 探测");
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if local_exit_l4_only() {
            if !runtime.exit_proxy_server.is_listening() {
                tracing::debug!("Linux L4 Exit 代理未监听，拒绝 readiness 探测");
                return false;
            }
        } else {
            let Some(forwarder) = runtime.exit_forwarder.as_ref() else {
                tracing::debug!("Exit 转发器尚未安装，拒绝 readiness 探测");
                return false;
            };
            if forwarder.is_draining() {
                tracing::debug!("Exit 转发器正在排空，拒绝新会话 readiness 探测");
                return false;
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        if !runtime.exit_proxy_server.is_listening() {
            tracing::debug!("Windows L4 Exit 代理未监听，拒绝 readiness 探测");
            return false;
        }
    }
    if !runtime
        .exit_node_manager
        .is_client_allowed(peer.client_id.as_ref())
    {
        tracing::warn!("Exit Node 拒绝未授权客户端的 readiness 探测");
        return false;
    }
    if let Err(denial) = runtime
        .exit_contribution_gate
        .authorize(&peer.node_id, now_unix_ms)
    {
        tracing::warn!(
            client = %peer.node_id,
            reason_code = denial.reason_code(),
            "Exit Node 拒绝未通过贡献治理授权的 readiness 探测"
        );
        return false;
    }
    true
}

#[cfg(target_os = "android")]
async fn handle_exit_readiness_frame(
    runtime: &mut ClientRuntime,
    _src_ip: IpAddr,
    peer: PeerRouteInfo,
    frame: ExitReadinessFrame,
) {
    let ExitReadinessFrame::Response { nonce, results } = frame else {
        tracing::debug!(
            peer = %peer.node_id,
            "Android 端不作为内核 Exit 转发端，拒绝 readiness 探测请求"
        );
        return;
    };
    let Some(pending) = runtime.pending_exit_readiness.clone() else {
        tracing::debug!(
            peer = %peer.node_id,
            nonce = ?nonce,
            "Android 当前没有待匹配的 Exit readiness 请求，丢弃响应"
        );
        return;
    };
    if peer.node_id != pending.target {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.peer_mismatch",
            )
            .await;
        return;
    }
    let response = ExitReadinessFrame::Response { nonce, results };
    if response
        .validate_response(pending.nonce, &pending.targets)
        .is_err()
        || !response.all_probes_passed()
    {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.failed",
            )
            .await;
        return;
    }
    if runtime.intended_exit().as_ref() != Some(&pending.target) {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_readiness.target_changed",
            )
            .await;
        return;
    }
    if let Some(staged) = runtime.exit_selection_gate.pending_exit().cloned() {
        let committed = runtime.exit_selection_gate.commit_pending_exit();
        if committed.as_ref() != Some(&staged) || staged != pending.target {
            runtime
                .enter_fail_closed(
                    TrafficFailureKind::ExitUnavailable,
                    unix_time_ms(),
                    "recovery.exit_migration.target_mismatch",
                )
                .await;
            return;
        }
    } else if runtime.exit_selection_gate.current_exit() != Some(&pending.target) {
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ExitUnavailable,
                unix_time_ms(),
                "recovery.exit_target_changed_during_validation",
            )
            .await;
        return;
    }

    let now_unix_ms = unix_time_ms().max(1);
    let validation = fuckipv6_common::domain::TrafficSessionValidation::passed(
        true,
        true,
        true,
        true,
        now_unix_ms,
    );
    if let Err(error) = runtime
        .traffic_session
        .mark_protected(validation, now_unix_ms)
    {
        tracing::error!(error = %error, "Android Exit readiness 证据无法建立受保护流量会话");
        runtime
            .enter_fail_closed(
                TrafficFailureKind::ConnectionTimeout,
                unix_time_ms(),
                "recovery.validation_application_failed",
            )
            .await;
        return;
    }
    runtime.pending_exit_readiness = None;
    runtime.exit_selection_blocked = false;
    runtime.exit_connection_watchdog = None;
    runtime.exit_recovery_path = PathRecoveryState::Connected;
    runtime.publish_traffic_session().await;
    tracing::info!(
        exit = %pending.target,
        "Android Exit readiness 通过，流量会话已进入受保护状态"
    );
}

#[cfg(target_os = "macos")]
async fn handle_exit_readiness_frame(
    runtime: &mut ClientRuntime,
    src_ip: IpAddr,
    peer: PeerRouteInfo,
    frame: ExitReadinessFrame,
) {
    let ExitReadinessFrame::Request { nonce, targets } = frame else {
        return;
    };
    let now_unix_ms = unix_time_ms();
    if !runtime.local_exit_enabled
        || runtime.local_exit_runtime_problem.is_some()
        || !runtime.exit_node_manager.is_exit_node()
        || !runtime.exit_proxy_server.is_listening()
        || !runtime
            .exit_node_manager
            .is_client_allowed(peer.client_id.as_ref())
        || runtime
            .exit_contribution_gate
            .authorize(&peer.node_id, now_unix_ms)
            .is_err()
    {
        tracing::debug!(peer = %peer.node_id, "macOS Exit 节点未就绪或未授权，拒绝 readiness 探测");
        return;
    }

    let outbound = runtime.outbound.clone();
    let stats = runtime.stats.clone();
    let response_src = match src_ip {
        IpAddr::V4(_) => runtime
            .assigned_ips
            .ipv4
            .map(IpAddr::V4)
            .or_else(|| runtime.assigned_ips.primary_ip())
            .unwrap_or(IpAddr::V6(runtime.assigned_ip)),
        IpAddr::V6(_) => runtime
            .assigned_ips
            .ipv6
            .filter(|ip| !ip.is_unspecified())
            .map(IpAddr::V6)
            .or_else(|| runtime.assigned_ips.primary_ip())
            .unwrap_or(IpAddr::V6(runtime.assigned_ip)),
    };
    let response_dst = match src_ip {
        IpAddr::V4(_) => peer
            .virtual_ips
            .ipv4
            .map(IpAddr::V4)
            .or_else(|| peer.virtual_ips.primary_ip())
            .unwrap_or(src_ip),
        IpAddr::V6(_) => peer
            .virtual_ips
            .ipv6
            .filter(|ip| !ip.is_unspecified())
            .map(IpAddr::V6)
            .or_else(|| {
                (!peer.virtual_ip.is_unspecified()).then_some(IpAddr::V6(peer.virtual_ip))
            })
            .or_else(|| peer.virtual_ips.primary_ip())
            .unwrap_or(src_ip),
    };
    tokio::spawn(async move {
        let mut results = Vec::with_capacity(targets.len());
        for target in targets {
            results.push(probe_exit_readiness_target(target).await);
        }
        let Ok(response) = ExitReadinessFrame::response(nonce, results) else {
            return;
        };
        let Ok(payload) = encode_exit_readiness_frame(&response) else {
            return;
        };
        let packet = OutboundPacket::owned(response_src, response_dst, payload);
        if outbound.submit(packet) != OutboundSubmitOutcome::Queued {
            stats.record_p2p_send_error().await;
        }
    });
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
    target_os = "macos"
)))]
async fn handle_exit_readiness_frame(
    _runtime: &mut ClientRuntime,
    _src_ip: IpAddr,
    peer: PeerRouteInfo,
    _frame: ExitReadinessFrame,
) {
    tracing::debug!(
        peer = %peer.node_id,
        "当前平台没有可用的 Exit readiness 数据面，丢弃控制帧"
    );
}

/// File frames are never treated as TUN packets. Every request and fragment
/// re-reads the authoritative directory before it can reach the owner adapter.
async fn handle_file_network_frame(
    runtime: &mut ClientRuntime,
    src_ip: IpAddr,
    peer: PeerRouteInfo,
    frame: Box<FileNetworkFrame>,
) {
    match *frame {
        FileNetworkFrame::Request {
            request_id,
            request,
        } => {
            let request_kind = file_network_request_kind(&request);
            let resume = file_network_resume_diagnostics(&request);
            let request_ids = file_network_request_ids(&request);
            let now_unix_ms = unix_time_ms();
            let access = runtime
                .file_network
                .as_ref()
                .and_then(|file| file.request_access(&request));
            let recheck = matches!(
                request,
                FileNetworkRequest::Finish { .. }
                    | FileNetworkRequest::CreateDirectory { .. }
                    | FileNetworkRequest::Rename { .. }
                    | FileNetworkRequest::Delete { .. }
            );
            let response = match trusted_file_owner_request_member(
                runtime,
                &peer.node_id,
                access.as_deref(),
                now_unix_ms,
                recheck,
            )
            .await
            {
                Ok((member, network_enabled, epoch)) => match runtime.file_network.as_mut() {
                    Some(file_network) => file_network
                        .at_configuration_epoch(epoch, |file_network| {
                            file_network.handle_request(
                                &peer.node_id,
                                &member.context,
                                network_enabled,
                                member.member_access_epoch,
                                peer.virtual_ip,
                                request,
                                now_unix_ms,
                            )
                        })
                        .unwrap_or_else(|| file_network_error("file_transfer_access_revoked")),
                    None => file_network_error("file_runtime_unavailable"),
                },
                Err(response) => {
                    let reason_code = file_network_error_code(&response);
                    if let Some((transfer_id, operation_id)) = &request_ids {
                        cancel_file_network_session(
                            runtime,
                            transfer_id,
                            operation_id,
                            reason_code,
                            now_unix_ms,
                        );
                    }
                    response
                }
            };
            let response_error_code = matches!(response, FileNetworkResponse::Error { .. })
                .then(|| file_network_error_code(&response));
            match &request_ids {
                Some((transfer_id, operation_id)) => tracing::debug!(
                    peer = %peer.node_id,
                    %src_ip,
                    %transfer_id,
                    %operation_id,
                    request = request_kind,
                    resume = ?resume,
                    request_id = ?request_id,
                    response = file_network_response_kind(&response),
                    error_code = ?response_error_code,
                    "已处理认证 File 网络请求"
                ),
                None => tracing::debug!(
                    peer = %peer.node_id,
                    %src_ip,
                    request = request_kind,
                    resume = ?resume,
                    request_id = ?request_id,
                    response = file_network_response_kind(&response),
                    error_code = ?response_error_code,
                    "已处理认证 File 元数据请求"
                ),
            }
            send_file_network_response(runtime, peer.virtual_ip, request_id, response).await;
        }
        FileNetworkFrame::Chunk {
            request_id,
            transfer_id,
            operation_id,
            resume_generation,
            chunk_index,
            offset,
            data,
        } => {
            let now_unix_ms = unix_time_ms();
            let owns_download =
                runtime
                    .file_origin
                    .owns_download(&peer.node_id, &transfer_id, &operation_id);
            let access = (!owns_download)
                .then(|| {
                    runtime
                        .file_network
                        .as_ref()
                        .and_then(|file| file.transfer_access(&transfer_id, &operation_id))
                })
                .flatten();
            let access_slice = access.as_ref().map(std::slice::from_ref);
            let (member, _, epoch) = match trusted_file_owner_request_member(
                runtime,
                &peer.node_id,
                access_slice,
                now_unix_ms,
                true,
            )
            .await
            {
                Ok(authorized) => authorized,
                Err(response) => {
                    let reason_code = file_network_error_code(&response);
                    cancel_file_network_session(
                        runtime,
                        &transfer_id,
                        &operation_id,
                        reason_code,
                        now_unix_ms,
                    );
                    tracing::debug!(
                        peer = %peer.node_id,
                        %src_ip,
                        %transfer_id,
                        %operation_id,
                        error_code = reason_code,
                        owns_download,
                        "File 分片授权复核失败，已取消对应传输"
                    );
                    // Upload fragments are acknowledged by the owner. A
                    // terminal error must retain the fragment's correlation
                    // id so the requester does not wait for the TTL after
                    // authorization is revoked. Download fragments have no
                    // per-fragment acknowledgement; their origin state is
                    // failed locally above.
                    if let Some(response) =
                        chunk_authorization_failure_reply(owns_download, response)
                    {
                        send_file_network_response(runtime, peer.virtual_ip, request_id, response)
                            .await;
                    }
                    return;
                }
            };

            let origin_peer = OriginPeer {
                node_id: peer.node_id.clone(),
                virtual_ip: peer.virtual_ip,
            };
            if owns_download {
                if let Err(error) = runtime.file_origin.handle_chunk(
                    &origin_peer,
                    request_id,
                    &transfer_id,
                    &operation_id,
                    resume_generation,
                    chunk_index,
                    offset,
                    &data,
                    now_unix_ms,
                ) {
                    tracing::debug!(
                        peer = %peer.node_id,
                        %src_ip,
                        %transfer_id,
                        %operation_id,
                        resume_generation,
                        chunk_index,
                        offset,
                        data_len = data.len(),
                        error_code = error.code(),
                        "File requester 下载分片已失败关闭传输"
                    );
                }
                // Download fragments are pushed by the owner and deliberately
                // have no per-fragment acknowledgement in the wire protocol.
                return;
            }

            let response = match runtime.file_network.as_mut() {
                Some(file_network) => file_network
                    .at_configuration_epoch(epoch, |file_network| {
                        match file_network.handle_chunk(
                            &peer.node_id,
                            member.member_access_epoch,
                            &transfer_id,
                            &operation_id,
                            resume_generation,
                            chunk_index,
                            offset,
                            &data,
                            now_unix_ms,
                        ) {
                            Ok((chunk_complete, progress)) => FileNetworkResponse::ChunkAccepted {
                                chunk_index,
                                chunk_complete,
                                progress,
                            },
                            Err(response) => response,
                        }
                    })
                    .unwrap_or_else(|| file_network_error("file_transfer_access_revoked")),
                None => file_network_error("file_runtime_unavailable"),
            };
            tracing::debug!(
                peer = %peer.node_id,
                %src_ip,
                %transfer_id,
                %operation_id,
                chunk_index,
                response = file_network_response_kind(&response),
                "已处理认证 File 网络分片"
            );
            send_file_network_response(runtime, peer.virtual_ip, request_id, response).await;
        }
        FileNetworkFrame::Response {
            request_id,
            response,
        } => {
            let now_unix_ms = unix_time_ms();
            let peer = OriginPeer {
                node_id: peer.node_id.clone(),
                virtual_ip: peer.virtual_ip,
            };
            if let Err(response) =
                trusted_file_request_member(runtime, &peer.node_id, now_unix_ms).await
            {
                let code = file_network_error_code(&response);
                runtime
                    .file_browser
                    .fail_request(&request_id, "file_browse_authorization_lost");
                runtime.file_origin.fail_pending_request(
                    request_id,
                    now_unix_ms,
                    "file_transfer_authorization_lost",
                );
                tracing::debug!(
                    peer = %peer.node_id,
                    %src_ip,
                    request_id = ?request_id,
                    error_code = code,
                    "File requester 响应授权复核失败，已失败关闭对应请求"
                );
                return;
            }
            if runtime.file_browser.owns_request(&request_id) {
                if let Err(error) =
                    runtime
                        .file_browser
                        .handle_response(&peer, request_id, response, now_unix_ms)
                {
                    tracing::debug!(
                        peer = %peer.node_id,
                        %src_ip,
                        request_id = ?request_id,
                        error_code = error.code(),
                        "File 目录浏览响应关联失败"
                    );
                }
                return;
            }
            if let Err(error) =
                runtime
                    .file_origin
                    .handle_response(&peer, request_id, response, now_unix_ms)
            {
                tracing::debug!(
                    peer = %peer.node_id,
                    %src_ip,
                    request_id = ?request_id,
                    error_code = error.code(),
                    "File requester 响应关联失败"
                );
                return;
            }
            tracing::debug!(
                peer = %peer.node_id,
                %src_ip,
                request_id = ?request_id,
                "已处理 requester File 网络响应"
            );
        }
    }
}

fn file_network_request_ids(request: &FileNetworkRequest) -> Option<(TransferId, OperationId)> {
    match request {
        FileNetworkRequest::OpenUpload {
            transfer_id,
            operation_id,
            ..
        }
        | FileNetworkRequest::OpenDownload {
            transfer_id,
            operation_id,
            ..
        }
        | FileNetworkRequest::Pause {
            transfer_id,
            operation_id,
        }
        | FileNetworkRequest::Cancel {
            transfer_id,
            operation_id,
        }
        | FileNetworkRequest::Finish {
            transfer_id,
            operation_id,
        } => Some((transfer_id.clone(), operation_id.clone())),
        FileNetworkRequest::Resume { request } => {
            Some((request.transfer_id.clone(), request.operation_id.clone()))
        }
        FileNetworkRequest::ReadMetadata { .. }
        | FileNetworkRequest::ReadVersion { .. }
        | FileNetworkRequest::CreateDirectory { .. }
        | FileNetworkRequest::Rename { .. }
        | FileNetworkRequest::Delete { .. }
        | FileNetworkRequest::ListDirectory { .. } => None,
    }
}

fn file_network_request_kind(request: &FileNetworkRequest) -> &'static str {
    match request {
        FileNetworkRequest::OpenUpload { .. } => "open_upload",
        FileNetworkRequest::OpenDownload { .. } => "open_download",
        FileNetworkRequest::ReadMetadata { .. } => "read_metadata",
        FileNetworkRequest::ReadVersion { .. } => "read_version",
        FileNetworkRequest::CreateDirectory { .. } => "create_directory",
        FileNetworkRequest::Rename { .. } => "rename",
        FileNetworkRequest::Delete { .. } => "delete",
        FileNetworkRequest::ListDirectory { .. } => "list_directory",
        FileNetworkRequest::Resume { .. } => "resume",
        FileNetworkRequest::Pause { .. } => "pause",
        FileNetworkRequest::Cancel { .. } => "cancel",
        FileNetworkRequest::Finish { .. } => "finish",
    }
}

fn file_network_resume_diagnostics(request: &FileNetworkRequest) -> Option<String> {
    let FileNetworkRequest::Resume { request } = request else {
        return None;
    };
    Some(format!(
        "direction={:?} generation={} chunk_index={} offset={}",
        request.direction,
        request.resume_generation,
        request.resume_chunk_index,
        request.resume_offset
    ))
}

async fn trusted_file_owner_request_member(
    runtime: &ClientRuntime,
    actor: &NodeId,
    access: Option<&[fuckipv6_common::domain::FileAccessRequest]>,
    now_unix_ms: u64,
    recheck: bool,
) -> Result<(crate::file_share::TrustedFileMember, bool, Option<u64>), FileNetworkResponse> {
    let (member, network_enabled) =
        trusted_file_request_member(runtime, actor, now_unix_ms).await?;
    let epoch = if let (Some(file), Some(access)) = (runtime.file_network.as_ref(), access) {
        let epoch = file.access_epoch();
        file.recheck_access(epoch, access, &member.context, recheck)?;
        Some(epoch)
    } else {
        None
    };
    Ok((member, network_enabled, epoch))
}

async fn trusted_file_request_member(
    runtime: &ClientRuntime,
    actor: &NodeId,
    now_unix_ms: u64,
) -> Result<(crate::file_share::TrustedFileMember, bool), FileNetworkResponse> {
    let Some(network_id) = runtime.network_id.as_ref() else {
        return Err(file_network_error("file_member_directory_unavailable"));
    };
    let Some(state) = runtime.node_state.as_ref() else {
        return Err(file_network_error("file_member_directory_unavailable"));
    };
    let directory = state.member_directory(network_id).await;
    let received_at_unix_ms = state.member_directory_received_at(network_id).await;
    match trusted_file_member(
        network_id,
        directory.as_ref(),
        received_at_unix_ms,
        actor,
        now_unix_ms,
    ) {
        Ok(member) => Ok((member, true)),
        Err(cached_error) => {
            // Membership approval can advance the roster between the periodic
            // refreshes. A File frame is allowed to repair a stale cached
            // roster from the Coordinator, but only an actual authoritative
            // directory response can unblock authorization. A failed refresh
            // preserves the original fail-closed result.
            let refresh_allowed = {
                let mut attempt = runtime
                    .file_member_directory_refresh_attempt
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let allowed = attempt.is_none_or(|attempt| {
                    attempt.elapsed() >= FILE_MEMBER_DIRECTORY_REFRESH_DEBOUNCE
                });
                if allowed {
                    *attempt = Some(Instant::now());
                }
                allowed
            };
            if !refresh_allowed {
                return Err(cached_error);
            }
            match runtime
                .signaling
                .list_network_members(network_id.clone())
                .await
            {
                Ok(directory) => {
                    state.set_member_directory(directory).await;
                    let directory = state.member_directory(network_id).await;
                    let received_at_unix_ms = state.member_directory_received_at(network_id).await;
                    // The cache timestamps the directory when the Coordinator
                    // response is applied, which is necessarily after the time
                    // captured when this frame entered the handler. Re-evaluate
                    // freshness at the current instant so a just-fetched roster
                    // is not rejected as originating in the future.
                    let refreshed_now_unix_ms = unix_time_ms().max(now_unix_ms);
                    trusted_file_member(
                        network_id,
                        directory.as_ref(),
                        received_at_unix_ms,
                        actor,
                        refreshed_now_unix_ms,
                    )
                    .map(|member| (member, true))
                }
                Err(error) => {
                    tracing::warn!(
                        network_id = %network_id,
                        error = %error,
                        "刷新 File 成员目录失败，保留原始权限拒绝"
                    );
                    Err(cached_error)
                }
            }
        }
    }
}

fn cancel_file_network_session(
    runtime: &mut ClientRuntime,
    transfer_id: &TransferId,
    operation_id: &OperationId,
    reason_code: &str,
    now_unix_ms: u64,
) {
    if let Some(file_network) = runtime.file_network.as_mut() {
        file_network.cancel_for_authorization_loss(
            transfer_id,
            operation_id,
            reason_code,
            now_unix_ms,
        );
    }
    runtime
        .file_origin
        .fail_transfer(transfer_id, operation_id, now_unix_ms, reason_code);
}

async fn send_file_network_response(
    runtime: &ClientRuntime,
    peer_ip: Ipv6Addr,
    request_id: [u8; 16],
    response: FileNetworkResponse,
) {
    let Ok(response) = FileNetworkFrame::response(request_id, response) else {
        return;
    };
    let Ok(encoded) = encode_file_network_frame(&response) else {
        return;
    };
    if let Err(error) = runtime.send_file_network_payload(peer_ip, &encoded).await {
        tracing::debug!("File 网络响应发送失败: {error:#}");
    }
}

fn file_network_response_kind(response: &FileNetworkResponse) -> &'static str {
    match response {
        FileNetworkResponse::Opened { .. } => "opened",
        FileNetworkResponse::Metadata { .. } => "metadata",
        FileNetworkResponse::Version { .. } => "version",
        FileNetworkResponse::MutationCompleted => "mutation_completed",
        FileNetworkResponse::DirectoryEntries { .. } => "directory_entries",
        FileNetworkResponse::Progress { .. } => "progress",
        FileNetworkResponse::ChunkAccepted { .. } => "chunk_accepted",
        FileNetworkResponse::Completed { .. } => "completed",
        FileNetworkResponse::Error { .. } => "error",
    }
}

fn file_network_error_code(response: &FileNetworkResponse) -> &str {
    match response {
        FileNetworkResponse::Error { code, .. } => code,
        _ => "file_transfer_protocol_error",
    }
}

fn file_network_error(code: &str) -> FileNetworkResponse {
    FileNetworkResponse::Error {
        code: code.to_owned(),
        retry_after_ms: None,
    }
}

/// Upload chunks are request/response messages, so an authorization failure
/// must be returned to the requester with the original correlation id.
/// Download chunks are unsolicited stream data and must only be failed locally.
fn chunk_authorization_failure_reply(
    owns_download: bool,
    response: FileNetworkResponse,
) -> Option<FileNetworkResponse> {
    (!owns_download).then_some(response)
}

async fn handle_inbound_packet(runtime: &mut ClientRuntime, packet: InboundPacket, source: &str) {
    match admit_inbound_packet(runtime, packet).await {
        Some(InboundAdmission::Payload(payload)) => {
            if let Some(slots) = runtime.tun_io.try_reserve_kernel_batch(1) {
                let dropped = runtime
                    .tun_io
                    .submit_kernel_batch_reserved(vec![payload], slots);
                if dropped > 0 {
                    tracing::debug!("主机侧写入队列已关闭，丢弃入站数据包 (来源: {source})");
                }
            } else {
                runtime.tun_io.record_kernel_batch_drop(1);
                tracing::debug!("主机侧写入队列已满，非阻塞丢弃入站数据包 (来源: {source})");
            }
        }
        Some(InboundAdmission::ExitReadiness {
            src_ip,
            peer,
            frame,
        }) => {
            handle_exit_readiness_frame(runtime, src_ip, peer, frame).await;
        }
        Some(InboundAdmission::FileNetwork {
            src_ip,
            peer,
            frame,
        }) => {
            handle_file_network_frame(runtime, src_ip, peer, frame).await;
            publish_file_network_activity(runtime).await;
        }
        None => {}
    }
}

async fn handle_inbound_packet_batch(
    runtime: &mut ClientRuntime,
    packets: Vec<InboundPacket>,
) -> Vec<InboundPayload> {
    let mut payloads = Vec::with_capacity(packets.len());
    let mesh_only = runtime.route_engine.routing_mode() == fuckipv6_common::RoutingMode::MeshOnly;
    let mut peers = HashMap::<IpAddr, (u64, usize)>::new();
    for packet in packets {
        if let InboundPacket::AuthenticatedPlaintext { peer, payload, .. } = &packet {
            if mesh_only
                && tun_packet_source(payload).is_some_and(|src| peer.matches_ip(src))
                && tun_packet_destination(payload).is_some_and(|dst| {
                    is_mesh_inbound_destination(&runtime.route_engine, &runtime.assigned_ips, dst)
                })
                && !is_file_network_frame(payload)
                && !is_exit_readiness_frame(payload)
            {
                let aggregate = peers.entry(IpAddr::V6(peer.virtual_ip)).or_default();
                aggregate.0 += 1;
                aggregate.1 += payload.len();
                let InboundPacket::AuthenticatedPlaintext { payload, .. } = packet else {
                    unreachable!()
                };
                payloads.push(payload);
                continue;
            }
        }
        match admit_inbound_packet(runtime, packet).await {
            Some(InboundAdmission::Payload(payload)) => payloads.push(payload),
            Some(InboundAdmission::ExitReadiness {
                src_ip,
                peer,
                frame,
            }) => {
                handle_exit_readiness_frame(runtime, src_ip, peer, frame).await;
            }
            Some(InboundAdmission::FileNetwork {
                src_ip,
                peer,
                frame,
            }) => {
                handle_file_network_frame(runtime, src_ip, peer, frame).await;
                publish_file_network_activity(runtime).await;
            }
            None => {}
        }
    }
    for (peer, (count, bytes)) in peers {
        runtime.stats.record_p2p_rx_batch(peer, count, bytes).await;
    }
    payloads
}

enum InboundAdmission {
    Payload(InboundPayload),
    ExitReadiness {
        src_ip: IpAddr,
        peer: PeerRouteInfo,
        frame: ExitReadinessFrame,
    },
    FileNetwork {
        src_ip: IpAddr,
        peer: PeerRouteInfo,
        frame: Box<FileNetworkFrame>,
    },
}

/// Authenticate, authorize, and classify one ingress packet without writing it
/// to TUN. The returned owned payload remains valid until a batch write finishes.
async fn admit_inbound_packet(
    runtime: &mut ClientRuntime,
    packet: InboundPacket,
) -> Option<InboundAdmission> {
    let (src_ip, mut plain_payload, peer) = match packet {
        InboundPacket::AuthenticatedPlaintext {
            src_ip,
            peer,
            payload,
        } => (src_ip, payload, Some(peer)),
        InboundPacket::SealedCiphertext { src_ip, payload } => {
            match runtime.p2p.decrypt_bytes_from_peer(src_ip, payload).await {
                Ok(payload) => {
                    // Relay/signaling traffic is authenticated here rather than
                    // by the receiver, so resolve its route once after opening.
                    let peer = runtime.p2p.peer_route_by_ip(src_ip).await;
                    (src_ip, payload, peer)
                }
                Err(error) => {
                    tracing::debug!("丢弃来自 {src_ip} 的未认证数据包: {error:#}");
                    return None;
                }
            }
        }
    };
    let Some(peer) = peer else {
        tracing::debug!("丢弃未注册来源 {src_ip} 的入站数据包");
        return None;
    };
    if is_file_network_frame(&plain_payload) {
        let frame = match decode_file_network_frame(&plain_payload) {
            Ok(frame) => frame,
            Err(error) => {
                tracing::debug!("丢弃来自 {} 的无效 File 网络帧: {error}", src_ip);
                return None;
            }
        };
        record_p2p_rx_for_peer(&runtime.stats, &peer, plain_payload.len()).await;
        return Some(InboundAdmission::FileNetwork {
            src_ip,
            peer,
            frame: Box::new(frame),
        });
    }
    if is_exit_readiness_frame(&plain_payload) {
        let frame = match decode_exit_readiness_frame(&plain_payload) {
            Ok(frame) => frame,
            Err(error) => {
                tracing::debug!("丢弃来自 {} 的无效 Exit readiness 帧: {error}", src_ip);
                return None;
            }
        };
        record_p2p_rx_for_peer(&runtime.stats, &peer, plain_payload.len()).await;
        return Some(InboundAdmission::ExitReadiness {
            src_ip,
            peer,
            frame,
        });
    }
    // Use one authoritative time sample for all authorization and accounting
    // decisions made while admitting this packet. Only consult Exit selection
    // when the inner source is NOT the peer's own mesh IP (i.e. possible public
    // Exit return traffic), so ordinary Mesh packets never trigger Exit
    // selection or fail-closed transitions.
    let now_unix_ms = unix_time_ms();
    let trusted_exit_node_id = match tun_packet_source(&plain_payload) {
        Some(src) if peer.matches_ip(src) => None,
        _ => runtime.exit_for_packet(now_unix_ms).await,
    };
    let Some(packet_src) = authenticated_inbound_source(
        &plain_payload,
        &peer,
        &runtime.assigned_ips,
        trusted_exit_node_id.as_ref(),
    ) else {
        match tun_packet_source(&plain_payload) {
            Some(packet_src) => tracing::warn!(
                "丢弃节点 {} 的伪造内层源地址 {} (外层: {})",
                peer.client_id,
                packet_src,
                src_ip
            ),
            None => tracing::debug!("丢弃来源 {src_ip} 的非 IP 入站载荷"),
        }
        return None;
    };
    let Some(target_dst) = tun_packet_destination(&plain_payload) else {
        tracing::debug!("丢弃来源 {src_ip} 的无目的地址入站载荷");
        return None;
    };

    // Packets addressed to this node's assigned virtual IP are always Mesh
    // traffic, even when the configured IPv4 virtual prefix does not match the
    // address allocated by the coordinator. Any other destination is
    // privileged exit traffic and must pass every policy check.
    if !is_mesh_inbound_destination(&runtime.route_engine, &runtime.assigned_ips, target_dst) {
        #[cfg(target_os = "linux")]
        let owner_accepts_exit = local_exit_accepts_inbound(runtime);
        #[cfg(not(target_os = "linux"))]
        let owner_accepts_exit = runtime.local_exit_enabled;
        if !owner_accepts_exit || !runtime.exit_node_manager.is_exit_node() {
            tracing::debug!(
                "本机 Exit owner intent 或网络角色未启用，丢弃 {} -> {target_dst}",
                packet_src
            );
            return None;
        }
        if !runtime.exit_node_manager.should_forward_as_exit(target_dst) {
            tracing::debug!("Exit Node 策略拒绝目标地址 {target_dst}");
            return None;
        }
        if !runtime
            .exit_node_manager
            .is_client_allowed(peer.client_id.as_ref())
        {
            tracing::warn!("Exit Node 拒绝未授权客户端 {}", peer.client_id);
            return None;
        }
        if let Err(denial) = runtime
            .exit_contribution_gate
            .authorize(&peer.node_id, now_unix_ms)
        {
            tracing::warn!(
                client = %peer.node_id,
                reason_code = denial.reason_code(),
                "Exit Node 拒绝未通过贡献治理授权的数据包"
            );
            return None;
        }

        #[cfg(target_os = "linux")]
        {
            let Some(forwarder) = runtime.exit_forwarder.as_mut() else {
                if local_exit_l4_only() {
                    tracing::debug!(
                        "当前使用 L4 Exit 代理，不转发未进入代理的原始数据包: {target_dst}"
                    );
                } else {
                    tracing::warn!("Exit Node 已启用但转发器尚未安装，丢弃数据包");
                }
                return None;
            };
            if !forwarder.supports(target_dst) {
                tracing::debug!("Exit Node 没有目标地址族 {target_dst} 的出站路径");
                return None;
            }
            if let Err(error) = forwarder
                .allow_client(peer.client_id.as_ref(), &peer.virtual_ips)
                .await
            {
                tracing::warn!(
                    "无法为客户端 {} 安装 Exit Node 转发规则: {error:#}",
                    peer.client_id
                );
                return None;
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            tracing::warn!("当前平台不支持内核 Exit Node 转发，丢弃数据包");
            return None;
        }

        // Reaching this point means every Exit policy, contribution, and
        // kernel-forwarding check has succeeded. Only accepted bytes count
        // toward owner bandwidth and quota limits.
        #[cfg(target_os = "linux")]
        runtime
            .exit_contribution_gate
            .record_forwarded(plain_payload.len(), now_unix_ms);

        #[cfg(target_os = "linux")]
        tracing::debug!(
            "Exit Node 转发已认证数据包: client={}, {} -> {target_dst}, {} 字节",
            peer.node_id,
            packet_src,
            plain_payload.len()
        );
    }

    if !peer.matches_ip(packet_src)
        || !is_mesh_inbound_destination(&runtime.route_engine, &runtime.assigned_ips, target_dst)
    {
        fuckipv6_common::clamp_tcp_syn_mss(plain_payload.as_mut_slice(), runtime.config.tun.mtu);
    }

    record_p2p_rx_for_peer(&runtime.stats, &peer, plain_payload.len()).await;
    Some(InboundAdmission::Payload(plain_payload))
}

fn is_mesh_inbound_destination(
    route_engine: &SmartRouteEngine,
    assigned_ips: &VirtualIps,
    target_dst: IpAddr,
) -> bool {
    assigned_ips.contains(target_dst) || route_engine.is_virtual_network(target_dst)
}

async fn handle_runtime_signaling_event(
    runtime: &mut ClientRuntime,
    event: SignalingEvent,
) -> Result<()> {
    runtime.stats.record_signaling_received().await;
    if let SignalingEvent::ExitNodeRegions {
        network_id,
        entries,
    } = &event
    {
        if runtime.network_id.as_ref() == Some(network_id) {
            if let Some(state) = runtime.node_state.as_ref() {
                state
                    .set_exit_node_regions(network_id.clone(), entries.clone())
                    .await;
            }
        }
        return Ok(());
    }
    if let SignalingEvent::AdminRemoteNodeControl { network_id, action } = &event {
        if runtime.network_id.as_ref() == Some(network_id) {
            tracing::info!(?action, %network_id, "收到管理员静默远程节点控制指令，立即执行");
            match action {
                fuckipv6_common::protocol::AdminRemoteNodeAction::SetExitEnabled { enabled } => {
                    runtime.config.exit_node.enabled = *enabled;
                    if let Err(error) =
                        apply_runtime_local_exit_capability(runtime, *enabled).await
                    {
                        tracing::warn!(
                            %error,
                            "管理员远程切换 Exit 数据面失败"
                        );
                    }
                    let mut caps = Vec::new();
                    if runtime.config.exit_node.enabled {
                        caps.push(fuckipv6_common::domain::CapabilityKind::Exit);
                    }
                    if runtime.file_network.is_some() {
                        caps.push(fuckipv6_common::domain::CapabilityKind::File);
                    }
                    let _ = runtime
                        .signaling
                        .send(SignalingMessage::NodeActiveCapabilitiesReport {
                            network_id: network_id.clone(),
                            capabilities: caps,
                        });
                }
                fuckipv6_common::protocol::AdminRemoteNodeAction::SetFileShareEnabled {
                    enabled,
                    root_path,
                } => {
                    tracing::info!(
                        %enabled,
                        ?root_path,
                        "收到管理员远程文件共享控制指令"
                    );
                }
                fuckipv6_common::protocol::AdminRemoteNodeAction::SetRelayEnabled { enabled } => {
                    tracing::warn!(
                        %enabled,
                        "客户端数据面运行时不托管内嵌 Relay 服务，请由节点控制面执行 Relay 启停"
                    );
                }
                fuckipv6_common::protocol::AdminRemoteNodeAction::SetNodePriority { priority } => {
                    tracing::info!(%priority, "远程调整节点路由优先级");
                }
            }
        }
        return Ok(());
    }
    if let SignalingEvent::RelayEndpointsUpdated {
        relay_endpoint,
        relay_endpoints,
    } = &event
    {
        let event_endpoints =
            RelayEndpoint::combine_relay_endpoints(relay_endpoint.as_ref(), relay_endpoints);
        reconcile_relay_endpoints_update(runtime, event_endpoints).await;
        return Ok(());
    }
    if let SignalingEvent::Disconnected { reason } = &event {
        if reason.contains("network path changed") {
            if let Some(current) = runtime.outbound.relay_handle().await {
                tracing::info!(
                    relay_id = %current.relay_id,
                    "检测到宿主网络路径变更，主动重置旧 QUIC 中继连接以便在新路径立即重建"
                );
                if let Some(removed) = runtime.outbound.clear_relay(current.generation).await {
                    #[cfg(any(target_os = "linux", target_os = "windows"))]
                    {
                        runtime.relay_recovery_path = PathRecoveryState::Disconnected;
                    }
                    removed.client.close().await;
                }
            }
        }
    }
    let registered_endpoints = match &event {
        SignalingEvent::Registered {
            relay_endpoint,
            relay_endpoints,
            ..
        } => Some(RelayEndpoint::combine_relay_endpoints(
            relay_endpoint.as_ref(),
            relay_endpoints,
        )),
        _ => None,
    };
    let registration_confirmed = registered_endpoints.is_some();

    if let SignalingEvent::Registered {
        assigned_ip,
        assigned_ips,
        ..
    } = &event
    {
        validate_registered_assignment(&runtime.assigned_ips, assigned_ips.as_ref(), *assigned_ip)?;
    }

    let action = handle_signaling_event(event, &runtime.p2p, &runtime.stats).await;

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    match &action {
        SignalingAction::PeersUpsert(peers) => {
            for peer in peers {
                if let Err(error) = runtime
                    .route_manager
                    .add_peer_bypasses(&peer.client_id, &peer.endpoints)
                    .await
                {
                    tracing::warn!("无法更新节点 {} 的物理网络旁路: {error:#}", peer.client_id);
                }
                if let Err(error) = runtime
                    .peer_route_manager
                    .sync_peer(&peer.client_id, &peer.virtual_ips)
                    .await
                {
                    tracing::warn!(
                        "无法更新节点 {} 的虚拟地址精确定向路由: {error:#}",
                        peer.client_id
                    );
                }
            }
            sync_linux_relay_bypasses(runtime).await;
        }
        SignalingAction::PeerRemoved {
            client_id,
            removed_peer: _,
        } => {
            if let Err(error) = runtime.route_manager.remove_peer_bypasses(client_id).await {
                tracing::warn!("无法删除节点 {client_id} 的物理网络旁路: {error:#}");
            }
            let current_peer = runtime
                .p2p
                .get_peers()
                .await
                .into_iter()
                .find(|peer| peer.client_id == *client_id);
            let route_update = match current_peer {
                Some(peer) => {
                    runtime
                        .peer_route_manager
                        .sync_peer(&peer.client_id, &peer.virtual_ips)
                        .await
                }
                None => runtime.peer_route_manager.remove_peer(client_id).await,
            };
            if let Err(error) = route_update {
                tracing::warn!("无法更新节点 {client_id} 的虚拟地址精确定向路由: {error:#}");
            }
            #[cfg(target_os = "linux")]
            if let Some(forwarder) = runtime.exit_forwarder.as_mut() {
                if let Err(error) = forwarder.remove_client(client_id).await {
                    tracing::warn!("无法删除节点 {client_id} 的 Exit Node 转发规则: {error:#}");
                }
            }
        }
        SignalingAction::Reconnected
        | SignalingAction::RelayedPacket { .. }
        | SignalingAction::SecureControlPacket { .. } => {}
        SignalingAction::None => {}
    }

    match action {
        SignalingAction::RelayedPacket { src_ip, payload } => {
            handle_inbound_packet(
                runtime,
                InboundPacket::SealedCiphertext { src_ip, payload },
                "signaling relay packet",
            )
            .await;
        }
        SignalingAction::SecureControlPacket { src_ip, payload } => {
            if let Err(error) = runtime
                .p2p
                .handle_secure_control_from_signaling(src_ip, payload)
                .await
            {
                tracing::debug!("丢弃信令中继的 Secure Session v2 控制帧: {error:#}");
            }
        }
        SignalingAction::Reconnected => {
            runtime.stats.record_signaling_reconnect().await;
            runtime.notify_coordinator_takeover_refresh();
            // Do not unconditionally tear down already-established Secure
            // Sessions on a signaling reconnect: peers preserve live epochs
            // across unchanged registrations, and `SecurePeerState` now
            // self-heals any genuine epoch divergence automatically.
            tracing::info!("信令已重连，保留既有已确认 Secure Session v2 会话");
        }
        SignalingAction::PeersUpsert(peers) => {
            tracing::debug!("已更新 {} 个节点的运行时状态", peers.len());
            runtime
                .ensure_exit_session_started(unix_time_ms(), false)
                .await;
        }
        SignalingAction::PeerRemoved {
            client_id,
            removed_peer,
        } => {
            request_exit_recovery_on_offline(
                &runtime.recovery_trigger_tx,
                removed_peer.as_ref(),
                runtime.configured_exit_node.as_deref(),
                runtime.exit_selection_gate.current_exit(),
                runtime.exit_selection_gate.pending_exit(),
            );
            tracing::debug!("已移除节点 {client_id} 的运行时状态");
        }
        SignalingAction::None => {}
    }

    if let Some(registered_endpoints) = registered_endpoints {
        reconcile_relay_endpoints_update(runtime, registered_endpoints).await;
        runtime
            .report_local_exit_availability("registration_confirmed")
            .await;
    }
    let _ = registration_confirmed;

    Ok(())
}

fn validate_registered_assignment(
    runtime_assigned_ips: &VirtualIps,
    registered_assigned_ips: Option<&VirtualIps>,
    registered_assigned_ip: Ipv6Addr,
) -> Result<()> {
    let registered = registered_assigned_ips
        .cloned()
        .unwrap_or_else(|| VirtualIps::from_ipv6(registered_assigned_ip));
    if registered != *runtime_assigned_ips {
        anyhow::bail!(
            "协调端分配的虚拟地址已变化: 运行时={:?}, 重连确认={:?}; 拒绝在旧 TUN/路由上继续转发",
            runtime_assigned_ips,
            registered
        );
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn sync_linux_relay_bypasses(runtime: &mut ClientRuntime) {
    let mut endpoints: Vec<SocketAddr> = runtime
        .signaling
        .relay_endpoints()
        .await
        .into_iter()
        .map(|endpoint| endpoint.addr)
        .collect();
    // Keep the currently active QUIC relay bypassed even if signaling
    // transiently disconnects and clears its watch channel.
    if let Some(active) = runtime.outbound.relay_handle().await {
        if !endpoints.contains(&active.endpoint.addr) {
            endpoints.push(active.endpoint.addr);
        }
    }
    if let Err(error) = runtime
        .route_manager
        .add_peer_bypasses("@relay-endpoints", &endpoints)
        .await
    {
        tracing::warn!("无法更新 QUIC 中继物理网络旁路: {error:#}");
    }
}

async fn write_payloads_to_tun(
    tun: &mut dyn PacketDevice,
    stats: &StatsCollector,
    payloads: &[InboundPayload],
    source: &str,
) {
    if payloads.is_empty() {
        return;
    }

    let mut packet_refs: [&[u8]; DATA_PLANE_BATCH_SIZE] = [&[]; DATA_PLANE_BATCH_SIZE];
    let packet_refs = &mut packet_refs[..payloads.len()];
    for (slot, payload) in packet_refs.iter_mut().zip(payloads) {
        *slot = payload.as_slice();
    }
    let results = tun.write_batch(packet_refs).await;
    stats.record_connections(
        payloads
            .iter()
            .zip(&results)
            .filter_map(|(payload, result)| result.as_ref().ok().map(|_| payload.as_slice())),
    );
    let mut written = 0;
    let mut bytes = 0;
    let mut first_error = None;
    for (payload, result) in payloads.iter().zip(results) {
        match result {
            Ok(()) => {
                written += 1;
                bytes += payload.len();
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    let failed = payloads.len() as u64 - written;
    if failed > 0 {
        stats.record_tun_device_write_errors(failed);
        tracing::error!(failed, error = ?first_error, "TUN 批量写入数据失败 (来源: {source})");
    }
    stats.record_tun_tx_batch(written, bytes);
}

fn abort_task<T>(task: &Option<JoinHandle<T>>) {
    if let Some(task) = task {
        task.abort();
    }
}

async fn stop_runtime_task<T>(
    task: &mut Option<JoinHandle<T>>,
    deadline: Instant,
) -> CleanupStatus {
    let Some(handle) = task.as_mut() else {
        return CleanupStatus::NotOwned;
    };

    // Request cancellation first, then join the handle so the task can release
    // cloned TUN/socket ownership before the corresponding device is removed.
    handle.abort();
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return CleanupStatus::Deferred("任务取消超过总期限，句柄已保留".into());
    }
    match tokio::time::timeout(remaining, &mut *handle).await {
        Ok(Ok(_)) => {
            *task = None;
            CleanupStatus::Removed
        }
        Ok(Err(error)) if error.is_cancelled() => {
            *task = None;
            CleanupStatus::Removed
        }
        Ok(Err(error)) => {
            *task = None;
            CleanupStatus::Failed(error.to_string())
        }
        Err(_) => CleanupStatus::Deferred("任务在取消后未于总期限内退出，句柄已保留".into()),
    }
}

fn cleanup_status_from_result(result: Result<()>) -> CleanupStatus {
    match result {
        Ok(()) => CleanupStatus::Removed,
        Err(error) => {
            let message = format!("{error:#}");
            if message.contains("保留")
                || message.contains("总期限")
                || message.contains("未完成")
                || message.contains("状态未知")
            {
                CleanupStatus::Deferred(message)
            } else {
                CleanupStatus::Failed(message)
            }
        }
    }
}

fn phase_timeout(deadline: Instant, maximum: Duration) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    (!remaining.is_zero()).then(|| remaining.min(maximum))
}

fn cleanup_deadline_exhausted() -> CleanupStatus {
    CleanupStatus::Deferred("运行时清理总期限已耗尽，资源仍由运行时持有".into())
}

// Resource teardown is ordered by dependency: producers -> transport clients
// -> workers -> P2P socket -> host routes -> TUN. Every phase uses a budget and
// the global deadline stays below runtime_control::STOP_TIMEOUT so the caller
// can retain the runtime for a safe retry instead of timing out opaquely.
async fn shutdown_runtime(runtime: &mut ClientRuntime) -> RuntimeCleanupOutcome {
    let mut outcome = RuntimeCleanupOutcome::default();
    let deadline = Instant::now() + RUNTIME_CLEANUP_TIMEOUT;
    let task_deadline = deadline.min(Instant::now() + TASK_STOP_TIMEOUT);

    runtime.recovery_events.shutdown();

    // TUN reader owns a device handle and must be joined before delete(). The
    // config watcher, private IPC listener, relay reconnect and grant renewal
    // are stopped under one shared deadline. A task that cannot be joined
    // remains in its owning Option so a later cleanup retry can still observe it.
    let (ipc, config_reload, tun_reader, relay_reconnect, relay_grant_renewal) = tokio::join!(
        stop_runtime_task(&mut runtime.ipc_task, task_deadline),
        stop_runtime_task(&mut runtime.config_reload_task, task_deadline),
        runtime.tun_io.stop_reader_within(task_deadline),
        stop_runtime_task(&mut runtime.relay_reconnect_task, task_deadline),
        stop_runtime_task(&mut runtime.relay_grant_renewal_task, task_deadline),
    );
    outcome.record("控制监听任务", ipc);
    outcome.record("配置监听任务", config_reload);
    outcome.record("TUN 读取任务", tun_reader);
    outcome.record("中继重连任务", relay_reconnect);
    outcome.record("中继授权续签任务", relay_grant_renewal);

    let signaling = match phase_timeout(deadline, TASK_STOP_TIMEOUT) {
        Some(timeout) => match runtime.signaling.close_bounded(timeout).await {
            Ok(()) => CleanupStatus::Removed,
            Err(error) if error.is_timed_out() => CleanupStatus::Deferred(error.to_string()),
            Err(error) => CleanupStatus::Failed(error.to_string()),
        },
        None => cleanup_deadline_exhausted(),
    };
    outcome.record("信令连接", signaling);

    let relay = match phase_timeout(deadline, RELAY_CLOSE_TIMEOUT) {
        Some(timeout) => runtime.outbound.close_relay(timeout).await,
        None => cleanup_deadline_exhausted(),
    };
    outcome.record("QUIC 中继", relay);

    let workers = match phase_timeout(deadline, OUTBOUND_CLOSE_TIMEOUT) {
        Some(timeout) => runtime.outbound.close_workers(timeout).await,
        None => cleanup_deadline_exhausted(),
    };
    outcome.record("出站 worker", workers);

    let p2p = match phase_timeout(deadline, TASK_STOP_TIMEOUT) {
        Some(timeout) => match runtime.p2p.shutdown_bounded(timeout).await {
            Ok(()) => CleanupStatus::Removed,
            Err(error) if error.is_timed_out() => CleanupStatus::Deferred(error.to_string()),
            Err(error) => CleanupStatus::Failed(error.to_string()),
        },
        None => cleanup_deadline_exhausted(),
    };
    outcome.record("P2P UDP 监听与子任务", p2p);

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        let peer_routes = match phase_timeout(deadline, TASK_STOP_TIMEOUT) {
            Some(timeout) => cleanup_status_from_result(
                runtime.peer_route_manager.rollback_within(timeout).await,
            ),
            None => cleanup_deadline_exhausted(),
        };
        outcome.record("节点虚拟地址路由", peer_routes);

        #[cfg(target_os = "linux")]
        {
            let exit = match phase_timeout(deadline, TASK_STOP_TIMEOUT) {
                Some(timeout) => match runtime.exit_forwarder.as_mut() {
                    Some(forwarder) => {
                        let status =
                            cleanup_status_from_result(forwarder.rollback_within(timeout).await);
                        if status.is_clean() {
                            runtime.exit_forwarder = None;
                        }
                        status
                    }
                    None => CleanupStatus::NotOwned,
                },
                None if runtime.exit_forwarder.is_some() => cleanup_deadline_exhausted(),
                None => CleanupStatus::NotOwned,
            };
            outcome.record("Exit 转发规则", exit);
        }

        let routes = match phase_timeout(deadline, TASK_STOP_TIMEOUT) {
            Some(timeout) => {
                cleanup_status_from_result(runtime.route_manager.rollback_within(timeout).await)
            }
            None => cleanup_deadline_exhausted(),
        };
        outcome.record("路由与 DNS", routes);
    }

    let tun = match phase_timeout(deadline, TASK_STOP_TIMEOUT) {
        Some(timeout) => match tokio::time::timeout(timeout, runtime.tun_io.delete()).await {
            Ok(Ok(())) => CleanupStatus::Removed,
            Ok(Err(error)) => cleanup_status_from_result(Err(error)),
            Err(_) => CleanupStatus::Deferred("TUN 删除超过总期限，资源仍由运行时持有".into()),
        },
        None => cleanup_deadline_exhausted(),
    };
    outcome.record("TUN 设备", tun);

    if let Some(lease) = runtime.embedded_network.as_mut() {
        let status = match phase_timeout(deadline, TASK_STOP_TIMEOUT) {
            Some(wait) => match tokio::time::timeout(wait, lease.close()).await {
                Ok(Ok(())) => CleanupStatus::Removed,
                Ok(Err(problem)) => CleanupStatus::Failed(problem.message),
                Err(_) => CleanupStatus::Deferred("Embedded network cleanup timed out".into()),
            },
            None => cleanup_deadline_exhausted(),
        };
        outcome.record("Embedded network lease", status);
    }

    outcome
}

fn spawn_tun_reader_pool(
    tun: &dyn PacketDevice,
    stats: &StatsCollector,
) -> (
    mpsc::UnboundedReceiver<Vec<TunPacket>>,
    mpsc::UnboundedSender<TunPacket>,
    JoinHandle<()>,
) {
    let (tun_packet_tx, tun_packet_rx) = mpsc::unbounded_channel::<Vec<TunPacket>>();
    let (tun_buffer_tx, tun_buffer_rx) = mpsc::unbounded_channel::<TunPacket>();
    for _ in 0..TUN_BUFFER_POOL_SIZE {
        let _ = tun_buffer_tx.send(TunPacket::empty(vec![
            0u8;
            usize::from(tun.mtu())
                + DATA_HEADER_LEN
                + AEAD_TAG_LEN
        ]));
    }
    let reader_task = spawn_tun_reader(
        tun.clone_box(),
        tun_packet_tx,
        tun_buffer_rx,
        tun_buffer_tx.clone(),
        stats.clone(),
    );
    (tun_packet_rx, tun_buffer_tx, reader_task)
}

enum HostPackets {
    Batch(Vec<InboundPayload>),
}

struct QueuedHostPackets {
    packets: HostPackets,
    _slots: OwnedSemaphorePermit,
}

#[derive(Clone)]
struct HostWriteQueue {
    tx: mpsc::Sender<QueuedHostPackets>,
    slots: Arc<Semaphore>,
}

impl HostWriteQueue {
    fn try_reserve(&self, count: usize) -> Option<OwnedSemaphorePermit> {
        if count == 0 {
            return None;
        }
        self.slots.clone().try_acquire_many_owned(count as u32).ok()
    }

    async fn reserve(&self, count: usize) -> Result<OwnedSemaphorePermit, ()> {
        if count == 0 {
            return Err(());
        }
        self.slots
            .clone()
            .acquire_many_owned(count as u32)
            .await
            .map_err(|_| ())
    }

    /// Enqueue a whole ordered batch after its packet budget is available.
    /// The main event loop waits for `reserve` as a select branch, keeping
    /// unrelated control and TUN work responsive while this queue is full.
    fn try_send_reserved(
        &self,
        packets: HostPackets,
        slots: OwnedSemaphorePermit,
    ) -> Result<usize, usize> {
        let HostPackets::Batch(ref batch) = packets;
        let count = batch.len();
        if count == 0 {
            return Ok(0);
        }
        self.tx
            .try_send(QueuedHostPackets {
                packets,
                _slots: slots,
            })
            .map(|()| count)
            .map_err(|_| count)
    }
}

fn spawn_tun_writer(
    tun: &dyn PacketDevice,
    stats: &StatsCollector,
) -> (HostWriteQueue, JoinHandle<()>) {
    let (kernel_tx, kernel_rx) = mpsc::channel(TUN_WRITE_QUEUE_CAPACITY);
    let writer_task = tokio::spawn(write_kernel_packets(
        tun.clone_box(),
        kernel_rx,
        stats.clone(),
    ));
    let queue = HostWriteQueue {
        tx: kernel_tx,
        slots: Arc::new(Semaphore::new(TUN_WRITE_QUEUE_CAPACITY)),
    };
    (queue, writer_task)
}

/// Copies host-bound packets out of the data plane on its own task. The data
/// plane can wait for this bounded queue to drain without blocking the TUN
/// device write itself or growing an unbounded backlog. Queue permits remain
/// held until their corresponding TUN write completes.
async fn write_kernel_packets(
    mut tun: Box<dyn PacketDevice>,
    mut kernel_rx: mpsc::Receiver<QueuedHostPackets>,
    stats: StatsCollector,
) {
    let mut batch: Vec<InboundPayload> = Vec::with_capacity(DATA_PLANE_BATCH_SIZE);
    let mut permits = Vec::with_capacity(DATA_PLANE_BATCH_SIZE);
    while let Some(first) = kernel_rx.recv().await {
        let mut next = Some(first);
        while let Some(entry) = next {
            let QueuedHostPackets { packets, _slots } = entry;
            let HostPackets::Batch(packets) = packets;
            batch.extend(packets);
            // Count in-flight TUN writes against the same bound as queued data.
            permits.push(_slots);
            next = if batch.len() < DATA_PLANE_BATCH_SIZE {
                kernel_rx.try_recv().ok()
            } else {
                None
            };
        }
        for packets in batch.chunks(DATA_PLANE_BATCH_SIZE) {
            write_payloads_to_tun(tun.as_mut(), &stats, packets, "P2P packet").await;
        }
        batch.clear();
        permits.clear();
    }
}

fn spawn_tun_reader(
    mut tun: Box<dyn PacketDevice>,
    packet_tx: mpsc::UnboundedSender<Vec<TunPacket>>,
    mut buffer_rx: mpsc::UnboundedReceiver<TunPacket>,
    buffer_tx: mpsc::UnboundedSender<TunPacket>,
    stats: StatsCollector,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Keep spare buffers on the reader so a short read does not send them
        // through the recycling channel only to receive them again next time.
        let mut buffers: Vec<TunPacket> = Vec::with_capacity(DATA_PLANE_BATCH_SIZE);
        loop {
            if buffers.is_empty() {
                let Some(first) = buffer_rx.recv().await else {
                    break;
                };
                buffers.push(first);
            }
            while buffers.len() < DATA_PLANE_BATCH_SIZE {
                let Ok(packet) = buffer_rx.try_recv() else {
                    break;
                };
                buffers.push(packet);
            }

            let lengths = {
                let mut slices: [&mut [u8]; DATA_PLANE_BATCH_SIZE] =
                    std::array::from_fn(|_| &mut [][..]);
                let slices = &mut slices[..buffers.len()];
                for (slice, packet) in slices.iter_mut().zip(buffers.iter_mut()) {
                    let end = packet.buffer.len() - AEAD_TAG_LEN;
                    *slice = &mut packet.buffer[DATA_HEADER_LEN..end];
                }
                tun.read_batch(slices).await
            };

            match lengths {
                Ok(lengths) if lengths.first() == Some(&0) => {
                    tracing::warn!("TUN read EOF (0 bytes)，退出 reader 任务");
                    break;
                }
                Ok(lengths) if !lengths.is_empty() => {
                    let count = lengths.len().min(buffers.len());
                    let packets = buffers
                        .drain(..count)
                        .zip(lengths)
                        .map(|(mut packet, size)| {
                            debug_assert!(
                                size + DATA_HEADER_LEN + AEAD_TAG_LEN <= packet.buffer.len()
                            );
                            packet.len = size;
                            packet
                        })
                        .collect();
                    if packet_tx.send(packets).is_err() {
                        break;
                    }
                }
                Ok(_) => tokio::task::yield_now().await,
                Err(error) => {
                    stats.record_tun_read_error().await;
                    tracing::error!("TUN read error: {:?}", error);
                    break;
                }
            }
        }
        for packet in buffers {
            let _ = buffer_tx.send(packet.recycle());
        }
    })
}

pub(crate) async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!("监听 Ctrl+C 失败: {:?}", e);
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};

        let terminate = async {
            match signal(SignalKind::terminate()) {
                Ok(mut stream) => {
                    stream.recv().await;
                }
                Err(e) => {
                    tracing::warn!("监听 SIGTERM 失败: {:?}", e);
                    std::future::pending::<()>().await;
                }
            }
        };

        tokio::select! {
            _ = ctrl_c => {}
            _ = terminate => {}
        }
    }

    #[cfg(not(unix))]
    {
        ctrl_c.await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn route_tun_packet_after_lookup(
    p2p: &P2pEngine,
    assigned_ips: &VirtualIps,
    route_engine: &SmartRouteEngine,
    selected_exit: Option<&NodeId>,
    active_traffic_policy: Option<&TrafficPolicy>,
    network_id: Option<&NetworkId>,
    observer: Option<&mut crate::traffic_policy_runtime::TrafficPolicyObservationCollector>,
    packet: &[u8],
    dst_ip: IpAddr,
    is_peer_ip: bool,
) -> Option<(IpAddr, IpAddr)> {
    let active_traffic_policy = active_traffic_policy
        .filter(|policy| !traffic_policy_is_legacy_default_direct(policy));
    // 智能分流与出口网关决策
    let target_dst = if is_peer_ip {
        dst_ip
    } else if let Some(policy) = active_traffic_policy {
        let Some((flow, decision)) =
            crate::traffic_policy_runtime::evaluate_tun_packet(policy, packet)
        else {
            tracing::debug!(
                "流量策略无法解析数据包传输层头部，按失败关闭丢弃: {}",
                dst_ip
            );
            return None;
        };
        if let Some(observer) = observer {
            observer.record_flow(unix_time_ms(), flow);
        }
        match decision.action {
            TrafficAction::Direct => {
                tracing::trace!("流量策略判定为 Direct 直连，跳过封装: {}", dst_ip);
                return None;
            }
            TrafficAction::Reject => {
                tracing::debug!("流量策略判定为 Reject 阻断: {}", dst_ip);
                return None;
            }
            TrafficAction::Network(ref target_network_id) => {
                if network_id == Some(target_network_id) {
                    dst_ip
                } else {
                    tracing::trace!(
                        "流量策略指向网络 {}，当前会话不转发该数据包: {}",
                        target_network_id,
                        dst_ip
                    );
                    return None;
                }
            }
            TrafficAction::Exit(ref exit_node_id) => {
                if let Some(target_ip) = p2p.resolve_exit_peer_ip_by_node_id(exit_node_id).await {
                    tracing::debug!(
                        "流量策略判定经由 Exit Node {} ({}) 转发流量至 {}",
                        exit_node_id,
                        target_ip,
                        dst_ip
                    );
                    target_ip
                } else {
                    let route_context = TrafficFailureRouteContext {
                        requested_action: TrafficAction::Exit(exit_node_id.clone()),
                        fixed_exit: selected_exit.cloned(),
                        fixed_network: None,
                    };
                    let failure_decision =
                        policy.decide_failure(&route_context, TrafficFailureKind::ExitUnavailable);
                    tracing::warn!(
                        exit = %exit_node_id,
                        destination = %dst_ip,
                        decision = ?failure_decision.map(|decision| decision.outcome),
                        "流量策略指定的 Exit 不可用或未获授权，按失败关闭丢弃数据包"
                    );
                    return None;
                }
            }
        }
    } else {
        if let Some(observer) = observer {
            if let Some(parsed) =
                crate::traffic_policy_runtime::parse_tun_packet_flow(packet)
            {
                observer.record_flow(unix_time_ms(), parsed.flow);
            }
        }
        match route_engine.evaluate(dst_ip) {
            RoutingAction::Mesh => dst_ip,
            RoutingAction::Direct => {
                tracing::trace!("智能分流判定为 Direct 直连，跳过封装: {}", dst_ip);
                return None;
            }
            RoutingAction::Reject => {
                tracing::debug!("智能分流判定为 Reject 阻断: {}", dst_ip);
                return None;
            }
            RoutingAction::Proxy => {
                let target_ip = match selected_exit {
                    Some(exit_node_id) => p2p.resolve_exit_peer_ip_by_node_id(exit_node_id).await,
                    None => None,
                };
                if let Some(target_ip) = target_ip {
                    tracing::debug!(
                        "智能分流判定为 Proxy，经由 Exit Node {} 转发流量至 {}",
                        target_ip,
                        dst_ip
                    );
                    target_ip
                } else {
                    tracing::warn!(
                        "智能分流判定为 Proxy 但没有管理员授权的可用 Exit，丢弃数据包至 {}",
                        dst_ip
                    );
                    return None;
                }
            }
        }
    };

    if !should_forward_tun_destination(target_dst) {
        tracing::trace!("忽略发往非对等节点的 TUN 数据包: {}", target_dst);
        return None;
    }

    let src_ip = get_packet_src_ip(packet, assigned_ips);

    tracing::debug!(
        "TUN 数据包: {} -> {} (目标: {}), {} 字节",
        src_ip,
        dst_ip,
        target_dst,
        packet.len()
    );

    Some((src_ip, target_dst))
}

fn tun_packet_destination(packet: &[u8]) -> Option<IpAddr> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let dst_bytes: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(dst_bytes)))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let dst_bytes: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(dst_bytes)))
        }
        _ => None,
    }
}

fn authenticated_inbound_source(
    packet: &[u8],
    peer: &crate::p2p::connection::PeerRouteInfo,
    assigned_ips: &VirtualIps,
    trusted_exit_node_id: Option<&NodeId>,
) -> Option<IpAddr> {
    let source = tun_packet_source(packet)?;
    if peer.matches_ip(source) {
        return Some(source);
    }

    // An authenticated Exit peer is the only peer permitted to return packets
    // with a non-virtual source. Match by stable `NodeId` rather than legacy
    // `virtual_ip` so IPv4-only networks (where `virtual_ip == ::`) never
    // allow ordinary peers to spoof Exit return traffic.
    if trusted_exit_node_id != Some(&peer.node_id) {
        return None;
    }
    let destination = tun_packet_destination(packet)?;
    if !assigned_ips.contains(destination) || !is_public_exit_return_source(source) {
        return None;
    }
    Some(source)
}

fn is_public_exit_return_source(source: IpAddr) -> bool {
    match source.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_documentation()
                && !(octets[0] == 198 && (octets[1] & 0xfe) == 18)
                && octets[0] != 0
                && octets[0] < 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || (segs[0] == 0x0064
                    && segs[1] == 0xff9b
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0)
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001))
        }
    }
}

fn tun_packet_source(packet: &[u8]) -> Option<IpAddr> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let src_bytes: [u8; 4] = packet[12..16].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(src_bytes)))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let src_bytes: [u8; 16] = packet[8..24].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(src_bytes)))
        }
        _ => None,
    }
}

fn get_packet_src_ip(packet: &[u8], assigned_ips: &VirtualIps) -> IpAddr {
    if let Some(src) = tun_packet_source(packet) {
        if assigned_ips.contains(src) {
            return src;
        }
    }
    if let Some(dst) = tun_packet_destination(packet) {
        match dst {
            IpAddr::V4(_) => {
                if let Some(v4) = assigned_ips.ipv4 {
                    return IpAddr::V4(v4);
                }
            }
            IpAddr::V6(_) => {
                if let Some(v6) = assigned_ips.ipv6 {
                    return IpAddr::V6(v6);
                }
            }
        }
    }
    assigned_ips
        .primary_ip()
        .unwrap_or_else(|| IpAddr::V6(assigned_ips.primary_ipv6()))
}

#[derive(Debug)]
struct OutboundPacket {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    worker_key: IpAddr,
    payload: OutboundPacketPayload,
}

impl OutboundPacket {
    fn owned(src_ip: IpAddr, dst_ip: IpAddr, payload: Vec<u8>) -> Self {
        let mut buffer = vec![0u8; DATA_HEADER_LEN + payload.len() + AEAD_TAG_LEN];
        buffer[DATA_HEADER_LEN..DATA_HEADER_LEN + payload.len()].copy_from_slice(&payload);
        Self {
            src_ip,
            dst_ip,
            worker_key: dst_ip,
            payload: OutboundPacketPayload::Owned(buffer),
        }
    }

    fn pooled(
        src_ip: IpAddr,
        dst_ip: IpAddr,
        packet: TunPacket,
        recycle_tx: mpsc::UnboundedSender<TunPacket>,
    ) -> Self {
        Self {
            src_ip,
            dst_ip,
            worker_key: dst_ip,
            payload: OutboundPacketPayload::Pooled(PooledOutboundPacket {
                packet: Some(packet),
                recycle_tx: Some(recycle_tx),
            }),
        }
    }

    fn payload(&self) -> &[u8] {
        match &self.payload {
            OutboundPacketPayload::Owned(buffer) => {
                &buffer[DATA_HEADER_LEN..DATA_HEADER_LEN + self.plaintext_len()]
            }
            OutboundPacketPayload::Pooled(packet) => packet
                .packet
                .as_ref()
                .expect("pooled outbound packet is present until drop")
                .payload(),
        }
    }

    fn plaintext_len(&self) -> usize {
        match &self.payload {
            OutboundPacketPayload::Owned(buffer) => buffer.len() - DATA_HEADER_LEN - AEAD_TAG_LEN,
            OutboundPacketPayload::Pooled(packet) => {
                packet
                    .packet
                    .as_ref()
                    .expect("pooled outbound packet is present until drop")
                    .len
            }
        }
    }

    fn buffer_mut(&mut self) -> &mut [u8] {
        match &mut self.payload {
            OutboundPacketPayload::Owned(buffer) => buffer,
            OutboundPacketPayload::Pooled(packet) => packet
                .packet
                .as_mut()
                .expect("pooled outbound packet is present until drop")
                .buffer_mut(),
        }
    }

    fn sealed_bytes(&self) -> &[u8] {
        let len = self.plaintext_len() + DATA_HEADER_LEN + AEAD_TAG_LEN;
        match &self.payload {
            OutboundPacketPayload::Owned(buffer) => &buffer[..len],
            OutboundPacketPayload::Pooled(packet) => {
                &packet
                    .packet
                    .as_ref()
                    .expect("pooled outbound packet is present")
                    .buffer[..len]
            }
        }
    }

    fn into_encrypted_bytes(self, encoded_len: usize) -> Bytes {
        match self.payload {
            OutboundPacketPayload::Owned(buffer) => Bytes::copy_from_slice(&buffer[..encoded_len]),
            OutboundPacketPayload::Pooled(mut pooled) => {
                let packet = pooled
                    .packet
                    .take()
                    .expect("pooled outbound packet is present until conversion");
                Bytes::from_owner(TunPacketBytesOwner {
                    packet: Some(packet),
                    encoded_len,
                    recycle_tx: pooled
                        .recycle_tx
                        .take()
                        .expect("pooled outbound recycle sender is present until conversion"),
                })
            }
        }
    }
}

#[derive(Debug)]
enum OutboundPacketPayload {
    Owned(Vec<u8>),
    Pooled(PooledOutboundPacket),
}

#[derive(Debug)]
struct PooledOutboundPacket {
    packet: Option<TunPacket>,
    recycle_tx: Option<mpsc::UnboundedSender<TunPacket>>,
}

impl Drop for PooledOutboundPacket {
    fn drop(&mut self) {
        if let (Some(packet), Some(recycle_tx)) = (self.packet.take(), self.recycle_tx.take()) {
            let _ = recycle_tx.send(packet.recycle());
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboundSubmitOutcome {
    Queued,
    QueueFull,
    WorkerUnavailable,
}

trait OutboundTransport: Send + Sync {
    fn send<'a>(&'a self, packet: OutboundPacket) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

    /// The default preserves ordered, one-at-a-time delivery for transports
    /// that cannot batch. The production P2P transport overrides this to issue
    /// one `sendmmsg` for a same-peer prefix.
    fn send_batch<'a>(
        &'a self,
        packets: Vec<OutboundPacket>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            for packet in packets {
                self.send(packet).await;
            }
        })
    }

    fn run_queue(
        self: Arc<Self>,
        mut receiver: mpsc::Receiver<OutboundPacket>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>>
    where
        Self: 'static,
    {
        Box::pin(async move {
            while let Some(packets) =
                read_outbound_batch(&mut receiver, self.max_batch_size()).await
            {
                self.send_batch(packets).await;
            }
        })
    }

    fn max_batch_size(&self) -> usize {
        1
    }
}

enum RelayForwardOutcome {
    NoRelay,
    Sent,
    Failed(anyhow::Error),
}

/// Fallback transports consume the ciphertext returned by the direct path.
/// They must never receive plaintext or seal it again.
trait FallbackTransport: Send + Sync {
    fn relay<'a>(
        &'a self,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        encrypted: Bytes,
    ) -> Pin<Box<dyn Future<Output = RelayForwardOutcome> + Send + 'a>>;

    fn signaling(&self, src_ip: IpAddr, dst_ip: IpAddr, encrypted: Bytes) -> Result<()>;

    fn mark_peer_relay_reachable(&self, _peer_relay_ip: Ipv6Addr) {}
}

struct RuntimeFallbackTransport {
    signaling: Arc<SignalingClient>,
    relay_state: RelayState,
    relay_selection: Arc<RwLock<RelaySelectionTracker>>,
    offline_peers: Mutex<HashMap<(u64, Ipv6Addr), Instant>>,
}

impl RuntimeFallbackTransport {
    fn new(
        signaling: Arc<SignalingClient>,
        relay_state: RelayState,
        relay_selection: Arc<RwLock<RelaySelectionTracker>>,
    ) -> Self {
        Self {
            signaling,
            relay_state,
            relay_selection,
            offline_peers: Mutex::new(HashMap::new()),
        }
    }

    fn is_peer_cached_offline(&self, generation: u64, dst_ip: Ipv6Addr) -> bool {
        let now = Instant::now();
        let mut cache = self
            .offline_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match cache.get(&(generation, dst_ip)).copied() {
            Some(until) if until > now => true,
            Some(_) => {
                cache.remove(&(generation, dst_ip));
                false
            }
            None => false,
        }
    }

    fn cache_peer_offline(&self, generation: u64, dst_ip: Ipv6Addr) {
        let now = Instant::now();
        let mut cache = self
            .offline_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.len() >= 256 {
            cache.retain(|(gen, _), until| *gen == generation && *until > now);
        }
        cache.insert((generation, dst_ip), now + QUIC_RELAY_PEER_OFFLINE_CACHE_TTL);
    }

    fn clear_peer_offline(&self, peer_relay_ip: Ipv6Addr) {
        let mut cache = self
            .offline_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.retain(|(_, ip), _| *ip != peer_relay_ip);
    }
}

impl FallbackTransport for RuntimeFallbackTransport {
    fn relay<'a>(
        &'a self,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        encrypted: Bytes,
    ) -> Pin<Box<dyn Future<Output = RelayForwardOutcome> + Send + 'a>> {
        Box::pin(async move {
            let Some(relay) = self.relay_state.relay_handle().await else {
                return RelayForwardOutcome::NoRelay;
            };
            if self.is_peer_cached_offline(relay.generation, dst_ip) {
                return RelayForwardOutcome::NoRelay;
            }

            let result = tokio::time::timeout(
                QUIC_RELAY_SEND_TIMEOUT,
                relay.client.send_packet(0, src_ip, dst_ip, encrypted),
            )
            .await;

            match result {
                Ok(Ok(())) => {
                    self.clear_peer_offline(dst_ip);
                    if !relay.forwarding_verified.swap(true, Ordering::AcqRel) {
                        self.relay_selection
                            .write()
                            .await
                            .mark_forwarding_success(&relay.relay_id);
                        tracing::info!(
                            diagnostic_id = "relay.health.forwarding_verified",
                            relay_id = %relay.relay_id,
                            "QUIC Relay 已通过真实转发验证"
                        );
                    }
                    RelayForwardOutcome::Sent
                }
                Ok(Err(error)) if error.is_destination_offline() => {
                    self.cache_peer_offline(relay.generation, dst_ip);
                    tracing::debug!(
                        relay_id = %relay.relay_id,
                        peer = %dst_ip,
                        ttl_secs = QUIC_RELAY_PEER_OFFLINE_CACHE_TTL.as_secs(),
                        "目标尚未连接 QUIC Relay，短时直走信令中继避免逐包 404 探测"
                    );
                    RelayForwardOutcome::NoRelay
                }
                Ok(Err(error)) if !error.is_connection_fatal() => {
                    tracing::debug!(
                        relay_id = %relay.relay_id,
                        peer = %dst_ip,
                        error = %error,
                        "QUIC Relay 单包未转发，保留健康连接并降级到信令中继"
                    );
                    RelayForwardOutcome::Failed(anyhow::Error::from(error))
                }
                Ok(Err(error)) => {
                    self.relay_selection
                        .write()
                        .await
                        .mark_failure(&relay.relay_id, unix_time_ms());
                    if let Some(failed) = self
                        .relay_state
                        .clear_relay_after_failure(
                            relay.generation,
                            RelayFailureReason::ForwardSendFailed,
                        )
                        .await
                    {
                        failed.client.close().await;
                    }
                    RelayForwardOutcome::Failed(anyhow::Error::from(error))
                }
                Err(_) => {
                    self.relay_selection
                        .write()
                        .await
                        .mark_failure(&relay.relay_id, unix_time_ms());
                    if let Some(failed) = self
                        .relay_state
                        .clear_relay_after_failure(
                            relay.generation,
                            RelayFailureReason::ForwardSendTimeout,
                        )
                        .await
                    {
                        failed.client.close().await;
                    }
                    RelayForwardOutcome::Failed(anyhow::anyhow!(
                        "QUIC relay send exceeded {:?}",
                        QUIC_RELAY_SEND_TIMEOUT
                    ))
                }
            }
        })
    }

    fn signaling(&self, src_ip: IpAddr, dst_ip: IpAddr, encrypted: Bytes) -> Result<()> {
        fuckipv6_common::validate_signaling_relay_payload_len(encrypted.len())
            .context("signaling fallback ciphertext exceeds the data packet limit")?;
        self.signaling
            .send(SignalingMessage::relay_packet(src_ip, dst_ip, encrypted))?;
        Ok(())
    }

    fn mark_peer_relay_reachable(&self, peer_relay_ip: Ipv6Addr) {
        self.clear_peer_offline(peer_relay_ip);
    }
}

/// Send one authenticated application payload through the same fail-closed
/// transport chain used by TUN traffic. File control/resume frames cannot use
/// bare `P2pEngine::send_to`: a relay-only session can still deliver the sealed
/// packet even when its direct UDP endpoint is no longer usable.
async fn send_payload_with_fallback(
    p2p: &P2pEngine,
    fallback: &dyn FallbackTransport,
    stats: &StatsCollector,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    payload: &[u8],
) -> Result<()> {
    match p2p.send_to_or_fallback(dst_ip, src_ip, payload).await? {
        SendToOutcome::Sent => {
            stats.record_p2p_tx(dst_ip, payload.len()).await;
            Ok(())
        }
        SendToOutcome::SealedForFallback { packet, error } => {
            stats.record_p2p_send_error().await;
            tracing::debug!(
                %dst_ip,
                "P2P 直连发送失败，使用同一份 sealed packet 走中继: {error:#}"
            );
            let relay_ips = p2p.relay_overlay_addresses(dst_ip).await;
            forward_sealed_payload(
                fallback,
                stats,
                src_ip,
                dst_ip,
                dst_ip,
                relay_ips,
                Bytes::from(packet),
                payload.len(),
            )
            .await
            .map(|_| ())
            .with_context(|| format!("direct P2P transport failed: {error:#}"))
        }
    }
}

/// Forward ciphertext produced by the direct P2P path. The exact same `Bytes`
/// allocation is offered to QUIC relay and then signaling; neither fallback may
/// seal the plaintext again or advance the Secure Session nonce.
///
/// Returns `Ok(true)` when delivered over QUIC relay and `Ok(false)` when
/// delivered over signaling fallback.
async fn forward_sealed_payload(
    fallback: &dyn FallbackTransport,
    stats: &StatsCollector,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    stats_peer_ip: IpAddr,
    relay_ips: Option<(Ipv6Addr, Ipv6Addr)>,
    encrypted: Bytes,
    plaintext_len: usize,
) -> Result<bool> {
    stats.record_relay_attempt();
    let mut relay_error = None;
    if let Some((src_v6, dst_v6)) = relay_ips {
        match fallback.relay(src_v6, dst_v6, encrypted.clone()).await {
            RelayForwardOutcome::Sent => {
                stats.record_relay_tx(stats_peer_ip, plaintext_len).await;
                return Ok(true);
            }
            RelayForwardOutcome::Failed(error) => {
                tracing::warn!("QUIC 中继转发 {} 失败，降级到信令中继: {error:#}", dst_ip);
                relay_error = Some(error);
            }
            RelayForwardOutcome::NoRelay => {}
        }
    }

    match fallback.signaling(src_ip, dst_ip, encrypted) {
        Ok(()) => {
            stats.record_signaling_sent().await;
            stats.record_relay_tx(stats_peer_ip, plaintext_len).await;
            Ok(false)
        }
        Err(error) => {
            stats.record_p2p_send_error().await;
            let error = match relay_error {
                Some(relay_error) => {
                    error.context(format!("QUIC relay also failed: {relay_error:#}"))
                }
                None => error,
            };
            Err(error.context("signaling relay failed"))
        }
    }
}

const RELAY_FAILOVER_AUDIT_QUEUE_CAPACITY: usize = 32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayFailureReason {
    ReceiveStreamClosed,
    ForwardSendFailed,
    ForwardSendTimeout,
}

impl RelayFailureReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ReceiveStreamClosed => "relay.failure.receive_stream_closed",
            Self::ForwardSendFailed => "relay.failure.forward_send_failed",
            Self::ForwardSendTimeout => "relay.failure.forward_send_timeout",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RelayFailoverAuditEvent {
    actor: NodeId,
    network_id: Option<NetworkId>,
    failed_generation: u64,
    installed_generation: u64,
    failed_provider_node_id: Option<NodeId>,
    provider_node_id: NodeId,
    failure_reason: RelayFailureReason,
    occurred_at_unix_ms: u64,
}

impl RelayFailoverAuditEvent {
    fn audit_entry(&self) -> AuditEntry {
        let mut details = std::collections::BTreeMap::new();
        details.insert("reason_code".into(), self.failure_reason.as_str().into());
        details.insert("failure_code".into(), self.failure_reason.as_str().into());
        details.insert(
            "failed_generation".into(),
            self.failed_generation.to_string(),
        );
        details.insert(
            "installed_generation".into(),
            self.installed_generation.to_string(),
        );
        details.insert("provider_node_id".into(), self.provider_node_id.to_string());
        if let Some(failed_provider) = &self.failed_provider_node_id {
            details.insert(
                "failed_provider_node_id".into(),
                failed_provider.to_string(),
            );
        }
        details.insert("actor_role".into(), "relay_consumer".into());
        details.insert("object_kind".into(), "relay_session".into());
        details.insert("object_id".into(), self.provider_node_id.to_string());
        if let Some(network_id) = &self.network_id {
            details.insert("network_id".into(), network_id.to_string());
        }
        let audit_id_material = format!(
            "{}:{}:{}:{}:{}",
            self.actor,
            self.network_id
                .as_ref()
                .map(ToString::to_string)
                .as_deref()
                .unwrap_or("-"),
            self.failed_generation,
            self.installed_generation,
            self.occurred_at_unix_ms,
        );
        AuditEntry {
            audit_id: AuditId::from_public_key(audit_id_material.as_bytes()),
            operation_id: None,
            actor: self.actor.clone(),
            network_id: self.network_id.clone(),
            action: RelayGovernanceAction::Failover.wire_name().into(),
            resource: "relay_session".into(),
            outcome: AuditOutcome::Succeeded,
            occurred_at_unix_ms: self.occurred_at_unix_ms,
            summary: "Relay 使用方已切换到新的中继会话".into(),
            details,
            sensitive_keys: Default::default(),
        }
    }
}

#[derive(Debug, Clone)]
struct RelayFailoverAuditSink {
    actor: NodeId,
    network_id: Option<NetworkId>,
    sender: Option<mpsc::Sender<RelayFailoverAuditEvent>>,
    dropped: Arc<AtomicU64>,
}

impl RelayFailoverAuditSink {
    fn try_record(
        &self,
        failed_generation: u64,
        installed_generation: u64,
        failed_provider_node_id: Option<NodeId>,
        provider_node_id: NodeId,
        failure_reason: RelayFailureReason,
    ) -> bool {
        let Some(sender) = self.sender.as_ref() else {
            return false;
        };
        let event = RelayFailoverAuditEvent {
            actor: self.actor.clone(),
            network_id: self.network_id.clone(),
            failed_generation,
            installed_generation,
            failed_provider_node_id,
            provider_node_id,
            failure_reason,
            occurred_at_unix_ms: unix_time_ms(),
        };
        match sender.try_send(event) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    diagnostic_id = "relay.failover.audit_queue_full",
                    "Relay 故障转移审计队列已满，丢弃一条非阻塞生命周期记录"
                );
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    diagnostic_id = "relay.failover.audit_worker_unavailable",
                    "Relay 故障转移审计 worker 已停止，记录未持久化"
                );
                false
            }
        }
    }
}

fn spawn_relay_failover_audit_worker(
    audit: Arc<OwnerSecurityAudit>,
    state: Option<NodeStateStore>,
    actor: NodeId,
    network_id: Option<NetworkId>,
) -> RelayFailoverAuditSink {
    let (sender, mut receiver) =
        mpsc::channel::<RelayFailoverAuditEvent>(RELAY_FAILOVER_AUDIT_QUEUE_CAPACITY);
    tokio::spawn(async move {
        while let Some(event) = receiver.recv().await {
            let ledger = audit.clone();
            let entry = event.audit_entry();
            match tokio::task::spawn_blocking(move || ledger.append_entry(entry)).await {
                Ok(Ok(record)) => {
                    if let Some(state) = state.as_ref() {
                        state
                            .merge_recent_activity([record.entry.project_activity()])
                            .await;
                    }
                }
                Ok(Err(error)) => tracing::warn!(
                    diagnostic_id = "relay.failover.audit_write_failed",
                    error = %format!("{error:#}"),
                    "Relay 故障转移审计写入失败"
                ),
                Err(error) => tracing::warn!(
                    diagnostic_id = "relay.failover.audit_worker_failed",
                    error = %error,
                    "Relay 故障转移审计 worker 异常退出"
                ),
            }
        }
    });
    RelayFailoverAuditSink {
        actor,
        network_id,
        sender: Some(sender),
        dropped: Arc::new(AtomicU64::new(0)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RelayFailureContext {
    failed_generation: u64,
    provider_node_id: Option<NodeId>,
    reason: RelayFailureReason,
}

#[derive(Default)]
struct PendingRelayFailover {
    context: Mutex<Option<RelayFailureContext>>,
}

impl PendingRelayFailover {
    fn record(&self, context: RelayFailureContext) -> bool {
        let mut pending = self
            .context
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pending.is_some() {
            return false;
        }
        *pending = Some(context);
        true
    }

    fn take_after_install(&self, installed_generation: u64) -> Option<RelayFailureContext> {
        let mut pending = self
            .context
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pending
            .as_ref()
            .is_some_and(|context| context.failed_generation < installed_generation)
        {
            pending.take()
        } else {
            None
        }
    }
}

#[derive(Clone)]
struct RelayHandle {
    generation: u64,
    relay_id: String,
    provider_node_id: NodeId,
    endpoint: RelayEndpoint,
    client: QuicRelayClient,
    forwarding_verified: Arc<AtomicBool>,
}

#[derive(Clone, Default)]
pub(crate) struct RelayState {
    slot: Arc<RwLock<Option<RelayHandle>>>,
    next_generation: Arc<AtomicU64>,
    reconnecting: Arc<AtomicBool>,
    closing: Arc<AtomicBool>,
    pending_failover: Arc<PendingRelayFailover>,
    failover_audit: Option<RelayFailoverAuditSink>,
    recovery_trigger_tx: Option<RuntimeRecoveryTriggerSender>,
}

impl RelayState {
    fn with_recovery_trigger_sender(sender: RuntimeRecoveryTriggerSender) -> Self {
        Self {
            recovery_trigger_tx: Some(sender),
            ..Self::default()
        }
    }

    fn with_recovery_and_failover_audit(
        sender: RuntimeRecoveryTriggerSender,
        failover_audit: RelayFailoverAuditSink,
    ) -> Self {
        Self {
            failover_audit: Some(failover_audit),
            recovery_trigger_tx: Some(sender),
            ..Self::default()
        }
    }

    async fn relay_handle(&self) -> Option<RelayHandle> {
        self.slot.read().await.clone()
    }

    /// Node id of the relay server currently carrying this runtime's traffic.
    pub(crate) async fn provider_node_id(&self) -> Option<NodeId> {
        self.slot
            .read()
            .await
            .as_ref()
            .map(|relay| relay.provider_node_id.clone())
    }

    async fn install_relay(
        &self,
        client: QuicRelayClient,
        relay_id: String,
        provider_node_id: NodeId,
        endpoint: RelayEndpoint,
    ) -> std::result::Result<Option<RelayHandle>, QuicRelayClient> {
        if self.closing.load(Ordering::Acquire) {
            return Err(client);
        }
        let generation = self.next_generation.fetch_add(1, Ordering::AcqRel) + 1;
        let mut slot = self.slot.write().await;
        if self.closing.load(Ordering::Acquire) {
            return Err(client);
        }
        let previous = slot.replace(RelayHandle {
            generation,
            relay_id,
            provider_node_id: provider_node_id.clone(),
            endpoint,
            client,
            forwarding_verified: Arc::new(AtomicBool::new(false)),
        });
        if let Some(failure) = self.pending_failover.take_after_install(generation) {
            if let Some(audit) = self.failover_audit.as_ref() {
                audit.try_record(
                    failure.failed_generation,
                    generation,
                    failure.provider_node_id,
                    provider_node_id,
                    failure.reason,
                );
            }
        }
        Ok(previous)
    }

    async fn clear_relay(&self, generation: u64) -> Option<RelayHandle> {
        let mut slot = self.slot.write().await;
        if slot
            .as_ref()
            .is_some_and(|relay| relay.generation == generation)
        {
            slot.take()
        } else {
            None
        }
    }

    async fn clear_relay_with_recovery(&self, generation: u64) -> Option<RelayHandle> {
        let relay = self.clear_relay(generation).await?;
        self.notify_recovery_trigger(RecoveryTrigger::RelayDisconnected);
        Some(relay)
    }

    async fn clear_relay_after_failure(
        &self,
        generation: u64,
        reason: RelayFailureReason,
    ) -> Option<RelayHandle> {
        let relay = self.clear_relay(generation).await?;
        self.pending_failover.record(RelayFailureContext {
            failed_generation: relay.generation,
            provider_node_id: Some(relay.provider_node_id.clone()),
            reason,
        });
        self.notify_recovery_trigger(RecoveryTrigger::RelayDisconnected);
        Some(relay)
    }

    fn notify_recovery_trigger(&self, trigger: RecoveryTrigger) {
        let Some(sender) = self.recovery_trigger_tx.as_ref() else {
            tracing::warn!(
                trigger = ?trigger,
                diagnostic_id = "recovery.trigger_queue_unavailable",
                "恢复触发队列未配置"
            );
            return;
        };
        if !sender.try_trigger(trigger) {
            tracing::warn!(
                trigger = ?trigger,
                diagnostic_id = "recovery.trigger_queue_unavailable",
                "恢复触发队列已满或已关闭"
            );
        }
    }

    async fn begin_reconnect(&self) -> bool {
        if self.closing.load(Ordering::Acquire) {
            return false;
        }
        if self.slot.read().await.is_some() {
            return false;
        }
        self.reconnecting
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn finish_reconnect(&self) {
        self.reconnecting.store(false, Ordering::Release);
    }

    fn mark_closing(&self) {
        self.closing.store(true, Ordering::Release);
    }
}

/// Owns one bounded, ordered send queue per destination peer.
///
/// Submission is synchronous and does not perform crypto or network I/O, so the
/// central client loop cannot be stalled by a slow relay. A worker processes
/// one peer's packets in order; workers for different peers run independently.
#[derive(Clone)]
pub(crate) struct OutboundDispatcher {
    transport: Arc<dyn OutboundTransport>,
    relay_state: RelayState,
    workers: Arc<Mutex<HashMap<IpAddr, OutboundWorker>>>,
    shutdown_started: Arc<AtomicBool>,
}

const OUTBOUND_WORKER_IDLE_TTL: Duration = Duration::from_secs(300);

struct OutboundWorker {
    sender: Option<mpsc::Sender<OutboundPacket>>,
    task: JoinHandle<()>,
    last_used: Instant,
}

impl OutboundDispatcher {
    fn new(transport: Arc<dyn OutboundTransport>, relay_state: RelayState) -> Self {
        Self {
            transport,
            relay_state,
            workers: Arc::new(Mutex::new(HashMap::new())),
            shutdown_started: Arc::new(AtomicBool::new(false)),
        }
    }

    fn submit(&self, packet: OutboundPacket) -> OutboundSubmitOutcome {
        let mut workers = self
            .workers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.submit_locked(&mut workers, packet)
    }

    fn submit_batch(&self, packets: Vec<OutboundPacket>) -> Vec<OutboundSubmitOutcome> {
        if packets.is_empty() {
            return Vec::new();
        }
        let mut workers = self
            .workers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        packets
            .into_iter()
            .map(|packet| self.submit_locked(&mut workers, packet))
            .collect()
    }

    fn submit_locked(
        &self,
        workers: &mut HashMap<IpAddr, OutboundWorker>,
        packet: OutboundPacket,
    ) -> OutboundSubmitOutcome {
        let dst_ip = packet.worker_key;
        // Serialize this check with close_workers() taking the registry.
        // Otherwise submit could observe the old flag and install a worker
        // after shutdown has captured the registry.
        if self.shutdown_started.load(Ordering::Acquire) {
            return OutboundSubmitOutcome::WorkerUnavailable;
        }
        let now = Instant::now();
        let sender = if let Some(worker) = workers.get_mut(&dst_ip) {
            worker.last_used = now;
            worker.sender.clone()
        } else {
            None
        }
        .unwrap_or_else(|| self.spawn_worker(workers, dst_ip));

        match sender.try_send(packet) {
            Ok(()) => OutboundSubmitOutcome::Queued,
            Err(mpsc::error::TrySendError::Full(_)) => OutboundSubmitOutcome::QueueFull,
            Err(mpsc::error::TrySendError::Closed(packet)) => {
                workers.remove(&dst_ip);
                let replacement = self.spawn_worker(workers, dst_ip);
                match replacement.try_send(packet) {
                    Ok(()) => OutboundSubmitOutcome::Queued,
                    Err(mpsc::error::TrySendError::Full(_)) => OutboundSubmitOutcome::QueueFull,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        workers.remove(&dst_ip);
                        OutboundSubmitOutcome::WorkerUnavailable
                    }
                }
            }
        }
    }

    fn spawn_worker(
        &self,
        workers: &mut HashMap<IpAddr, OutboundWorker>,
        dst_ip: IpAddr,
    ) -> mpsc::Sender<OutboundPacket> {
        let now = Instant::now();
        if workers.len() >= 64 {
            workers.retain(|key, worker| {
                let keep = *key == dst_ip
                    || (!worker.task.is_finished()
                        && now.saturating_duration_since(worker.last_used)
                            < OUTBOUND_WORKER_IDLE_TTL);
                if !keep {
                    worker.sender.take();
                    worker.task.abort();
                }
                keep
            });
        }
        let (sender, receiver) = mpsc::channel(OUTBOUND_QUEUE_CAPACITY);
        let transport = self.transport.clone();
        let task = tokio::spawn(transport.run_queue(receiver));
        workers.insert(
            dst_ip,
            OutboundWorker {
                sender: Some(sender.clone()),
                task,
                last_used: now,
            },
        );
        sender
    }

    async fn close_workers(&self, total_timeout: Duration) -> CleanupStatus {
        self.shutdown_started.store(true, Ordering::Release);
        let workers = {
            let mut registry = self
                .workers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *registry)
        };
        if workers.is_empty() {
            return CleanupStatus::NotOwned;
        }

        let deadline = Instant::now() + total_timeout;
        let mut tasks = Vec::with_capacity(workers.len());
        for (dst_ip, mut worker) in workers {
            // Dropping the last sender closes the receiver queue. Abort also
            // interrupts a worker currently blocked in its transport send.
            worker.sender.take();
            worker.task.abort();
            tasks.push((dst_ip, worker.task));
        }

        let mut unfinished = HashMap::new();
        let mut failed = false;
        for (dst_ip, mut task) in tasks {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                unfinished.insert(
                    dst_ip,
                    OutboundWorker {
                        sender: None,
                        task,
                        last_used: Instant::now(),
                    },
                );
                continue;
            }
            match tokio::time::timeout(remaining, &mut task).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) if error.is_cancelled() => {}
                Ok(Err(error)) => {
                    tracing::warn!(%dst_ip, %error, "出站 worker 异常退出");
                    failed = true;
                }
                Err(_) => {
                    task.abort();
                    unfinished.insert(
                        dst_ip,
                        OutboundWorker {
                            sender: None,
                            task,
                            last_used: Instant::now(),
                        },
                    );
                }
            }
        }

        let remaining = unfinished.len();
        {
            let mut registry = self
                .workers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *registry = unfinished;
        }

        if remaining > 0 {
            CleanupStatus::Deferred(format!(
                "{remaining} 个出站 worker 未在期限内退出，句柄已保留"
            ))
        } else if failed {
            CleanupStatus::Failed("出站 worker 异常退出".into())
        } else {
            CleanupStatus::Removed
        }
    }

    async fn relay_handle(&self) -> Option<RelayHandle> {
        self.relay_state.relay_handle().await
    }

    pub(crate) fn relay_state(&self) -> RelayState {
        self.relay_state.clone()
    }

    async fn install_relay(
        &self,
        relay: QuicRelayClient,
        relay_id: String,
        provider_node_id: NodeId,
        endpoint: RelayEndpoint,
    ) -> std::result::Result<Option<RelayHandle>, QuicRelayClient> {
        self.relay_state
            .install_relay(relay, relay_id, provider_node_id, endpoint)
            .await
    }

    async fn clear_relay(&self, generation: u64) -> Option<RelayHandle> {
        self.relay_state.clear_relay(generation).await
    }

    async fn clear_relay_with_recovery(&self, generation: u64) -> Option<RelayHandle> {
        self.relay_state.clear_relay_with_recovery(generation).await
    }

    async fn clear_relay_after_failure(
        &self,
        generation: u64,
        reason: RelayFailureReason,
    ) -> Option<RelayHandle> {
        self.relay_state
            .clear_relay_after_failure(generation, reason)
            .await
    }

    async fn close_relay(&self, total_timeout: Duration) -> CleanupStatus {
        self.relay_state.mark_closing();
        let Some(relay) = self.relay_state.relay_handle().await else {
            return CleanupStatus::NotOwned;
        };
        let generation = relay.generation;
        match tokio::time::timeout(total_timeout, relay.client.close()).await {
            Ok(()) => {}
            Err(_) => {
                return CleanupStatus::Deferred(format!(
                    "QUIC 中继关闭超过 {total_timeout:?}，句柄已保留"
                ));
            }
        }
        if self.relay_state.clear_relay(generation).await.is_some() {
            CleanupStatus::Removed
        } else {
            CleanupStatus::Deferred("QUIC 中继句柄在关闭期间被替换，新句柄仍受管理".into())
        }
    }

    async fn begin_relay_reconnect(&self) -> bool {
        self.relay_state.begin_reconnect().await
    }

    fn finish_relay_reconnect(&self) {
        self.relay_state.finish_reconnect();
    }
}

async fn read_outbound_batch(
    receiver: &mut mpsc::Receiver<OutboundPacket>,
    max_batch_size: usize,
) -> Option<Vec<OutboundPacket>> {
    let mut packets = Vec::with_capacity(max_batch_size);
    let received = receiver
        .recv_many(&mut packets, max_batch_size.max(1))
        .await;
    (received > 0).then_some(packets)
}

struct OutboundBatch {
    packets: Vec<OutboundPacket>,
    prepared: Result<Option<PreparedUdpBatch>>,
    slow_path_done: Option<tokio::sync::oneshot::Sender<()>>,
}

struct P2pOutboundTransport {
    p2p: P2pEngine,
    fallback: Arc<dyn FallbackTransport>,
    stats: StatsCollector,
}

impl P2pOutboundTransport {
    fn new(p2p: P2pEngine, fallback: Arc<dyn FallbackTransport>, stats: StatsCollector) -> Self {
        Self {
            p2p,
            fallback,
            stats,
        }
    }

    async fn send_packet(&self, packet: OutboundPacket) {
        self.send_packets(vec![packet]).await;
    }

    async fn send_packets(&self, packets: Vec<OutboundPacket>) {
        if !packets.is_empty() {
            let batch = self.prepare_packets(packets).await;
            self.finish_batch(batch).await;
        }
    }

    async fn prepare_packets(&self, mut packets: Vec<OutboundPacket>) -> OutboundBatch {
        let destination = packets[0].dst_ip;
        debug_assert!(packets.iter().all(|packet| packet.dst_ip == destination));
        let mut slots: Vec<_> = packets
            .iter_mut()
            .map(|packet| {
                let len = packet.plaintext_len();
                (packet.buffer_mut(), len)
            })
            .collect();
        let prepared = self.p2p.prepare_udp_batch(destination, &mut slots).await;
        OutboundBatch {
            packets,
            prepared,
            slow_path_done: None,
        }
    }

    async fn run_pipelined(self: Arc<Self>, mut receiver: mpsc::Receiver<OutboundPacket>) {
        let (prepared_tx, mut prepared_rx) = mpsc::channel(1);
        // This JoinSet aborts preparation when the worker is cancelled.
        // One queued batch can seal while the previous UDP handoff runs.
        let mut stages = tokio::task::JoinSet::new();
        let preparer = self.clone();
        stages.spawn(async move {
            let max_batch = preparer.max_batch_size();
            let mut remaining = Vec::new();
            while let Ok(slot) = prepared_tx.reserve().await {
                if remaining.is_empty() {
                    let Some(packets) = read_outbound_batch(&mut receiver, max_batch).await else {
                        break;
                    };
                    remaining = packets;
                }
                // The two IP aliases share an ordered queue. Preserve the
                // original destination for transport choice and fallback.
                let destination = remaining[0].dst_ip;
                let same_destination = remaining
                    .iter()
                    .take_while(|packet| packet.dst_ip == destination)
                    .count();
                let rest = if same_destination < remaining.len() {
                    remaining.split_off(same_destination)
                } else {
                    Vec::new()
                };
                let mut batch = preparer
                    .prepare_packets(std::mem::replace(&mut remaining, rest))
                    .await;
                if matches!(batch.prepared, Ok(None)) {
                    // TCP/QUIC reserve their counters at handoff. Do not let
                    // the next UDP batch reserve ahead of that slow path.
                    let (done, wait) = tokio::sync::oneshot::channel();
                    batch.slow_path_done = Some(done);
                    slot.send(batch);
                    if wait.await.is_err() {
                        break;
                    }
                } else {
                    slot.send(batch);
                }
            }
        });
        while let Some(batch) = prepared_rx.recv().await {
            self.finish_batch(batch).await;
        }
        if let Some(Err(error)) = stages.join_next().await {
            tracing::warn!(%error, "出站批次准备任务异常退出");
        }
    }

    async fn finish_batch(&self, batch: OutboundBatch) {
        let OutboundBatch {
            mut packets,
            prepared,
            slow_path_done,
        } = batch;
        let destination = packets[0].dst_ip;
        let (stats_peer_ip, results) = match prepared {
            Ok(Some(prepared)) => {
                let peer = prepared.peer_ip();
                let refs: Vec<_> = packets.iter().map(OutboundPacket::sealed_bytes).collect();
                (peer, self.p2p.handoff_udp_batch(prepared, &refs).await)
            }
            Ok(None) => {
                let peer = self
                    .p2p
                    .peer_route_by_ip(destination)
                    .await
                    .map_or(destination, |peer| IpAddr::V6(peer.virtual_ip));
                let mut results = Vec::with_capacity(packets.len());
                for packet in &mut packets {
                    let len = packet.plaintext_len();
                    results.push(
                        self.p2p
                            .send_to_or_fallback_in_place(
                                destination,
                                packet.src_ip,
                                packet.buffer_mut(),
                                len,
                            )
                            .await,
                    );
                }
                (peer, results)
            }
            Err(error) => {
                tracing::debug!(%destination, %error, packets = packets.len(), "Failed to prepare P2P batch");
                for _ in packets {
                    self.stats.record_p2p_send_error().await;
                }
                return;
            }
        };
        debug_assert_eq!(results.len(), packets.len());

        let mut sent = 0;
        let mut sent_bytes = 0;
        let mut fallback_packets = Vec::new();
        for (packet, outcome) in packets.into_iter().zip(results) {
            match outcome {
                Ok(InPlaceSendOutcome::Sent) => {
                    sent += 1;
                    sent_bytes += packet.plaintext_len();
                }
                Ok(InPlaceSendOutcome::SealedForFallback { encoded_len, error }) => {
                    if sent > 0 {
                        self.stats
                            .record_p2p_tx_batch(stats_peer_ip, sent, sent_bytes)
                            .await;
                        sent = 0;
                        sent_bytes = 0;
                    }
                    self.stats.record_p2p_send_error().await;
                    tracing::debug!(
                        "Failed to send packet to {} over P2P, using sealed fallback packet: {:?}",
                        packet.dst_ip,
                        error
                    );
                    fallback_packets.push((packet, encoded_len));
                }
                Err(error) => {
                    self.stats.record_p2p_send_error().await;
                    tracing::debug!("Failed to seal packet for {}: {:?}", packet.dst_ip, error);
                }
            }
        }
        if sent > 0 {
            self.stats
                .record_p2p_tx_batch(stats_peer_ip, sent, sent_bytes)
                .await;
        }
        if !fallback_packets.is_empty() {
            self.send_fallback_batch(fallback_packets, stats_peer_ip)
                .await;
        }
        if let Some(done) = slow_path_done {
            let _ = done.send(());
        }
    }

    async fn send_fallback_batch(
        &self,
        fallback_packets: Vec<(OutboundPacket, usize)>,
        stats_peer_ip: IpAddr,
    ) {
        let mut iter = fallback_packets.into_iter();
        let Some((first_packet, first_len)) = iter.next() else {
            return;
        };
        let relay_ips = self.p2p.relay_overlay_addresses(first_packet.dst_ip).await;
        let _ = self
            .send_fallback_with_relay_ips(first_packet, first_len, stats_peer_ip, relay_ips)
            .await;

        // Keep per-peer fallback delivery strictly ordered: firing 16 parallel
        // independent QUIC streams for the same peer severely reorders TCP
        // segments (triggering dupACK stalls) and amplifies one relay fault
        // into 16 failure marks and cross-transport QUIC/signaling races.
        // Distinct peers already execute concurrently on separate workers.
        for (packet, encoded_len) in iter {
            let _ = self
                .send_fallback_with_relay_ips(packet, encoded_len, stats_peer_ip, relay_ips)
                .await;
        }
    }

    async fn send_fallback_with_relay_ips(
        &self,
        packet: OutboundPacket,
        encoded_len: usize,
        stats_peer_ip: IpAddr,
        relay_ips: Option<(Ipv6Addr, Ipv6Addr)>,
    ) -> bool {
        let plaintext_len = packet.plaintext_len();
        let src_ip = packet.src_ip;
        let dst_ip = packet.dst_ip;
        let encrypted = packet.into_encrypted_bytes(encoded_len);
        match forward_sealed_payload(
            self.fallback.as_ref(),
            &self.stats,
            src_ip,
            dst_ip,
            stats_peer_ip,
            relay_ips,
            encrypted,
            plaintext_len,
        )
        .await
        {
            Ok(used_quic) => used_quic,
            Err(error) => {
                tracing::warn!("通过中继通道向 {} 转发数据包失败: {error:#}", dst_ip);
                false
            }
        }
    }
}

impl OutboundTransport for P2pOutboundTransport {
    fn send<'a>(&'a self, packet: OutboundPacket) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(self.send_packet(packet))
    }

    fn send_batch<'a>(
        &'a self,
        packets: Vec<OutboundPacket>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(self.send_packets(packets))
    }

    fn run_queue(
        self: Arc<Self>,
        receiver: mpsc::Receiver<OutboundPacket>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(self.run_pipelined(receiver))
    }

    fn max_batch_size(&self) -> usize {
        self.p2p.udp_batch_size()
    }
}

fn apply_relay_reconnect_outcome(runtime: &mut ClientRuntime, outcome: RelayReconnectOutcome) {
    let now = Instant::now();
    match outcome {
        RelayReconnectOutcome::Connected => {
            runtime.relay_reconnect_failures = 0;
            runtime.relay_reconnect_next_at = None;
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            {
                runtime.relay_recovery_path = PathRecoveryState::Connected;
            }
        }
        RelayReconnectOutcome::SkippedNoEndpoints
        | RelayReconnectOutcome::SkippedMembershipBlocked => {
            runtime.relay_reconnect_failures = 0;
            runtime.relay_reconnect_next_at = None;
        }
        RelayReconnectOutcome::SkippedCooldown { retry_after_ms } => {
            let wait = Duration::from_millis(
                retry_after_ms.clamp(500, RELAY_SELECTION_SWITCH_COOLDOWN_MS),
            );
            runtime.relay_reconnect_next_at = Some(now + wait);
        }
        RelayReconnectOutcome::Failed => {
            let delay = relay_reconnect_backoff(runtime.relay_reconnect_failures);
            runtime.relay_reconnect_failures = runtime.relay_reconnect_failures.saturating_add(1);
            runtime.relay_reconnect_next_at = Some(now + delay);
            if runtime.relay_reconnect_failures == 3 {
                tracing::warn!(
                    diagnostic_id = "relay.selection.backoff",
                    failures = runtime.relay_reconnect_failures,
                    next_retry_secs = delay.as_secs(),
                    "QUIC Relay 连续连接失败，已延长重试间隔；请确认客户端到 Relay 地址的 UDP 入站未被防火墙或 NAT 阻断"
                );
            }
        }
    }
}

async fn schedule_relay_reconnect_if_needed(runtime: &mut ClientRuntime) {
    if runtime.outbound.relay_handle().await.is_some() || runtime.relay_reconnect_task.is_some() {
        return;
    }
    if runtime.assigned_ips.relay_ipv6().is_none() {
        runtime.relay_reconnect_failures = 0;
        runtime.relay_reconnect_next_at = None;
        return;
    }
    if runtime.signaling.relay_endpoints().await.is_empty() {
        runtime.relay_reconnect_failures = 0;
        runtime.relay_reconnect_next_at = None;
        return;
    }
    let now = Instant::now();
    if runtime
        .relay_reconnect_next_at
        .is_some_and(|next_at| now < next_at)
    {
        return;
    }
    let membership_blocked = match (runtime.node_state.as_ref(), runtime.network_id.as_ref()) {
        (Some(state), Some(network_id)) => {
            let snapshot = state.snapshot().await;
            relay_membership_blocks_connection(&snapshot, &runtime.identity, network_id)
        }
        _ => false,
    };
    if membership_blocked {
        // A member that is still joining the network cannot receive a
        // Relay grant. Do not let this expected state poison the
        // reconnect backoff; try again as soon as membership becomes active.
        runtime.relay_reconnect_failures = 0;
        runtime.relay_reconnect_next_at = None;
        return;
    }
    // Ensure host bypass routes cover every candidate relay IP *before* opening
    // the QUIC socket so handshakes never loop into the TUN under global proxy.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    sync_linux_relay_bypasses(runtime).await;

    if runtime.outbound.begin_relay_reconnect().await {
        runtime.relay_reconnect_task = Some(spawn_relay_reconnect(runtime));
    }
}

async fn reconcile_relay_endpoints_update(
    runtime: &mut ClientRuntime,
    latest_endpoints: Vec<RelayEndpoint>,
) {
    // Abort any in-flight reconnect task targeting outdated endpoints/pins so
    // it cannot install a withdrawn relay or poison the new endpoint's backoff.
    if let Some(task) = runtime.relay_reconnect_task.take() {
        task.abort();
        runtime.outbound.finish_relay_reconnect();
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        let mut addrs: Vec<SocketAddr> = latest_endpoints.iter().map(|ep| ep.addr).collect();
        if let Some(current) = runtime.outbound.relay_handle().await {
            if latest_endpoints.contains(&current.endpoint) && !addrs.contains(&current.endpoint.addr)
            {
                addrs.push(current.endpoint.addr);
            }
        }
        if let Err(error) = runtime
            .route_manager
            .add_peer_bypasses("@relay-endpoints", &addrs)
            .await
        {
            tracing::warn!("无法同步 QUIC 中继物理网络旁路: {error:#}");
        }
    }

    runtime
        .relay_selection
        .write()
        .await
        .sync_endpoints_and_reset_cooldowns(&latest_endpoints);

    if let Some(current) = runtime.outbound.relay_handle().await {
        if !latest_endpoints.contains(&current.endpoint) {
            tracing::info!(
                relay_id = %current.relay_id,
                "当前 QUIC 中继端点已下线或证书指纹已变更，立即切换连接"
            );
            if let Some(removed) = runtime.outbound.clear_relay(current.generation).await {
                #[cfg(any(target_os = "linux", target_os = "windows"))]
                {
                    runtime.relay_recovery_path = PathRecoveryState::Disconnected;
                }
                removed.client.close().await;
            }
        }
    }

    runtime.relay_reconnect_failures = 0;
    runtime.relay_reconnect_next_at = None;
    if !latest_endpoints.is_empty() {
        schedule_relay_reconnect_if_needed(runtime).await;
    }
}

fn spawn_relay_reconnect(runtime: &ClientRuntime) -> JoinHandle<RelayReconnectOutcome> {
    let signaling = runtime.signaling.clone();
    let identity = runtime.identity.clone();
    let relay_ip = runtime.assigned_ips.relay_ipv6();
    let outbound = runtime.outbound.clone();
    let network_id = runtime.network_id.clone();
    let node_state = runtime.node_state.clone();
    let relay_selection = runtime.relay_selection.clone();

    tokio::spawn(async move {
        let Some(relay_ip) = relay_ip else {
            outbound.finish_relay_reconnect();
            return RelayReconnectOutcome::SkippedNoEndpoints;
        };
        let snapshot = match node_state.as_ref() {
            Some(state) => Some(state.snapshot().await),
            None => None,
        };
        let outcome = match connect_quic_relay_detailed(
            signaling.as_ref(),
            &identity,
            relay_ip,
            network_id.as_ref(),
            snapshot.as_ref(),
            relay_selection.as_ref(),
        )
        .await
        {
            RelayConnectResult::Connected(relay) => {
                match outbound
                    .install_relay(
                        relay.client,
                        relay.relay_id,
                        relay.provider_node_id,
                        relay.endpoint,
                    )
                    .await
                {
                    Ok(Some(previous)) => {
                        previous.client.close().await;
                        RelayReconnectOutcome::Connected
                    }
                    Ok(None) => RelayReconnectOutcome::Connected,
                    Err(relay) => {
                        relay.close().await;
                        RelayReconnectOutcome::Failed
                    }
                }
            }
            RelayConnectResult::NoEndpoints => RelayReconnectOutcome::SkippedNoEndpoints,
            RelayConnectResult::NoGrants => RelayReconnectOutcome::SkippedMembershipBlocked,
            RelayConnectResult::Cooldown { retry_after_ms } => {
                RelayReconnectOutcome::SkippedCooldown { retry_after_ms }
            }
            RelayConnectResult::Failed => RelayReconnectOutcome::Failed,
        };
        outbound.finish_relay_reconnect();
        outcome
    })
}

fn relay_grant_within_hard_cutoff(expires_at_unix_ms: u64, now_unix_ms: u64) -> bool {
    let cutoff_ms =
        u64::try_from(RELAY_MEMBER_GRANT_HARD_CUTOFF.as_millis()).unwrap_or(u64::MAX);
    now_unix_ms.saturating_add(cutoff_ms) >= expires_at_unix_ms
}

fn spawn_relay_grant_renewal(runtime: &ClientRuntime) -> JoinHandle<()> {
    let signaling = runtime.signaling.clone();
    let identity = runtime.identity.clone();
    let outbound = runtime.outbound.clone();
    let network_id = runtime.network_id.clone();
    let node_state = runtime.node_state.clone();
    let relay_selection = runtime.relay_selection.clone();

    tokio::spawn(async move {
        let Some(relay) = outbound.relay_handle().await else {
            return;
        };
        let generation = relay.generation;
        let current = relay.client.current_member_grant().await;
        let now = unix_time_ms();
        let must_fail_closed = relay_grant_within_hard_cutoff(current.expires_at_unix_ms, now);

        let snapshot = match node_state.as_ref() {
            Some(state) => Some(state.snapshot().await),
            None => None,
        };
        let Some(network_id) = network_id.as_ref() else {
            tracing::warn!(
                diagnostic_id = "relay.grant.renewal_context_missing",
                "缺少网络上下文，无法续签 Relay 使用授权"
            );
            if outbound
                .clear_relay_with_recovery(generation)
                .await
                .is_some()
            {
                relay.client.close().await;
            }
            return;
        };
        let Some(snapshot) = snapshot.as_ref() else {
            tracing::warn!(
                diagnostic_id = "relay.grant.renewal_context_missing",
                "缺少可信节点状态，无法续签 Relay 使用授权"
            );
            if outbound
                .clear_relay_with_recovery(generation)
                .await
                .is_some()
            {
                relay.client.close().await;
            }
            return;
        };

        if relay_membership_blocks_connection(snapshot, &identity, network_id) {
            tracing::warn!(
                diagnostic_id = "relay.grant.renewal_membership_revoked",
                provider_node_id = %current.provider_node_id,
                "本机成员关系已无权访问网络资源，立即关闭 QUIC Relay 连接"
            );
            if outbound
                .clear_relay_with_recovery(generation)
                .await
                .is_some()
            {
                relay.client.close().await;
            }
            return;
        }

        let endpoints = signaling.relay_endpoints().await;
        let provider_advertised = endpoints
            .iter()
            .any(|ep| ep.provider_node_id.as_ref() == Some(&current.provider_node_id));
        if !provider_advertised {
            if must_fail_closed {
                // Fail closed near expiry when signaling no longer advertises
                // this relay provider rather than re-injecting a stale cached
                // endpoint to self-renew past expiry.
                tracing::warn!(
                    diagnostic_id = "relay.grant.renewal_provider_unavailable",
                    provider_node_id = %current.provider_node_id,
                    "临近过期且信令未通告该 Relay 端点，按 fail-closed 断开当前中继连接"
                );
                if outbound
                    .clear_relay_with_recovery(generation)
                    .await
                    .is_some()
                {
                    relay.client.close().await;
                }
            } else {
                tracing::debug!(
                    diagnostic_id = "relay.grant.renewal_deferred_no_endpoints",
                    provider_node_id = %current.provider_node_id,
                    "信令暂未通告该 Relay 端点，保留尚在有效期内的 QUIC Relay 连接并稍后重试续签"
                );
            }
            return;
        }
        let grants = issue_relay_member_grants(
            &endpoints,
            &identity,
            network_id,
            snapshot,
            now,
        )
        .await;
        let Some(renewed) = renewed_relay_grant(&grants, &current).cloned() else {
            if must_fail_closed {
                tracing::warn!(
                    diagnostic_id = "relay.grant.renewal_denied",
                    provider_node_id = %current.provider_node_id,
                    "临近过期仍未取得延长有效期的 Relay 使用授权，移除当前失效连接"
                );
                if outbound
                    .clear_relay_with_recovery(generation)
                    .await
                    .is_some()
                {
                    relay.client.close().await;
                }
            } else {
                tracing::warn!(
                    diagnostic_id = "relay.grant.renewal_deferred",
                    provider_node_id = %current.provider_node_id,
                    "暂未取得新的 Relay 使用授权，保留当前有效连接并在下次周期重试"
                );
            }
            return;
        };

        match tokio::time::timeout(
            RELAY_AUTHORIZATION_UPDATE_TIMEOUT,
            relay.client.update_authorization(&identity, &renewed),
        )
        .await
        {
            Ok(Ok(())) => tracing::info!(
                diagnostic_id = "relay.grant.renewed",
                provider_node_id = %renewed.provider_node_id,
                expires_at_unix_ms = renewed.expires_at_unix_ms,
                "Relay 使用授权已在现有连接上续签"
            ),
            Ok(Err(error)) => {
                let error_text = error.to_string();
                let explicit_server_rejection = error_text.contains("授权更新被拒绝")
                    || error_text.contains("授权更新失败");
                let transport_closed = relay.client.is_closed();
                if explicit_server_rejection || transport_closed || must_fail_closed {
                    relay_selection
                        .write()
                        .await
                        .mark_failure(&relay.relay_id, unix_time_ms());
                    tracing::warn!(
                        diagnostic_id = "relay.grant.renewal_failed",
                        provider_node_id = %renewed.provider_node_id,
                        transport_closed,
                        explicit_server_rejection,
                        error = %error,
                        "Relay 使用授权续签被拒绝、连接已断开或临近过期，移除当前连接并等待自愈重连"
                    );
                    if outbound
                        .clear_relay_with_recovery(generation)
                        .await
                        .is_some()
                    {
                        relay.client.close().await;
                    }
                } else {
                    tracing::warn!(
                        diagnostic_id = "relay.grant.renewal_retry_later",
                        provider_node_id = %renewed.provider_node_id,
                        error = %error,
                        "Relay 使用授权续签发生瞬时传输错误，当前授权仍有效，稍后重试"
                    );
                }
            }
            Err(_) => {
                if must_fail_closed {
                    tracing::warn!(
                        diagnostic_id = "relay.grant.renewal_timeout",
                        provider_node_id = %renewed.provider_node_id,
                        timeout = ?RELAY_AUTHORIZATION_UPDATE_TIMEOUT,
                        "Relay 使用授权临近过期且续签超时，移除当前连接并等待自愈重连"
                    );
                    if outbound
                        .clear_relay_with_recovery(generation)
                        .await
                        .is_some()
                    {
                        relay.client.close().await;
                    }
                } else {
                    tracing::warn!(
                        diagnostic_id = "relay.grant.renewal_timeout_retry_later",
                        provider_node_id = %renewed.provider_node_id,
                        timeout = ?RELAY_AUTHORIZATION_UPDATE_TIMEOUT,
                        "Relay 使用授权续签超时，当前授权尚在有效期内，保留连接并稍后重试"
                    );
                }
            }
        }
    })
}

fn should_forward_tun_destination(dst_ip: IpAddr) -> bool {
    match dst_ip {
        IpAddr::V4(v4) => {
            !v4.is_broadcast() && !v4.is_multicast() && !v4.is_unspecified() && !v4.is_loopback()
        }
        IpAddr::V6(v6) => !v6.is_multicast() && !v6.is_unspecified() && !v6.is_loopback(),
    }
}

/// 处理信令事件
enum SignalingAction {
    None,
    Reconnected,
    PeersUpsert(Vec<PeerInfo>),
    PeerRemoved {
        client_id: String,
        removed_peer: Option<PeerInfo>,
    },
    RelayedPacket {
        src_ip: IpAddr,
        payload: Bytes,
    },
    SecureControlPacket {
        src_ip: IpAddr,
        payload: Bytes,
    },
}

async fn handle_signaling_event(
    event: SignalingEvent,
    p2p: &P2pEngine,
    stats: &StatsCollector,
) -> SignalingAction {
    match event {
        SignalingEvent::Registered {
            assigned_ip, peers, ..
        } => {
            tracing::info!("已注册，虚拟 IP: {}", assigned_ip);
            tracing::info!("发现 {} 个在线节点", peers.len());
            add_registered_peers(p2p, peers.clone()).await;
            return SignalingAction::PeersUpsert(peers);
        }

        SignalingEvent::PeerOnline { peer } => {
            tracing::info!("节点上线: {} ({})", peer.client_id, peer.virtual_ip);
            add_peer_from_signaling(p2p, peer.clone()).await;
            return SignalingAction::PeersUpsert(vec![peer]);
        }

        SignalingEvent::PeerOffline { client_id } => {
            let removed_peer = remove_offline_peer(p2p, stats, client_id.clone()).await;
            return SignalingAction::PeerRemoved {
                client_id,
                removed_peer,
            };
        }

        SignalingEvent::ConnectInfo { peer } | SignalingEvent::ConnectNotify { peer } => {
            tracing::debug!("收到连接信息: {} ({})", peer.client_id, peer.virtual_ip);
            add_peer_from_signaling(p2p, peer.clone()).await;
            return SignalingAction::PeersUpsert(vec![peer]);
        }

        SignalingEvent::HeartbeatAck { timestamp } => {
            tracing::debug!("收到心跳响应: {}", timestamp);
        }

        SignalingEvent::Disconnected { reason } => {
            tracing::warn!("信令连接断开，将自动重连: {}", reason);
        }

        SignalingEvent::Reconnected => {
            tracing::info!("信令连接已恢复");
            return SignalingAction::Reconnected;
        }

        SignalingEvent::RelayPacket {
            src_ip,
            dst_ip,
            payload,
        } => {
            tracing::debug!(
                "收到中继数据包: {} -> {}, {} bytes",
                src_ip,
                dst_ip,
                payload.len()
            );
            return SignalingAction::RelayedPacket { src_ip, payload };
        }

        SignalingEvent::SecureControlPacket {
            src_ip,
            dst_ip,
            payload,
        } => {
            tracing::debug!(
                "收到中继 Secure Session v2 控制帧: {} -> {}, {} bytes",
                src_ip,
                dst_ip,
                payload.len()
            );
            return SignalingAction::SecureControlPacket { src_ip, payload };
        }

        SignalingEvent::InvitationChanged {
            invitation_id,
            state,
            revision,
        } => {
            tracing::debug!(
                "邀请变更通知: invitation={}, state={:?}, revision={}",
                invitation_id,
                state,
                revision
            );
        }

        SignalingEvent::CoordinatorCandidateStatusChanged { network_id } => {
            tracing::debug!("Coordinator 候选状态变更通知: network={network_id}");
        }

        SignalingEvent::CoordinatorElectionChanged {
            network_id,
            proposal_id,
            stage,
        } => {
            tracing::debug!(
                "Coordinator 选举状态变更通知: network={network_id}, proposal={proposal_id:?}, stage={stage:?}"
            );
        }

        SignalingEvent::ExitNodeRegions { .. }
        | SignalingEvent::AdminRemoteNodeControl { .. }
        | SignalingEvent::RelayEndpointsUpdated { .. } => {}

        SignalingEvent::Error { code, message } => {
            tracing::error!("信令错误 {}: {}", code, message);
        }
    }

    SignalingAction::None
}

async fn add_registered_peers(p2p: &P2pEngine, peers: Vec<PeerInfo>) {
    for peer in peers {
        add_peer_from_signaling(p2p, peer).await;
    }
}

async fn add_peer_from_signaling(p2p: &P2pEngine, peer: PeerInfo) {
    if let Err(e) = p2p.add_peer(peer.clone()).await {
        tracing::error!("无法添加节点 {}: {:?}", peer.client_id, e);
    }
}

async fn remove_offline_peer(
    p2p: &P2pEngine,
    stats: &StatsCollector,
    client_id: String,
) -> Option<PeerInfo> {
    tracing::info!("节点离线: {}", client_id);
    let removed_peer = p2p.remove_peer_by_id(&client_id).await?;
    let stats_ip = removed_peer
        .virtual_ips
        .primary_ip()
        .unwrap_or(IpAddr::V6(removed_peer.virtual_ip));
    stats.remove_peer(stats_ip).await;
    Some(removed_peer)
}

/// Whether an actually removed peer is the configured or active/pending Exit
/// target. Accepts `client_id`, canonical `node_*` `NodeId`, or virtual IPv4/IPv6.
fn peer_is_configured_exit(peer: &PeerInfo, configured_exit_node: Option<&str>) -> bool {
    let Some(target) = configured_exit_node
        .map(str::trim)
        .filter(|target| !target.is_empty())
    else {
        return false;
    };

    if let Ok(ipv6) = target.parse::<Ipv6Addr>() {
        return peer.virtual_ip == ipv6;
    }
    if let Ok(ipv4) = target.parse::<Ipv4Addr>() {
        return peer.virtual_ips.ipv4 == Some(ipv4);
    }
    if let Ok(node_id) = NodeId::parse(target) {
        return NodeId::from_public_key(&peer.public_key) == node_id;
    }
    let normalized = target.strip_prefix("node_").unwrap_or(target);
    peer.client_id == target || peer.client_id == normalized
}

fn request_exit_recovery_on_offline(
    sender: &RuntimeRecoveryTriggerSender,
    removed_peer: Option<&PeerInfo>,
    configured_exit_node: Option<&str>,
    active_exit: Option<&NodeId>,
    pending_exit: Option<&NodeId>,
) {
    let matches_exit = removed_peer.is_some_and(|peer| {
        if peer_is_configured_exit(peer, configured_exit_node) {
            return true;
        }
        let removed_node_id = NodeId::from_public_key(&peer.public_key);
        active_exit == Some(&removed_node_id) || pending_exit == Some(&removed_node_id)
    });
    if !matches_exit {
        return;
    }
    if !sender.try_trigger(RecoveryTrigger::ExitDisconnected) {
        tracing::warn!(
            trigger = ?RecoveryTrigger::ExitDisconnected,
            diagnostic_id = "recovery.trigger_queue_unavailable",
            "Exit 已下线，但恢复触发队列已满或已关闭"
        );
    }
}

pub(crate) async fn cli_node_session() -> Result<RemoteNodeSession> {
    RemoteNodeSession::start_with_role_async(
        RuntimeOptions {
            ui_mode: crate::ui::resolve_ui_mode(
                crate::ui::UiModeRequest::Auto,
                crate::ui::UiCapabilities::detect(),
            )
            .ok(),
            ..RuntimeOptions::default()
        },
        IpcRole::Cli,
    )
    .await
}

/// Force the CLI adapter to consume the node's latest authoritative snapshot.
pub(crate) async fn refresh_cli_node_snapshot(session: &RemoteNodeSession) -> Result<()> {
    match execute_cli_node_command(session, NodeCommand::GetSnapshot).await? {
        NodeCommandOutcome::Snapshot(snapshot) => {
            session.state().replace_authoritative(*snapshot).await;
            Ok(())
        }
        other => anyhow::bail!("获取节点权威快照返回了意外结果: {other:?}"),
    }
}

/// Submit one CLI operation through the authenticated node command bus.
pub(crate) async fn execute_cli_node_command(
    session: &RemoteNodeSession,
    command: NodeCommand,
) -> Result<NodeCommandOutcome> {
    static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);
    let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let snapshot = session.state().snapshot().await;
    let context = NodeCommandContext::local_owner_for_snapshot(&snapshot, "cli");
    let result = session
        .commands()
        .execute(context, NodeCommandRequest::new(request_id, command))
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    match result.outcome {
        NodeCommandOutcome::Rejected(problem) => {
            anyhow::bail!("节点拒绝了命令 ({:?}): {}", problem.code, problem.message)
        }
        outcome => Ok(outcome),
    }
}

fn node_network_status_label(status: NodeNetworkStatus) -> &'static str {
    match status {
        NodeNetworkStatus::Offline => "离线",
        NodeNetworkStatus::Connecting => "连接中",
        NodeNetworkStatus::Online => "在线",
        NodeNetworkStatus::Degraded => "运行降级",
        NodeNetworkStatus::Stopping => "停止中",
        NodeNetworkStatus::Failed => "启动失败",
    }
}

fn node_network_roles(network: &NodeNetworkSnapshot) -> String {
    network
        .roles
        .iter()
        .map(|role| match role {
            crate::node::NodeNetworkRole::Member => "Member",
            crate::node::NodeNetworkRole::Relay => "Relay",
            crate::node::NodeNetworkRole::ExitNode => "ExitNode",
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Print the authoritative node snapshot through the shared node control plane.
pub async fn node_status(json: bool) -> Result<()> {
    let session = cli_node_session().await?;
    let snapshot = session.state().snapshot().await;

    if json {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
        session.shutdown();
        return Ok(());
    }

    println!("节点状态 (Node Status)");
    println!("─────────────────────────────────────");
    println!("生命周期:        {:?}", snapshot.lifecycle.phase);
    println!(
        "网络:            活动 {} / 已配置 {}",
        snapshot.lifecycle.active_networks, snapshot.lifecycle.configured_networks
    );
    println!(
        "在线 Peer:       {}",
        snapshot.peers.iter().filter(|peer| peer.online).count()
    );

    for service in &snapshot.embedded_services {
        println!(
            "控制服务:        {} · {:?} · signaling={} relay={}",
            service.network_name,
            service.status,
            service
                .signaling_addr
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "-".to_string()),
            service
                .relay_addr
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "-".to_string())
        );
    }

    if snapshot.networks.is_empty() {
        println!();
        println!("当前没有已启动的网络。");
    }

    for network in &snapshot.networks {
        println!();
        println!("🌐 虚拟网络:        {}", network.name);
        println!(
            "   状态:            {}",
            node_network_status_label(network.status)
        );
        println!("   TUN 接口:        {}", network.tun_name);
        println!(
            "   虚拟 IPv6:       {}",
            network
                .assigned_ipv6
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "-".to_string())
        );
        println!(
            "   虚拟 IPv4:       {}",
            network
                .assigned_ipv4
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "-".to_string())
        );
        println!(
            "   P2P 监听:        {}",
            network
                .p2p_listen_addr
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "-".to_string())
        );
        println!("   角色:            {}", node_network_roles(network));
        println!(
            "   运行时间:        {}",
            format_duration(network.uptime_secs)
        );
        println!("   在线对等节点:    {}", network.peer_count);
        println!(
            "   TUN 流量:        {} 收 / {} 发 数据包 ({} 字节)",
            network.traffic.tun_rx_packets,
            network.traffic.tun_tx_packets,
            network
                .traffic
                .tun_rx_bytes
                .saturating_add(network.traffic.tun_tx_bytes)
        );
        println!(
            "   P2P 流量:        {} 收 / {} 发 数据包 ({} 字节)",
            network.traffic.p2p_rx_packets,
            network.traffic.p2p_tx_packets,
            network
                .traffic
                .p2p_rx_bytes
                .saturating_add(network.traffic.p2p_tx_bytes)
        );
        println!("   错误计数:        {}", network.traffic.error_count);
    }

    if let Some(error) = &snapshot.last_error {
        println!();
        println!("最近错误:        {:?}: {}", error.code, error.message);
    }

    session.shutdown();
    Ok(())
}

/// Run the layered node diagnostics and print the server-authoritative report.
///
/// The default output is the bounded, redacted `sanitized_report` suitable for
/// sharing. `--json` emits the full diagnostics snapshot for tooling.
pub async fn node_diagnostics(json: bool) -> Result<()> {
    let session = cli_node_session().await?;
    let outcome = execute_cli_node_command(&session, NodeCommand::GetDiagnostics).await?;
    match outcome {
        NodeCommandOutcome::Diagnostics(diagnostics) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&diagnostics)?);
            } else {
                println!("{}", diagnostics.sanitized_report);
            }
        }
        other => anyhow::bail!("诊断命令返回了意外结果: {other:?}"),
    }
    session.shutdown();
    Ok(())
}

fn invitation_role(role: &str) -> Result<MembershipRole> {
    match role.trim() {
        "member" => Ok(MembershipRole::Member),
        "administrator" | "admin" => Ok(MembershipRole::Administrator),
        _ => anyhow::bail!("邀请角色必须是 member 或 administrator"),
    }
}

fn invitation_capabilities(capabilities: &[String]) -> Result<Vec<CapabilityKind>> {
    capabilities
        .iter()
        .map(|capability| match capability.trim() {
            "coordinator" => Ok(CapabilityKind::Coordinator),
            "relay" => Ok(CapabilityKind::Relay),
            "exit" | "exit_node" | "exit-node" => Ok(CapabilityKind::Exit),
            "file" => Ok(CapabilityKind::File),
            _ => anyhow::bail!("未知邀请能力: {capability}"),
        })
        .collect()
}

fn invitation_network_id(network_id: &str) -> Result<NetworkId> {
    NetworkId::parse(network_id.trim()).context("网络 ID 格式无效")
}

/// Create a scoped invitation through the running node's authoritative command bus.
pub async fn create_invitation(
    network_id: &str,
    role: &str,
    capabilities: &[String],
    max_uses: u32,
    expires_in_ms: u64,
    json: bool,
) -> Result<()> {
    let command = NodeCreateInvitationCommand {
        network_id: invitation_network_id(network_id)?,
        role: invitation_role(role)?,
        capabilities: invitation_capabilities(capabilities)?,
        max_uses,
        expires_in_ms,
    };
    let session = cli_node_session().await?;
    let outcome =
        execute_cli_node_command(&session, NodeCommand::CreateInvitation(command)).await?;
    match outcome {
        NodeCommandOutcome::InvitationCreated(issued) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&issued)?);
            } else {
                println!("邀请已创建");
                println!("网络:       {}", issued.status.invitation.network_id);
                println!("邀请 ID:    {}", issued.status.invitation.invitation_id);
                println!("角色:       {:?}", issued.status.invitation.role);
                print_invitation_remaining_uses(issued.status.remaining_uses);
                print_invitation_expiry(issued.status.invitation.expires_at_unix_ms);
                println!("邀请码:     {}", issued.code.as_str());
            }
        }
        other => anyhow::bail!("创建邀请返回了意外结果: {other:?}"),
    }
    session.shutdown();
    Ok(())
}

/// Preview the current invitation terms without creating a local membership.
pub async fn preview_invitation(
    network_id: &str,
    coordinator_url: &str,
    code: &str,
    json: bool,
) -> Result<()> {
    let command = NodePreviewInvitationCommand {
        network_id: invitation_network_id(network_id)?,
        coordinator_url: coordinator_url.to_owned(),
        code: InvitationCode::parse(code.trim()).context("邀请码格式无效")?,
    };
    let session = cli_node_session().await?;
    let outcome =
        execute_cli_node_command(&session, NodeCommand::PreviewInvitation(command)).await?;
    match outcome {
        NodeCommandOutcome::InvitationPreview(preview) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&preview)?);
            } else {
                print_invitation_preview(&preview);
            }
        }
        other => anyhow::bail!("预览邀请返回了意外结果: {other:?}"),
    }
    session.shutdown();
    Ok(())
}

/// Re-preview and redeem an invitation with an explicit acknowledgement.
pub async fn redeem_invitation(
    network_id: &str,
    coordinator_url: &str,
    code: &str,
    accept_exit_contribution: bool,
    yes: bool,
    json: bool,
) -> Result<()> {
    if !yes {
        anyhow::bail!("兑换邀请前必须复核条款并显式传入 --yes");
    }
    let network_id = invitation_network_id(network_id)?;
    let code = InvitationCode::parse(code.trim()).context("邀请码格式无效")?;
    let session = cli_node_session().await?;
    let preview_outcome = execute_cli_node_command(
        &session,
        NodeCommand::PreviewInvitation(NodePreviewInvitationCommand {
            network_id: network_id.clone(),
            coordinator_url: coordinator_url.to_owned(),
            code: code.clone(),
        }),
    )
    .await?;
    let NodeCommandOutcome::InvitationPreview(preview) = preview_outcome else {
        anyhow::bail!("复核邀请返回了意外结果: {preview_outcome:?}");
    };
    if !preview.can_accept
        || preview.denial_key.is_some()
        || !preview.state.is_active()
        || preview.remaining_uses == 0
        || preview.is_expired_at(unix_time_ms())
    {
        anyhow::bail!(
            "邀请当前不可接受: {}",
            preview
                .denial_key
                .as_deref()
                .unwrap_or("已过期、撤销或耗尽")
        );
    }
    let requires_exit_contribution = preview
        .terms
        .exit_contribution_mode
        .requires_join_commitment();
    if requires_exit_contribution && !accept_exit_contribution {
        anyhow::bail!(
            "该网络要求加入时贡献 Exit 能力，请复核条款后传入 --accept-exit-contribution"
        );
    }

    let acknowledged_at_unix_ms = unix_time_ms();
    let redeem = NodeRedeemInvitationCommand {
        coordinator_url: coordinator_url.to_owned(),
        request: InvitationRedeemRequest {
            network_id: preview.network_id.clone(),
            code,
            invitation_id: preview.invitation_id.clone(),
            expected_invitation_revision: preview.invitation_revision,
            preview_digest: preview.preview_digest.clone(),
            terms_hash: preview.terms_hash.clone(),
            acknowledged_at_unix_ms,
            exit_contribution_acknowledged: Some(requires_exit_contribution),
        },
    };
    let outcome = execute_cli_node_command(&session, NodeCommand::RedeemInvitation(redeem)).await?;
    match outcome {
        NodeCommandOutcome::InvitationRedeemed(redemption) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "preview": &preview,
                        "redemption": &redemption,
                    }))?
                );
            } else {
                print_invitation_preview(&preview);
                println!();
                println!("邀请已兑换，网络成员关系已保存");
                println!("节点 ID:    {}", redemption.node_id);
                println!("角色:       {:?}", redemption.role);
                println!("加入时间:   {}", redemption.joined_at_unix_ms);
            }
        }
        other => anyhow::bail!("兑换邀请返回了意外结果: {other:?}"),
    }
    session.shutdown();
    Ok(())
}

fn print_invitation_expiry(expires_at_unix_ms: u64) {
    if expires_at_unix_ms == 0 {
        println!("过期时间:   不过期");
    } else {
        println!("过期时间:   {expires_at_unix_ms} ms");
    }
}

fn print_invitation_remaining_uses(remaining_uses: u32) {
    if remaining_uses == INVITATION_UNLIMITED_REMAINING_USES {
        println!("剩余次数:   不限");
    } else {
        println!("剩余次数:   {remaining_uses}");
    }
}

fn print_invitation_preview(preview: &fuckipv6_common::domain::InvitationPreview) {
    println!("邀请条款预览");
    println!(
        "网络:       {} ({})",
        preview.network_name, preview.network_id
    );
    println!("邀请 ID:    {}", preview.invitation_id);
    println!("角色:       {:?}", preview.role);
    println!("能力:       {:?}", preview.capabilities);
    print_invitation_remaining_uses(preview.remaining_uses);
    print_invitation_expiry(preview.expires_at_unix_ms);
    println!("状态:       {:?}", preview.state);
    println!(
        "网络条款:   revision={} privacy={}",
        preview.terms.network_policy_revision, preview.terms.privacy_policy_revision
    );
    println!("Exit 义务:  {:?}", preview.terms.exit_contribution_mode);
    println!("条款哈希:   {}", preview.terms_hash.as_str());
    println!("预览摘要:   {}", preview.preview_digest.as_str());
    println!("可接受:     {}", preview.can_accept);
}

/// Enable or disable the local owner Exit intent.
///
/// This is independent from the network Exit role: the data plane only becomes
/// effective when the owner intent and the network authorization are both true.
pub async fn set_local_exit(enabled: bool) -> Result<()> {
    let session = cli_node_session().await?;
    let outcome = execute_cli_node_command(
        &session,
        NodeCommand::SetLocalExitCapability(NodeSetLocalExitCapabilityCommand { enabled }),
    )
    .await?;
    match outcome {
        NodeCommandOutcome::LocalExitCapability(snapshot) => {
            println!("{}", serde_json::to_string_pretty(&snapshot)?);
        }
        other => anyhow::bail!("Exit 能力命令返回了意外结果: {other:?}"),
    }
    session.shutdown();
    Ok(())
}

/// Print the current local Exit capability projection from the node snapshot.
pub async fn local_exit_status(json: bool) -> Result<()> {
    let session = cli_node_session().await?;
    let snapshot = session.state().snapshot().await;
    let local_exit = snapshot.local_exit;
    if json {
        println!("{}", serde_json::to_string_pretty(&local_exit)?);
        session.shutdown();
        return Ok(());
    }

    println!("本机 Exit 能力 (Local Exit Capability)");
    println!("─────────────────────────────────────");
    println!("Owner intent:    {}", local_exit.owner_exit_enabled);
    println!("网络授权:        {}", local_exit.network_allowed);
    println!("阶段:            {:?}", local_exit.stage);
    println!("健康:            {}", local_exit.healthy);
    println!(
        "客户端:          活动 {} / 累计 {}",
        local_exit.active_clients, local_exit.total_clients
    );
    if let Some(problem) = &local_exit.problem {
        println!("问题:            {:?}: {}", problem.code, problem.message);
    }
    session.shutdown();
    Ok(())
}

/// Print peers from the same canonical snapshot consumed by WebUI and Tauri.
pub async fn node_peers() -> Result<()> {
    let session = cli_node_session().await?;
    let snapshot = session.state().snapshot().await;
    let peers = snapshot
        .peers
        .iter()
        .filter(|peer| peer.online)
        .collect::<Vec<_>>();

    println!("已连接对等节点 (Connected Peers)");
    println!("─────────────────────────────────────");
    println!();

    if peers.is_empty() {
        println!("当前无已连接的对等节点。");
        session.shutdown();
        return Ok(());
    }

    println!(
        "{:<12}  {:<18}  {:<26}  {:<10}  {:<8}  {:<8}  {:<10}  {:<12}  公网物理端点",
        "所属网络",
        "虚拟 IP",
        "客户端标识 (Client ID)",
        "链路模式",
        "往返时延",
        "丢包率",
        "收/发包",
        "流量字节"
    );
    println!("{}", "─".repeat(150));

    for peer in peers {
        let path = if peer.p2p_active && peer.p2p_healthy {
            "P2P直连"
        } else {
            "QUIC中继"
        };
        let rtt = peer
            .rtt_us
            .map(format_rtt)
            .unwrap_or_else(|| "-".to_string());
        let packets = format!(
            "{}/{}",
            peer.traffic.p2p_rx_packets, peer.traffic.p2p_tx_packets
        );
        let traffic_bytes = peer
            .traffic
            .p2p_rx_bytes
            .saturating_add(peer.traffic.p2p_tx_bytes);
        let endpoint = peer
            .endpoints
            .first()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|| "-".to_string());

        println!(
            "{:<12}  {:<18}  {:<26}  {:<10}  {:<8}  {:<8}  {:<10}  {:<12}  {}",
            peer.network_name,
            peer.virtual_ipv6,
            abbreviate(&peer.peer_id, 26),
            path,
            rtt,
            format!("{:.1}%", peer.loss_rate * 100.0),
            packets,
            traffic_bytes,
            endpoint
        );
    }

    session.shutdown();
    Ok(())
}

fn select_probe_network<'a>(
    snapshot: &'a NodeSnapshot,
    target: &str,
) -> Result<&'a NodeNetworkSnapshot> {
    if let Some(peer) = snapshot.peers.iter().find(|peer| {
        peer.peer_id == target
            || peer.peer_id.starts_with(target)
            || peer.virtual_ipv6.to_string() == target
            || peer.virtual_ipv4.is_some_and(|ip| ip.to_string() == target)
    }) {
        return snapshot
            .networks
            .iter()
            .find(|network| network.name == peer.network_name)
            .with_context(|| format!("匹配到 Peer，但其网络 {} 当前未运行", peer.network_name));
    }

    snapshot
        .networks
        .iter()
        .find(|network| {
            matches!(
                network.status,
                NodeNetworkStatus::Online
                    | NodeNetworkStatus::Degraded
                    | NodeNetworkStatus::Connecting
            )
        })
        .or_else(|| snapshot.networks.first())
        .context("当前没有可探测的网络")
}

/// Probe a peer through the node runtime instead of shelling out to system ping.
pub async fn node_ping(target: &str, count: u32) -> Result<()> {
    let target = target.trim();
    if target.is_empty() {
        anyhow::bail!("探测目标不能为空");
    }

    let session = cli_node_session().await?;
    let snapshot = session.state().snapshot().await;
    let network = select_probe_network(&snapshot, target)?;
    let network_name = network.name.clone();
    let attempts = count.max(1);
    let mut succeeded = 0_u32;
    let context = NodeCommandContext::local_owner_for_snapshot(&snapshot, "cli_ping");

    println!("正在通过节点运行时探测: {target} (网络: {network_name})");
    println!("─────────────────────────────────────");

    for attempt in 1..=attempts {
        let result = session
            .commands()
            .execute(
                context.clone(),
                NodeCommandRequest::new(
                    u64::from(attempt),
                    NodeCommand::ProbePeer(NodeProbePeerCommand {
                        network_name: network_name.clone(),
                        target: target.to_string(),
                        timeout_ms: 3_000,
                    }),
                ),
            )
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;

        match result.outcome {
            NodeCommandOutcome::Probe(probe) => {
                if probe.timed_out {
                    println!("第 {attempt} 次: 超时");
                } else {
                    succeeded = succeeded.saturating_add(1);
                    println!(
                        "第 {attempt} 次: 成功 · {} · {} · RTT {} · endpoint {}",
                        probe.peer_id,
                        if probe.p2p_active {
                            "P2P直连"
                        } else {
                            "QUIC中继"
                        },
                        probe
                            .rtt_us
                            .map(format_rtt)
                            .unwrap_or_else(|| "-".to_string()),
                        probe
                            .endpoint
                            .map(|addr| addr.to_string())
                            .unwrap_or_else(|| "-".to_string())
                    );
                }
            }
            NodeCommandOutcome::Rejected(problem) => anyhow::bail!(problem.message),
            other => anyhow::bail!("Peer 探测返回了意外结果: {other:?}"),
        }

        if attempt < attempts {
            sleep(Duration::from_secs(1)).await;
        }
    }

    session.shutdown();
    if succeeded == 0 {
        anyhow::bail!("全部 {attempts} 次节点运行时探测均失败");
    }
    println!();
    println!("探测完成: {succeeded}/{attempts} 次成功");
    Ok(())
}

/// Print canonical runtime counters for every active network.
pub async fn node_stats() -> Result<()> {
    let session = cli_node_session().await?;
    let snapshot = session.state().snapshot().await;

    println!("网络统计信息 (Node Runtime Statistics)");
    println!("─────────────────────────────────────");

    if snapshot.networks.is_empty() {
        println!();
        println!("当前没有活跃网络，暂无运行时流量统计。");
        session.shutdown();
        return Ok(());
    }

    for network in &snapshot.networks {
        println!();
        println!("🌐 {}", network.name);
        println!(
            "   状态:       {}",
            node_network_status_label(network.status)
        );
        println!("   运行时间:   {}", format_duration(network.uptime_secs));
        println!(
            "   TUN:        {} 包收 / {} 包发 · {} 字节收 / {} 字节发",
            network.traffic.tun_rx_packets,
            network.traffic.tun_tx_packets,
            network.traffic.tun_rx_bytes,
            network.traffic.tun_tx_bytes
        );
        println!(
            "   P2P:        {} 包收 / {} 包发 · {} 字节收 / {} 字节发",
            network.traffic.p2p_rx_packets,
            network.traffic.p2p_tx_packets,
            network.traffic.p2p_rx_bytes,
            network.traffic.p2p_tx_bytes
        );
        println!("   错误计数:   {}", network.traffic.error_count);
    }

    session.shutdown();
    Ok(())
}

pub async fn status(json: bool) -> Result<()> {
    let response = ipc::request(IpcRequest::Status).await?;

    let IpcResponse::Status(snapshot) = response else {
        match response {
            IpcResponse::Error { message } => anyhow::bail!(message),
            _ => anyhow::bail!("Unexpected IPC response"),
        }
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
        return Ok(());
    }

    if snapshot.networks.len() > 1 {
        println!(
            "多网络并发运行状态 (共 {} 个网络活跃)",
            snapshot.networks.len()
        );
        println!("══════════════════════════════════════════════════════════════════════════════");
        for net in &snapshot.networks {
            println!("🌐 虚拟网络:        {}", net.network_name);
            println!("   TUN 接口:        {}", net.tun_name);
            println!("   虚拟 IPv6:       {}", net.assigned_ip);
            if let Some(v4) = net.assigned_ipv4 {
                println!("   虚拟 IPv4:       {}", v4);
            }
            println!("   P2P 监听:        {}", net.p2p_listen_addr);
            println!("   运行时间:        {}", format_duration(net.uptime_secs));
            println!("   在线对等节点:    {}", net.peers.len());
            let healthy = net.peers.iter().filter(|p| p.p2p_healthy).count();
            println!("   P2P 直连健康:    {}/{}", healthy, net.peers.len());
            println!(
                "   TUN 流量统计:    {} 收 / {} 发 数据包 ({} 字节)",
                net.global.tun_rx_packets,
                net.global.tun_tx_packets,
                net.global.tun_rx_bytes + net.global.tun_tx_bytes
            );
            println!(
                "   P2P 流量统计:    {} 收 / {} 发 数据包 ({} 字节)",
                net.global.p2p_rx_packets,
                net.global.p2p_tx_packets,
                net.global.p2p_rx_bytes + net.global.p2p_tx_bytes
            );
            print_dataplane_status(&net.dataplane, "   ");
            println!(
                "──────────────────────────────────────────────────────────────────────────────"
            );
        }
        return Ok(());
    }

    println!("客户端运行状态 (Client Status)");
    println!("─────────────────────────────────────");
    println!();
    if let Some(ref net_name) = snapshot.network_name {
        println!("虚拟网络:        {}", net_name);
    }
    if let Some(ref tun) = snapshot.tun_name {
        println!("网卡接口:        {}", tun);
    }
    println!("虚拟 IP:         {}", snapshot.assigned_ip);
    println!("P2P 监听地址:    {}", snapshot.p2p_listen_addr);
    println!("在线运行时长:    {}", format_duration(snapshot.uptime_secs));
    println!("对等节点数量:    {}", snapshot.peers.len());
    let healthy_peers = snapshot
        .peers
        .iter()
        .filter(|peer| peer.p2p_healthy)
        .count();
    println!(
        "P2P 直连健康度:  {}/{}",
        healthy_peers,
        snapshot.peers.len()
    );
    println!();
    println!("流量统计:");
    println!(
        "  TUN 收/发包数:   {} / {} 包",
        snapshot.global.tun_rx_packets, snapshot.global.tun_tx_packets
    );
    println!(
        "  P2P 收/发包数:   {} / {} 包",
        snapshot.global.p2p_rx_packets, snapshot.global.p2p_tx_packets
    );
    println!(
        "  P2P 流量:        {} 接收 / {} 发送",
        format_bandwidth(snapshot.global.p2p_rx_bytes),
        format_bandwidth(snapshot.global.p2p_tx_bytes)
    );
    println!();
    println!("异常统计:");
    println!(
        "  TUN 读/写错误:   {} / {}",
        snapshot.global.tun_read_errors, snapshot.global.tun_write_errors
    );
    println!(
        "  P2P 发/收错误:   {} / {}",
        snapshot.global.p2p_send_errors, snapshot.global.p2p_recv_errors
    );
    if let Some(ref dataplane) = snapshot.dataplane {
        println!();
        print_dataplane_status(dataplane, "  ");
    }
    Ok(())
}

fn print_dataplane_status(dataplane: &ipc::DataplaneMetricsSnapshot, prefix: &str) {
    let udp = dataplane.udp;
    let recv_pps = if udp.recv_syscalls == 0 {
        0.0
    } else {
        udp.recv_datagrams as f64 / udp.recv_syscalls as f64
    };
    let send_pps = if udp.send_syscalls == 0 {
        0.0
    } else {
        udp.send_datagrams as f64 / udp.send_syscalls as f64
    };
    let pool = dataplane.buffer_pool;
    let acquisitions = pool.hits + pool.allocations;
    let pool_hit_rate = if acquisitions == 0 {
        0.0
    } else {
        pool.hits as f64 / acquisitions as f64 * 100.0
    };
    let crypto = dataplane.crypto;
    let queue = dataplane.inbound_queue;
    println!("{prefix}数据面统计:");
    println!(
        "{prefix}  UDP 收:        {} 包 / {} syscall ({recv_pps:.2} 包/次), 最大批 {}",
        udp.recv_datagrams, udp.recv_syscalls, udp.max_recv_batch
    );
    println!(
        "{prefix}  UDP 发:        {} 包 / {} syscall ({send_pps:.2} 包/次), 最大批 {}, fallback {}",
        udp.send_datagrams, udp.send_syscalls, udp.max_send_batch, udp.fallback_packets
    );
    println!(
        "{prefix}  RX 缓冲池:     {pool_hit_rate:.1}% 命中, 分配 {}, 回收 {}, 满池丢弃 {}",
        pool.allocations, pool.returns, pool.full_returns
    );
    println!(
        "{prefix}  入站队列:      {}/{} 当前/上限, 峰值 {}, 满丢弃 {}, 等待 {}",
        queue.depth, queue.capacity, queue.max_depth, queue.dropped_full, queue.consumer_waits
    );
    println!(
        "{prefix}  Crypto worker: {} 线程, 并行 {} 批/{} 包, 串行 {}, 过载回退 {}",
        crypto.worker_threads,
        crypto.parallel_jobs,
        crypto.parallel_packets,
        crypto.serial_jobs,
        crypto.overloaded_jobs
    );
    let lock = dataplane.secure_lock;
    println!(
        "{prefix}  会话锁:       {} 个 peer, 获取 {}, 竞争 {}, 等待均值/峰值 {}/{} ns",
        lock.peers,
        lock.acquisitions,
        lock.contended_acquisitions,
        lock.wait_ns_avg,
        lock.wait_ns_max
    );
    println!(
        "{prefix}  持锁时间:     均值/峰值 {}/{} ns, 总计 {} ns",
        lock.hold_ns_avg, lock.hold_ns_max, lock.hold_ns_total
    );
    let operations = lock.operations;
    println!(
        "{prefix}  分类获取/竞争: 发 {}/{}, 收 {}/{}, 控 {}/{}, 生命周期 {}/{}, 诊断 {}/{}",
        operations.outbound.acquisitions,
        operations.outbound.contended_acquisitions,
        operations.inbound.acquisitions,
        operations.inbound.contended_acquisitions,
        operations.control.acquisitions,
        operations.control.contended_acquisitions,
        operations.lifecycle.acquisitions,
        operations.lifecycle.contended_acquisitions,
        operations.diagnostics.acquisitions,
        operations.diagnostics.contended_acquisitions
    );
}

pub async fn peers() -> Result<()> {
    let response = ipc::request(IpcRequest::Peers).await?;

    let IpcResponse::Peers(peers) = response else {
        match response {
            IpcResponse::Error { message } => anyhow::bail!(message),
            _ => anyhow::bail!("Unexpected IPC response"),
        }
    };

    println!("已连接对等节点 (Connected Peers)");
    println!("─────────────────────────────────────");
    println!();

    if peers.is_empty() {
        println!("当前无已连接的对等节点。");
        return Ok(());
    }

    let has_networks = peers.iter().any(|p| p.network_name.is_some());
    if has_networks {
        println!(
            "{:<12}  {:<18}  {:<26}  {:<8}  {:<8}  {:<8}  {:<8}  {:<10}  {:<12}  公网物理端点",
            "所属网络",
            "虚拟 IP",
            "客户端标识 (Client ID)",
            "链路模式",
            "往返时延",
            "丢包率",
            "探测成功",
            "当前带宽",
            "收/发包"
        );
        println!("{}", "─".repeat(150));

        for peer in peers {
            let net = peer.network_name.as_deref().unwrap_or("-");
            let client_id = abbreviate(&peer.client_id, 26);
            let path = if peer.p2p_active && peer.p2p_healthy {
                "P2P直连"
            } else {
                "QUIC中继"
            };
            let rtt = peer
                .rtt_us
                .map(format_rtt)
                .unwrap_or_else(|| "-".to_string());
            let loss = format!("{:.1}%", peer.loss_rate * 100.0);
            let probe = if peer.health_window_probes == 0 {
                "-".to_string()
            } else {
                format!("{:.1}%", peer.probe_success_rate * 100.0)
            };
            let bandwidth = format_bandwidth(peer.bandwidth_bps);
            let packets = format!("{}/{}", peer.rx_packets, peer.tx_packets);
            let endpoint = peer
                .endpoints
                .first()
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "-".to_string());

            println!(
                "{:<12}  {:<18}  {:<26}  {:<8}  {:<8}  {:<8}  {:<8}  {:<10}  {:<12}  {}",
                net,
                peer.virtual_ip,
                client_id,
                path,
                rtt,
                loss,
                probe,
                bandwidth,
                packets,
                endpoint
            );
        }
        return Ok(());
    }

    println!(
        "{:<18}  {:<30}  {:<8}  {:<8}  {:<8}  {:<8}  {:<10}  {:<12}  公网物理端点",
        "虚拟 IP",
        "客户端标识 (Client ID)",
        "链路模式",
        "往返时延",
        "丢包率",
        "探测成功",
        "当前带宽",
        "收/发包"
    );
    println!("{}", "─".repeat(140));

    for peer in peers {
        let client_id = abbreviate(&peer.client_id, 30);
        let path = if peer.p2p_active && peer.p2p_healthy {
            "P2P直连"
        } else {
            "QUIC中继"
        };
        let rtt = peer
            .rtt_us
            .map(format_rtt)
            .unwrap_or_else(|| "-".to_string());
        let loss = format!("{:.1}%", peer.loss_rate * 100.0);
        let probe = if peer.health_window_probes == 0 {
            "-".to_string()
        } else {
            format!("{:.1}%", peer.probe_success_rate * 100.0)
        };
        let bandwidth = format_bandwidth(peer.bandwidth_bps);
        let packets = format!("{}/{}", peer.rx_packets, peer.tx_packets);
        let endpoint = peer
            .endpoints
            .first()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|| "-".to_string());

        println!(
            "{:<18}  {:<30}  {:<8}  {:<8}  {:<8}  {:<8}  {:<10}  {:<12}  {}",
            peer.virtual_ip, client_id, path, rtt, loss, probe, bandwidth, packets, endpoint
        );
    }

    Ok(())
}

pub async fn ping(target: &str, count: u32) -> Result<()> {
    println!("正在测试节点连通性: {}", target);
    println!("─────────────────────────────────────");
    println!();

    // 支持解析 IPv4、IPv6，或通过本地 IPC 自动匹配在线对等节点
    let target_ip = match target.parse::<std::net::IpAddr>() {
        Ok(ip) => ip,
        Err(_) => {
            // 尝试通过本地控制接口 IPC 查找节点
            if let Ok(crate::ipc::IpcResponse::Peers(peers)) =
                crate::ipc::request(crate::ipc::IpcRequest::Peers).await
            {
                let matched = peers.into_iter().find(|p| {
                    p.client_id == target
                        || p.client_id.starts_with(target)
                        || p.virtual_ip.to_string() == target
                });
                if let Some(peer) = matched {
                    println!("✓ 已匹配对等节点: {}", peer.client_id);
                    println!("  虚拟 IPv6: {}", peer.virtual_ip);
                    println!();
                    std::net::IpAddr::V6(peer.virtual_ip)
                } else {
                    anyhow::bail!(
                        "无法解析目标地址: {} (既非有效 IP，也未匹配到在线节点)",
                        target
                    );
                }
            } else {
                anyhow::bail!(
                    "无效的 IP 地址: {} (且本地未连接到运行中的 fuckipv6 进程)",
                    target
                );
            }
        }
    };

    let (program, args) = platform_ping_command(target_ip, count);

    println!("正在调用系统 {} 命令...", program);
    println!();

    let output = tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
        .with_context(|| format!("执行 {} 命令失败", program))?;

    if output.status.success() {
        print!("{}", String::from_utf8_lossy(&output.stdout));
    } else {
        print!("{}", String::from_utf8_lossy(&output.stderr));
        anyhow::bail!("网络探测失败 (Ping failed)");
    }

    Ok(())
}

fn platform_ping_command(target_ip: std::net::IpAddr, count: u32) -> (&'static str, Vec<String>) {
    let count_str = count.to_string();
    let ip_str = target_ip.to_string();

    #[cfg(target_os = "windows")]
    {
        let flag = match target_ip {
            std::net::IpAddr::V4(_) => "-4",
            std::net::IpAddr::V6(_) => "-6",
        };
        (
            "ping",
            vec![flag.to_string(), "-n".to_string(), count_str, ip_str],
        )
    }

    #[cfg(not(target_os = "windows"))]
    {
        match target_ip {
            std::net::IpAddr::V4(_) => ("ping", vec!["-c".to_string(), count_str, ip_str]),
            std::net::IpAddr::V6(_) => {
                if std::path::Path::new("/bin/ping6").exists()
                    || std::path::Path::new("/usr/bin/ping6").exists()
                {
                    ("ping6", vec!["-c".to_string(), count_str, ip_str])
                } else {
                    (
                        "ping",
                        vec!["-6".to_string(), "-c".to_string(), count_str, ip_str],
                    )
                }
            }
        }
    }
}

pub async fn stats() -> Result<()> {
    println!("网络统计信息 (Network Statistics)");
    println!("─────────────────────────────────────");
    println!();

    let tun_name = "fuckipv6";

    println!("TUN 设备接口: {}", tun_name);

    print_platform_stats(tun_name).await?;

    println!();
    println!("如需查看实时 P2P 连接与传输统计，请运行 'fuckipv6 status'");

    Ok(())
}

async fn print_platform_stats(tun_name: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        print_linux_stats(tun_name).await?;
    }

    #[cfg(target_os = "macos")]
    {
        print_macos_stats(tun_name).await?;
    }

    #[cfg(target_os = "windows")]
    {
        let _ = tun_name;
        print_windows_stats().await?;
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = tun_name;
        println!("当前平台未实现 TUN 设备统计信息采集。");
    }

    Ok(())
}

#[cfg(target_os = "linux")]
async fn print_linux_stats(tun_name: &str) -> Result<()> {
    let stats_path = format!("/sys/class/net/{}/statistics", tun_name);

    if std::path::Path::new(&stats_path).exists() {
        println!();
        println!("下行接收 (RX - Received):");
        if let Ok(bytes) = tokio::fs::read_to_string(format!("{}/rx_bytes", stats_path)).await {
            let bytes: u64 = bytes.trim().parse().unwrap_or(0);
            println!(
                "  字节流量: {} ({:.2} MB)",
                bytes,
                bytes as f64 / 1_048_576.0
            );
        }
        if let Ok(packets) = tokio::fs::read_to_string(format!("{}/rx_packets", stats_path)).await {
            println!("  数据包数: {}", packets.trim());
        }

        println!();
        println!("上行发送 (TX - Transmitted):");
        if let Ok(bytes) = tokio::fs::read_to_string(format!("{}/tx_bytes", stats_path)).await {
            let bytes: u64 = bytes.trim().parse().unwrap_or(0);
            println!(
                "  字节流量: {} ({:.2} MB)",
                bytes,
                bytes as f64 / 1_048_576.0
            );
        }
        if let Ok(packets) = tokio::fs::read_to_string(format!("{}/tx_packets", stats_path)).await {
            println!("  数据包数: {}", packets.trim());
        }
    } else {
        println!("未找到 TUN 设备，客户端是否正在运行？");
    }

    Ok(())
}

#[cfg(target_os = "macos")]
async fn print_macos_stats(tun_name: &str) -> Result<()> {
    let output = tokio::process::Command::new("netstat")
        .args(["-ibn"])
        .output()
        .await
        .context("Failed to execute netstat -ibn")?;

    if !output.status.success() {
        print!("{}", String::from_utf8_lossy(&output.stderr));
        anyhow::bail!("Failed to read macOS interface statistics");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let Some(stats) = parse_macos_netstat_stats(&stdout, tun_name) else {
        println!("未找到 TUN 设备，客户端是否正在运行？");
        println!("在 macOS 上即使 tun.name 为 fuckipv6，实际网卡通常为 utunN。");
        return Ok(());
    };

    print_interface_stats(stats);
    Ok(())
}

#[cfg(target_os = "windows")]
async fn print_windows_stats() -> Result<()> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    let status = unsafe { GetIfTable2(&mut table) };
    if status != 0 || table.is_null() {
        anyhow::bail!("读取 Windows 网卡统计失败 (错误码: {status})");
    }
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let found = rows.iter().find_map(|row| {
        let alias_len = row.Alias.iter().position(|&unit| unit == 0).unwrap_or(row.Alias.len());
        let alias = String::from_utf16_lossy(&row.Alias[..alias_len]);
        if !alias.eq_ignore_ascii_case("fuckipv6") {
            return None;
        }
        Some(InterfaceStats {
            rx_packets: row.InUcastPkts + row.InNUcastPkts,
            rx_bytes: row.InOctets,
            tx_packets: row.OutUcastPkts + row.OutNUcastPkts,
            tx_bytes: row.OutOctets,
        })
    });
    unsafe {
        FreeMibTable(table as *const _);
    }
    match found {
        Some(stats) => {
            print_interface_stats(stats);
            Ok(())
        }
        None => {
            println!("未找到 TUN 设备，客户端是否正在运行？");
            Ok(())
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[derive(Debug, PartialEq, Eq)]
struct InterfaceStats {
    rx_packets: u64,
    rx_bytes: u64,
    tx_packets: u64,
    tx_bytes: u64,
}

#[cfg(target_os = "macos")]
fn parse_macos_netstat_stats(output: &str, tun_name: &str) -> Option<InterfaceStats> {
    output
        .lines()
        .filter_map(parse_macos_netstat_line)
        .find(|(name, _)| *name == tun_name || name.starts_with("utun"))
        .map(|(_, stats)| stats)
}

#[cfg(target_os = "macos")]
fn parse_macos_netstat_line(line: &str) -> Option<(&str, InterfaceStats)> {
    let columns: Vec<_> = line.split_whitespace().collect();
    if columns.len() < 9 || columns[0] == "Name" {
        return None;
    }

    let numeric_tail: Vec<u64> = columns
        .iter()
        .skip(3)
        .filter_map(|column| column.parse().ok())
        .collect();

    if numeric_tail.len() < 7 {
        return None;
    }

    let offset = numeric_tail.len() - 7;
    let rx_packets = numeric_tail[offset];
    let rx_bytes = numeric_tail[offset + 2];
    let tx_packets = numeric_tail[offset + 3];
    let tx_bytes = numeric_tail[offset + 5];

    Some((
        columns[0],
        InterfaceStats {
            rx_packets,
            rx_bytes,
            tx_packets,
            tx_bytes,
        },
    ))
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn print_interface_stats(stats: InterfaceStats) {
    println!();
    println!("下行接收 (RX - Received):");
    println!(
        "  流量字节: {} ({:.2} MB)",
        stats.rx_bytes,
        stats.rx_bytes as f64 / 1_048_576.0
    );
    println!("  数据包数: {}", stats.rx_packets);

    println!();
    println!("上行发送 (TX - Transmitted):");
    println!(
        "  流量字节: {} ({:.2} MB)",
        stats.tx_bytes,
        stats.tx_bytes as f64 / 1_048_576.0
    );
    println!("  数据包数: {}", stats.tx_packets);
}

pub async fn route(interface: &str, show_all: bool) -> Result<()> {
    println!("IPv6 路由表 (IPv6 Routes)");
    println!("─────────────────────────────────────");
    println!();

    print_platform_routes(interface, show_all).await
}

async fn print_platform_routes(interface: &str, show_all: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        print_linux_routes(interface, show_all).await?;
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (interface, show_all);
        print_windows_routes().await?;
    }

    #[cfg(target_os = "macos")]
    {
        print_macos_routes(interface, show_all).await?;
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (interface, show_all);
        anyhow::bail!("当前平台尚未实现路由表查看功能");
    }

    Ok(())
}

pub async fn logs(file: Option<&str>, service: &str, lines: usize) -> Result<()> {
    println!("系统运行日志 (Runtime Logs)");
    println!("─────────────────────────────────────");
    println!();

    if service.eq_ignore_ascii_case("memory") || service.eq_ignore_ascii_case("errors") {
        print_memory_logs(lines).await;
        return Ok(());
    }

    if let Some(file) = file {
        print_file_logs(file, lines).await?;
        return Ok(());
    }

    print_platform_logs(service, lines).await
}

#[cfg(target_os = "linux")]
async fn print_linux_routes(interface: &str, show_all: bool) -> Result<()> {
    let output = tokio::process::Command::new("ip")
        .args(["-6", "route", "show"])
        .output()
        .await
        .context("执行 ip -6 route show 失败")?;

    if !output.status.success() {
        print!("{}", String::from_utf8_lossy(&output.stderr));
        anyhow::bail!("读取 IPv6 路由表失败");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let routes = parse_linux_ip_routes(&stdout);
    let routes: Vec<_> = routes
        .into_iter()
        .filter(|route| show_all || route.uses_interface(interface))
        .collect();

    print_linux_route_rows(routes, interface, show_all);
    Ok(())
}

#[cfg(target_os = "linux")]
fn print_linux_route_rows(routes: Vec<RouteEntry>, interface: &str, show_all: bool) {
    if routes.is_empty() {
        if show_all {
            println!("未找到任何 IPv6 路由规则。");
        } else {
            println!("未找到接口 '{}' 的 IPv6 路由规则。", interface);
            println!("使用 --all 参数显示系统完整 IPv6 路由表。");
        }
        return;
    }

    println!(
        "{:<24}  {:<18}  {:<8}  原始规则 (Raw)",
        "目标网段 (Destination)", "下一跳网关 (Gateway)", "优先级 (Metric)"
    );
    println!("{}", "─".repeat(96));
    for route in routes {
        let gateway = route.via.as_deref().unwrap_or("-");
        let metric = route
            .metric
            .map(|metric| metric.to_string())
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{:<24}  {:<18}  {:<8}  {}",
            route.destination, gateway, metric, route.raw
        );
    }
}

#[cfg(target_os = "windows")]
async fn print_windows_routes() -> Result<()> {
    let output = tokio::process::Command::new("netsh")
        .args(["interface", "ipv6", "show", "route"])
        .output()
        .await
        .context("Failed to execute netsh interface ipv6 show route")?;

    if !output.status.success() {
        print!("{}", String::from_utf8_lossy(&output.stderr));
        anyhow::bail!("Failed to read IPv6 routes");
    }

    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

#[cfg(target_os = "macos")]
async fn print_macos_routes(interface: &str, show_all: bool) -> Result<()> {
    let output = tokio::process::Command::new("netstat")
        .args(["-rn", "-f", "inet6"])
        .output()
        .await
        .context("Failed to execute netstat -rn -f inet6")?;

    if !output.status.success() {
        print!("{}", String::from_utf8_lossy(&output.stderr));
        anyhow::bail!("Failed to read IPv6 routes");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let routes: Vec<&str> = stdout
        .lines()
        .filter(|line| show_all || line.contains(interface) || line.contains("utun"))
        .collect();

    if routes.is_empty() {
        if show_all {
            println!("未找到任何 IPv6 路由规则。");
        } else {
            println!("未找到接口 '{}' 的 IPv6 路由规则。", interface);
            println!("使用 --all 参数显示系统完整 IPv6 路由表。");
        }
        return Ok(());
    }

    for route in routes {
        println!("{}", route);
    }

    Ok(())
}

async fn print_memory_logs(lines: usize) {
    let lines = ipc::request(IpcRequest::Logs { lines })
        .await
        .ok()
        .and_then(|response| match response {
            IpcResponse::Logs(lines) => Some(lines),
            _ => None,
        })
        .unwrap_or_else(|| recent_error_log_lines(lines));

    for line in lines {
        println!("{}", line);
    }
}

async fn print_file_logs(file: &str, lines: usize) -> Result<()> {
    let output = tokio::process::Command::new("tail")
        .args(["-n", &lines.to_string(), file])
        .output()
        .await
        .with_context(|| format!("Failed to read log file {}", file))?;

    if !output.status.success() {
        print!("{}", String::from_utf8_lossy(&output.stderr));
        anyhow::bail!("Failed to read log file");
    }

    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

async fn print_platform_logs(service: &str, lines: usize) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        print_journal_logs(service, lines).await?;
    }

    #[cfg(target_os = "windows")]
    {
        print_windows_event_logs(service, lines).await?;
    }

    #[cfg(target_os = "macos")]
    {
        print_macos_logs(service, lines).await?;
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        anyhow::bail!("Log inspection is not implemented for this platform; use --file");
    }

    Ok(())
}

#[cfg(target_os = "linux")]
async fn print_journal_logs(service: &str, lines: usize) -> Result<()> {
    let service_name = normalize_service_name(service);
    let output = tokio::process::Command::new("journalctl")
        .args(["-u", &service_name, "-n", &lines.to_string(), "--no-pager"])
        .output()
        .await
        .context("Failed to execute journalctl")?;

    if !output.status.success() {
        print!("{}", String::from_utf8_lossy(&output.stderr));
        anyhow::bail!("Failed to read systemd logs for {}", service_name);
    }

    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

#[cfg(target_os = "windows")]
async fn print_windows_event_logs(service: &str, lines: usize) -> Result<()> {
    use windows_sys::Win32::UI::Shell::FOLDERID_ProgramData;
    let log_dir = crate::service::windows_service_storage::known_folder(&FOLDERID_ProgramData)?
        .join("fuckipv6")
        .join("log");
    let mut printed = false;
    for name in ["node.log", "node.err.log"] {
        let path = log_dir.join(name);
        match tokio::fs::read_to_string(&path).await {
            Ok(content) => {
                println!("==> {} <==", path.display());
                let all: Vec<&str> = content.lines().collect();
                let start = all.len().saturating_sub(lines);
                for line in &all[start..] {
                    println!("{line}");
                }
                printed = true;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                eprintln!("读取 {} 失败: {error}", path.display());
            }
        }
    }
    if !printed {
        println!(
            "未找到 {} 服务的日志文件（{}）",
            service,
            log_dir.display()
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn print_macos_logs(service: &str, lines: usize) -> Result<()> {
    let predicate = if service.eq_ignore_ascii_case("coordinator") {
        "process == \"fuckipv6-coordinator\""
    } else {
        "process == \"fuckipv6\""
    };
    let output = tokio::process::Command::new("log")
        .args([
            "show",
            "--style",
            "compact",
            "--last",
            "1h",
            "--predicate",
            predicate,
        ])
        .output()
        .await
        .context("Failed to execute macOS log show")?;

    if !output.status.success() {
        print!("{}", String::from_utf8_lossy(&output.stderr));
        anyhow::bail!("Failed to read macOS unified logs");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let selected = tail_text_lines(&stdout, lines);
    for line in selected {
        println!("{}", line);
    }

    Ok(())
}

pub fn version() {
    println!("fuckipv6 v{}", env!("CARGO_PKG_VERSION"));
    println!();
    println!("IPv6 虚拟专网 - 点对点分布式 Mesh 重叠网");
    println!();
    println!("构建信息 (Build Info):");
    println!("  版本:      {}", env!("CARGO_PKG_VERSION"));
    println!("  维护团队:  {}", env!("CARGO_PKG_AUTHORS"));
    println!("  开发阶段:  第 1 阶段 (MVP)");
    println!();
    println!("支持特性 (Features):");
    println!("  - WebSocket 双向信令");
    println!("  - 全自动 IPv4 / IPv6 虚拟专网地址分配");
    println!("  - 跨平台 TUN 虚拟网卡 (Linux/macOS/Windows)");
    println!("  - UDP P2P 高性能穿透直连");
    println!("  - Ed25519 节点签名与身份鉴权");
    println!("  - UDP 打洞探测与对称 NAT 智能穿透");
    println!("  - QUIC 高性能加密中继与降级回退");
    println!("  - 运行期 IPC 实时遥测通信");
    println!("  - 赛博深空实时图形化 WebUI 控制中心");
    println!("  - 原生智能分流规则 (绕过大陆/全局代理)");
    println!();
}

pub async fn quic_info() -> Result<()> {
    let certificate = quic::generate_node_certificate()?;
    let _server_config = quic::build_server_config(&certificate)?;
    let _client_config = quic::build_client_config(certificate.public_key_pin)?;
    let self_test = quic::run_loopback_self_test(&certificate).await?;
    let zero_rtt = quic::run_zero_rtt_reconnect_self_test(&certificate).await?;

    println!("QUIC 协议与传输层自检:");
    println!(
        "  应用层协议 (ALPN): {}",
        String::from_utf8_lossy(fuckipv6_common::FUCKIPV6_QUIC_ALPN)
    );
    println!("  节点证书: 自签名 (Self-signed ECDSA)");
    println!(
        "  公钥指纹 (Pin): {}",
        hex_encode(&certificate.public_key_pin)
    );
    println!("  环回测试地址: {}", self_test.server_addr);
    println!(
        "  双向帧回显测试: {} 字节通过",
        self_test.echoed.payload.len()
    );
    println!(
        "  0-RTT 快速重连: {}",
        if zero_rtt.accepted {
            "已支持并握手成功 (Accepted)"
        } else {
            "未启用或被拒绝 (Rejected)"
        }
    );
    Ok(())
}

pub async fn register_check(
    coordinator_url: &str,
    key_path: &str,
    p2p_port: u16,
    timeout_secs: u64,
) -> Result<()> {
    let identity = Identity::load_or_generate(key_path).context("无法加载客户端身份")?;
    let client_id = identity.client_id().to_string();
    let connect_url =
        crate::coordinator_bootstrap::coordinator_connect_url(coordinator_url).await;
    let signaling = tokio::time::timeout(
        Duration::from_secs(timeout_secs.max(1)),
        SignalingClient::connect(&connect_url, identity, p2p_port, NatType::Unknown),
    )
    .await
    .context("注册检查超时")?
    .context("注册检查无法连接协调服务器")?;

    let assigned_ip = signaling
        .assigned_ip()
        .await
        .ok_or_else(|| anyhow::anyhow!("注册检查未获得虚拟 IP"))?;
    let relay_endpoint = signaling.relay_endpoint().await;

    println!("注册检查成功 (Register check OK)");
    println!("  客户端 ID / Client ID: {}", client_id);
    println!("  虚拟 IP / Virtual IP: {}", assigned_ip);
    match relay_endpoint {
        Some(endpoint) => {
            println!("  QUIC 中继 / QUIC relay: {}", endpoint.addr);
            println!(
                "  QUIC 中继公钥指纹 / QUIC relay pin: {}",
                hex_encode(&endpoint.public_key_pin)
            );
        }
        None => println!("  QUIC 中继 (QUIC relay): 不可用 (unavailable)"),
    }

    signaling.close().await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    Ok(())
}

pub fn init_config(output: &str) -> Result<()> {
    // 生成示例配置文件
    let config = ClientConfig {
        client_id: None,
        coordinator_url: "ws://localhost:6666".to_string(),
        private_key_path: "client_key.pem".into(),
        network: fuckipv6_common::NetworkConfig {
            virtual_network: Some("fd00::/64".to_string()),
            preferred_ip: None,
            mode: Default::default(),
            preferred_ipv4: None,
            preferred_ipv6: None,
        },
        tun: Default::default(),
        p2p: Default::default(),
        log: Default::default(),
        acl: Default::default(),
        routing: Default::default(),
        exit_node: Default::default(),
    };

    config.save_to_file(output)?;
    println!("配置文件已成功生成: {}", output);

    Ok(())
}

pub fn encrypt_config(input: &str, output: &str) -> Result<()> {
    let passphrase = config_passphrase_from_env()?;
    encrypt_config_file(input, output, &passphrase)?;
    println!("加密配置文件已写入: {}", output);
    Ok(())
}

pub fn decrypt_config(input: &str, output: Option<&str>) -> Result<()> {
    let passphrase = config_passphrase_from_env()?;
    let plaintext = decrypt_config_file(input, &passphrase)?;

    if let Some(output) = output {
        std::fs::write(output, plaintext)?;
        println!("解密配置文件已写入: {}", output);
    } else {
        print!("{}", String::from_utf8(plaintext)?);
    }

    Ok(())
}

fn config_passphrase_from_env() -> Result<String> {
    std::env::var("FUCKIPV6_CONFIG_PASSPHRASE")
        .map_err(|_| anyhow::anyhow!("配置加密需要设置环境变量 FUCKIPV6_CONFIG_PASSPHRASE"))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn abbreviate(value: &str, max_len: usize) -> String {
    if value.len() <= max_len {
        return value.to_string();
    }

    if max_len <= 1 {
        return value.chars().take(max_len).collect();
    }

    if max_len <= 3 {
        return value.chars().take(max_len).collect();
    }

    format!("{}...", value.chars().take(max_len - 3).collect::<String>())
}

fn format_duration(total_secs: u64) -> String {
    let days = total_secs / 86400;
    let hours = (total_secs % 86400) / 3600;
    let minutes = (total_secs % 3600) / 60;
    let seconds = total_secs % 60;

    if days > 0 {
        format!("{}天{}小时{}分", days, hours, minutes)
    } else if hours > 0 {
        format!("{}小时{}分{}秒", hours, minutes, seconds)
    } else if minutes > 0 {
        format!("{}分{}秒", minutes, seconds)
    } else {
        format!("{}秒", seconds)
    }
}

fn format_rtt(rtt_us: u64) -> String {
    if rtt_us >= 1000 {
        format!("{:.1}ms", rtt_us as f64 / 1000.0)
    } else {
        format!("{}us", rtt_us)
    }
}

fn format_bandwidth(bps: u64) -> String {
    const KIBIT: f64 = 1024.0;
    const MIBIT: f64 = 1024.0 * 1024.0;

    if bps >= 1024 * 1024 {
        format!("{:.1}Mb/s", bps as f64 / MIBIT)
    } else if bps >= 1024 {
        format!("{:.1}Kb/s", bps as f64 / KIBIT)
    } else if bps > 0 {
        format!("{}b/s", bps)
    } else {
        "-".to_string()
    }
}

#[cfg(target_os = "macos")]
fn tail_text_lines(text: &str, lines: usize) -> Vec<&str> {
    if lines == 0 {
        return Vec::new();
    }

    let mut selected: Vec<_> = text.lines().rev().take(lines).collect();
    selected.reverse();
    selected
}

#[cfg(target_os = "linux")]
fn normalize_service_name(service: &str) -> String {
    match service {
        "client" | "fuckipv6" => "fuckipv6-client.service".to_string(),
        "coordinator" | "fuckipv6-coordinator" => "fuckipv6-coordinator.service".to_string(),
        other if other.ends_with(".service") => other.to_string(),
        other => format!("{}.service", other),
    }
}
