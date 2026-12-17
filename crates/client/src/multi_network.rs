use anyhow::Result;
use fuckipv6_common::domain::NodeId;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::cli::commands::{self, RuntimeOptions};
use crate::config_manager::ConfigManager;
use crate::file_share::FileOwnerService;
use crate::ipc::{self, MultiNetworkRegistry};
use crate::node::runtime_metadata;
use crate::node::{
    NetworkRuntimeManager, NodeCommandBus, NodeEventBus, NodeEventKind, NodeLifecycle,
    NodeLifecycleSnapshot, NodeNetworkSnapshot, NodeNetworkStatus, NodePeerSnapshot,
    NodeRuntimeHandler, NodeRuntimePlan, NodeStateRefresher, NodeStateStore, NodeTrafficSnapshot,
};
use crate::owner_security::audit::OwnerSecurityAudit;
use crate::symmetric::EmbeddedServiceManager;

impl Drop for MultiNetworkSupervisor {
    fn drop(&mut self) {
        for task in &self.state_refresh_tasks {
            task.abort();
        }
    }
}

/// 根据网络名称与用户配置生成唯一的 TUN 虚拟网卡接口名称
/// Linux IFNAMSIZ 限制为 16 字节（包含空终止符 \0），最大有效长度为 15 字符。
pub fn derive_tun_name(network_name: Option<&str>, configured_name: &str) -> String {
    // 若用户显式配置了非默认的网卡名称，则优先使用用户自定义名称
    if !configured_name.is_empty() && configured_name != "fuckipv6" {
        return sanitize_interface_name(configured_name);
    }

    match network_name {
        Some(name) if !name.is_empty() && name != "default" => {
            let mut sanitized = String::new();
            for c in name.chars() {
                if c.is_ascii_alphanumeric() {
                    sanitized.push(c.to_ascii_lowercase());
                } else if c == '-' || c == '_' || c == '.' {
                    sanitized.push('-');
                }
            }
            let trimmed = sanitized.trim_matches('-');
            if trimmed.is_empty() {
                "fuckipv6".to_string()
            } else {
                // "fk-" 占用 3 字符，最多保留 12 字符，确保总长 <= 15
                let suffix: String = trimmed.chars().take(12).collect();
                format!("fk-{suffix}")
            }
        }
        _ => "fuckipv6".to_string(),
    }
}

/// 净化网卡名称，确保不包含非法字符且长度不超过 15
pub fn sanitize_interface_name(name: &str) -> String {
    let mut sanitized = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            sanitized.push(c);
        }
    }
    let truncated: String = sanitized.chars().take(15).collect();
    if truncated.is_empty() {
        "fuckipv6".to_string()
    } else {
        truncated
    }
}

/// 多网络并发管理器
pub struct MultiNetworkSupervisor {
    registry: MultiNetworkRegistry,
    lifecycle: NodeLifecycle,
    state: NodeStateStore,
    events: NodeEventBus,
    commands: NodeCommandBus,
    services: EmbeddedServiceManager,
    runtimes: NetworkRuntimeManager,
    file_owner: FileOwnerService,
    state_refresher: NodeStateRefresher,
    state_refresh_tasks: Vec<tokio::task::JoinHandle<()>>,
    shutdown_complete: AtomicBool,
    embedded: bool,
}

impl MultiNetworkSupervisor {
    pub fn new(options: RuntimeOptions) -> Result<Self> {
        Self::new_with_config_manager(options, ConfigManager::new()?)
    }

    pub(crate) fn new_with_config_manager(
        options: RuntimeOptions,
        configs: ConfigManager,
    ) -> Result<Self> {
        Self::new_with_platform(options, configs, None)
    }

    pub(crate) fn new_embedded(
        options: RuntimeOptions,
        configs: ConfigManager,
        embedded: crate::embedded::EmbeddedContext,
    ) -> Result<Self> {
        Self::new_with_platform(options, configs, Some(embedded))
    }

    fn new_with_platform(
        options: RuntimeOptions,
        configs: ConfigManager,
        embedded: Option<crate::embedded::EmbeddedContext>,
    ) -> Result<Self> {
        // UI policy belongs to the foreground entrypoint. The detached node may
        // run alongside the desktop client and must never
        // reinterpret its headless transport flag as a request for WebUI.
        let ui_mode = options.ui_mode;
        let events = NodeEventBus::default();
        let registry = MultiNetworkRegistry::new();
        let node_identity = configs.load_node_identity()?;
        let identity = runtime_metadata::identity_snapshot(
            &node_identity,
            configs.node_display_name()?,
            configs.node_avatar()?,
            Some(configs.node_identity_created_at_unix_ms()?),
        );
        let state =
            NodeStateStore::with_events_identity_and_ui(events.clone(), Some(identity), ui_mode);
        let owner = NodeId::from_public_key(&node_identity.public_key_bytes());
        let file_owner = FileOwnerService::new(configs.config_dir(), owner.clone(), state.clone())?;
        let owner_audit = Arc::new(OwnerSecurityAudit::new(configs.config_dir(), owner)?);
        let services = EmbeddedServiceManager::spawn_with_config(8, configs.clone());
        let lifecycle = NodeLifecycle::new();
        let runtimes = NetworkRuntimeManager::spawn_with_platform(
            configs.clone(),
            options.clone(),
            state.clone(),
            events.clone(),
            lifecycle.clone(),
            registry.clone(),
            services.clone(),
            file_owner.network_runtime(),
            Some(owner_audit.clone()),
            embedded.clone(),
        );
        let mut handler = NodeRuntimeHandler::with_runtime(
            state.clone(),
            registry.clone(),
            services.clone(),
            runtimes.clone(),
            configs,
        );
        if embedded.is_some() {
            handler = handler.with_embedded_file_owner(file_owner.clone());
        }
        let state_refresher = handler.state_refresher();
        let state_refresh_tasks = state_refresher.spawn_periodic_tasks();
        let commands = NodeCommandBus::spawn_with_state_and_durable_audit(
            Arc::new(handler),
            events.clone(),
            32,
            state.clone(),
            owner_audit,
        );
        Ok(Self {
            registry,
            lifecycle,
            state,
            events,
            commands,
            services,
            runtimes,
            file_owner,
            state_refresher,
            state_refresh_tasks,
            shutdown_complete: AtomicBool::new(false),
            embedded: embedded.is_some(),
        })
    }

    pub fn registry(&self) -> &MultiNetworkRegistry {
        &self.registry
    }

    /// Shared node lifecycle consumed by every UI and control surface.
    pub fn lifecycle(&self) -> &NodeLifecycle {
        &self.lifecycle
    }

    /// Canonical state store shared by all node UI adapters.
    pub fn state(&self) -> &NodeStateStore {
        &self.state
    }

    /// Shared event bus for state, network and command lifecycle notifications.
    pub fn event_bus(&self) -> NodeEventBus {
        self.events.clone()
    }

    /// Shared command entrypoint for CLI, IPC, WebUI and desktop adapters.
    pub fn commands(&self) -> NodeCommandBus {
        self.commands.clone()
    }

    pub(crate) async fn notify_network_path_changed(&self) -> Result<(), crate::node::NodeProblem> {
        self.runtimes
            .network_path_changed()
            .await
            .map_err(crate::embedded::storage_problem)
    }

    pub(crate) async fn join_embedded_tasks(&self) -> Result<()> {
        self.runtimes.join_actor().await?;
        self.services.join_actor().await?;
        Ok(())
    }

    pub(crate) async fn retry_embedded_cleanup(&self) -> Result<()> {
        if self.shutdown_complete.load(Ordering::Acquire) {
            return Ok(());
        }
        let summary = self.runtimes.cleanup_residuals(Vec::new(), true).await?;
        anyhow::ensure!(summary.is_success(), "{}", summary.message());
        Ok(())
    }

    /// Owner-only File capability coordinator.
    pub(crate) fn file_owner(&self) -> FileOwnerService {
        self.file_owner.clone()
    }

    /// Embedded signaling/relay services owned by this node runtime.
    pub fn services(&self) -> EmbeddedServiceManager {
        self.services.clone()
    }

    /// Stop the complete data plane and every service owned by this supervisor.
    /// The standalone node process uses this after its IPC listener exits; the
    /// long-running CLI supervisor reaches the same actor through `run_plan`.
    pub(crate) async fn shutdown(&self) -> Result<()> {
        if self.shutdown_complete.load(Ordering::Acquire) {
            return Ok(());
        }
        for task in &self.state_refresh_tasks {
            task.abort();
        }
        self.mark_network_status(None, NodeNetworkStatus::Stopping)
            .await;
        let lifecycle = self.lifecycle.begin_stop().await;
        self.sync_lifecycle(lifecycle).await;

        self.file_owner.shutdown().await;
        let result = self.runtimes.shutdown().await.and_then(|summary| {
            if summary.is_success() || !self.embedded {
                Ok(summary)
            } else {
                Err(crate::node::RuntimeControlError::Unavailable(
                    summary.message(),
                ))
            }
        });
        // `NetworkRuntimeManager::shutdown` closes the shared service actor. A
        // second shutdown is tolerant and still releases services if the actor
        // failed before its command was dispatched.
        if result.is_ok() {
            let _ = self.services.shutdown().await;
        }

        let lifecycle = if result.is_ok() {
            self.lifecycle.stopped().await
        } else {
            self.lifecycle.failed().await
        };
        self.sync_lifecycle(lifecycle).await;
        if result.is_ok() {
            self.shutdown_complete.store(true, Ordering::Release);
        }
        result
            .map(|_| ())
            .map_err(|error| anyhow::anyhow!("关闭节点数据面失败: {error}"))
    }

    async fn sync_lifecycle(&self, lifecycle: NodeLifecycleSnapshot) {
        self.state.set_lifecycle(lifecycle).await;
    }

    async fn mark_network_status(&self, network_name: Option<&str>, status: NodeNetworkStatus) {
        let snapshot = self
            .state
            .update(|snapshot| {
                for network in &mut snapshot.networks {
                    if network_name.is_none_or(|name| network.name == name) {
                        network.status = status;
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

    pub(crate) async fn refresh_runtime_state(&self) {
        refresh_runtime_state(&self.state, &self.registry, &self.file_owner).await;
    }

    pub(crate) async fn refresh_state_projections(&self) {
        self.state_refresher.refresh_once().await;
    }

    /// Start the node control plane and its selected network sessions.
    ///
    /// An empty plan is valid: the node and its UI remain available so a
    /// network can be created or joined from either interface.
    pub async fn run_plan(&self, plan: NodeRuntimePlan) -> Result<()> {
        let configured_networks = plan.len();
        if tokio::time::timeout(
            std::time::Duration::from_secs(3),
            self.refresh_state_projections(),
        )
        .await
        .is_err()
        {
            tracing::warn!("节点状态投影初始化超时，现有状态仍可读取");
        }

        self.state
            .update(|snapshot| {
                snapshot.permissions = runtime_metadata::trusted_control_plane_permissions();
                snapshot.configuration.networks.clear();
            })
            .await;

        let lifecycle = self
            .lifecycle
            .begin_start(configured_networks, Vec::new())
            .await;
        self.sync_lifecycle(lifecycle).await;
        tracing::info!(
            "正在启动节点运行时，已选择 {} 个网络...",
            configured_networks
        );

        let (stop_tx, mut stop_rx) = mpsc::unbounded_channel::<Option<String>>();
        self.registry.set_stop_sender(stop_tx);

        // All adapters use the same command bus and runtime registry.
        let _ipc_task =
            ipc::spawn_multi_server_with_commands(self.registry.clone(), self.commands.clone());

        println!("══════════════════════════════════════════════════════════════════════════════");
        println!("🚀 正在初始化节点网络管理器 (共 {configured_networks} 个网络)");
        println!("══════════════════════════════════════════════════════════════════════════════");

        let summary = match self.runtimes.start_plan(plan).await {
            Ok(summary) => summary,
            Err(error) => {
                let lifecycle = self.lifecycle.failed().await;
                self.sync_lifecycle(lifecycle).await;
                let _ = self.runtimes.shutdown().await;
                anyhow::bail!("节点网络运行时启动失败: {error}");
            }
        };

        if configured_networks > 0
            && summary.started.is_empty()
            && summary.already_running.is_empty()
        {
            let lifecycle = self.lifecycle.failed().await;
            self.sync_lifecycle(lifecycle).await;
            let _ = self.runtimes.shutdown().await;
            anyhow::bail!(
                "{}",
                summary.message("所有已选择网络均初始化失败，节点运行时未进入在线状态")
            );
        }

        let active_networks = summary.started.len() + summary.already_running.len();
        let failed_networks = summary
            .failed
            .iter()
            .map(|failure| failure.network_name.clone())
            .collect();
        let lifecycle = self
            .lifecycle
            .running(active_networks, failed_networks)
            .await;
        self.sync_lifecycle(lifecycle).await;
        self.refresh_runtime_state().await;

        if !summary.failed.is_empty() {
            tracing::warn!("{}", summary.message("节点网络部分启动失败"));
        }

        println!("══════════════════════════════════════════════════════════════════════════════");
        if active_networks == 0 {
            println!("✨ 节点控制面已上线，当前尚未加入网络");
            println!("  - 可通过 WebUI 创建或加入网络");
            println!("  - 停止节点: 按 Ctrl+C");
        } else {
            println!("✨ 节点控制面与 {active_networks} 个网络已上线运行！");
            println!("  - 查看状态: fuckipv6 status");
            println!("  - 查看节点: fuckipv6 peers");
            println!("  - 停止网络: fuckipv6 down [名称] 或按 Ctrl+C");
        }
        println!("══════════════════════════════════════════════════════════════════════════════");

        // Ctrl+C/SIGTERM and the legacy IPC shutdown command end the node.
        // Stopping all networks through the typed command deliberately leaves
        // the node control plane available for create/join operations.
        let shutdown_sig = commands::shutdown_signal();
        tokio::pin!(shutdown_sig);
        let mut state_refresh = tokio::time::interval(std::time::Duration::from_secs(1));
        state_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        state_refresh.tick().await;

        loop {
            tokio::select! {
                _ = state_refresh.tick() => {
                    self.refresh_runtime_state().await;
                }
                _ = &mut shutdown_sig => {
                    println!("\n🛑 收到中断信号，正在优雅关闭节点网络...");
                    break;
                }
                Some(stop_target) = stop_rx.recv() => {
                    match stop_target {
                        Some(name) => {
                            println!("🛑 收到 IPC 指令: 停止网络 [{name}]");
                            self.mark_network_status(Some(&name), NodeNetworkStatus::Stopping)
                                .await;
                            if let Err(error) = self.runtimes.stop(vec![name], false).await {
                                tracing::warn!("停止网络失败: {error}");
                            }
                            self.refresh_runtime_state().await;
                        }
                        None => {
                            println!("🛑 收到 IPC 指令: 停止节点");
                            break;
                        }
                    }
                }
            }
        }

        self.mark_network_status(None, NodeNetworkStatus::Stopping)
            .await;
        let lifecycle = self.lifecycle.begin_stop().await;
        self.sync_lifecycle(lifecycle).await;

        self.file_owner.shutdown().await;
        if let Err(error) = self.runtimes.shutdown().await {
            tracing::warn!("关闭网络运行时失败: {error}");
        }
        // `shutdown` closes the shared service actor. Tolerate an actor that
        // has already closed so node shutdown still completes deterministically.
        let _ = self.services.shutdown().await;

        let lifecycle = self.lifecycle.stopped().await;
        self.sync_lifecycle(lifecycle).await;
        println!("👋 节点网络运行时已安全退出");
        Ok(())
    }
}

pub(crate) async fn refresh_runtime_state(
    state: &NodeStateStore,
    registry: &MultiNetworkRegistry,
    file_owner: &FileOwnerService,
) {
    if let Err(error) = file_owner.refresh().await {
        tracing::warn!(code = error.code(), "刷新 File 能力状态失败");
    }
    let runtime = ipc::multi_status_snapshot(registry).await;
    let logs = runtime_metadata::recent_log_entries();
    state
        .update_if_changed(|snapshot| {
            for network in &runtime.networks {
                if let Some(existing) = snapshot
                    .networks
                    .iter_mut()
                    .find(|existing| existing.name == network.network_name)
                {
                    update_network_from_runtime(existing, network);
                }
            }

            // An empty runtime means all peers are gone, including those from
            // networks that stopped since the previous refresh.
            snapshot.peers = runtime.peers.iter().map(node_peer_snapshot).collect();
            snapshot.connections = runtime
                .networks
                .iter()
                .flat_map(|network| {
                    network.connections.iter().cloned().map(|traffic| {
                        crate::node::NodeTrafficConnection {
                            network_name: network.network_name.clone(),
                            traffic,
                        }
                    })
                })
                .collect();
            snapshot.logs = logs;
        })
        .await;
}

/// Refresh telemetry from a live session without owning lifecycle transitions.
/// Status changes are published by the supervisor/network task so a runtime
/// snapshot racing with shutdown cannot resurrect `Stopping` as `Online`.
fn update_network_from_runtime(
    existing: &mut NodeNetworkSnapshot,
    network: &ipc::NetworkSessionSnapshot,
) {
    existing.tun_name = network.tun_name.clone();
    existing.assigned_ipv6 = Some(network.assigned_ip);
    existing.assigned_ipv4 = network.assigned_ipv4;
    existing.p2p_listen_addr = Some(network.p2p_listen_addr);
    existing.uptime_secs = network.uptime_secs;
    existing.peer_count = network.peers.len();
    existing.traffic = node_traffic_snapshot(&network.global);
    existing.relay_provider_node_id = network.relay_provider_node_id.clone();
}

fn node_traffic_snapshot(global: &ipc::GlobalStatsSnapshot) -> NodeTrafficSnapshot {
    NodeTrafficSnapshot {
        tun_rx_packets: global.tun_rx_packets,
        tun_rx_bytes: global.tun_rx_bytes,
        tun_tx_packets: global.tun_tx_packets,
        tun_tx_bytes: global.tun_tx_bytes,
        p2p_rx_packets: global.p2p_rx_packets,
        p2p_rx_bytes: global.p2p_rx_bytes,
        p2p_tx_packets: global.p2p_tx_packets,
        p2p_tx_bytes: global.p2p_tx_bytes,
        error_count: global.tun_read_errors
            + global.tun_write_errors
            + global.p2p_send_errors
            + global.p2p_recv_errors,
    }
}

fn node_peer_snapshot(peer: &ipc::PeerSnapshot) -> NodePeerSnapshot {
    NodePeerSnapshot {
        peer_id: peer.client_id.clone(),
        // Filled from the cached member roster by NodeSnapshot::annotate_member_names.
        display_name: None,
        network_name: peer
            .network_name
            .clone()
            .unwrap_or_else(|| "default".to_string()),
        virtual_ipv6: peer.virtual_ip,
        virtual_ipv4: peer.virtual_ipv4,
        endpoints: peer.endpoints.clone(),
        online: true,
        p2p_active: peer.p2p_active,
        p2p_healthy: peer.p2p_healthy,
        rtt_us: peer.rtt_us,
        loss_rate: peer.loss_rate,
        loss_probe_count: Some(peer.health_window_probes).filter(|count| *count > 0),
        rtt_variation_us: peer.rtt_variation_us,
        last_tx_path: peer.last_tx_path,
        traffic: NodeTrafficSnapshot {
            p2p_rx_packets: peer.rx_packets,
            p2p_rx_bytes: peer.rx_bytes,
            p2p_tx_packets: peer.tx_packets,
            p2p_tx_bytes: peer.tx_bytes,
            ..NodeTrafficSnapshot::default()
        },
    }
}
