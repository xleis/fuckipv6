use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{watch, Mutex};

use fuckipv6_common::domain::{
    validate_exit_contribution_policy, CapabilityKind, ExitContributionMode,
    ExitContributionObligation, ExitContributionScope, IdempotencyKey, InvitationCreateRequest,
    InvitationPreview, InvitationRedeemRequest, InvitationRedemption, InvitationState,
    JoinApplicantProfile, JoinRequest, JoinRequestGrantPreview, JoinRequestId, JoinTermsAck,
    MemberLifecycleAction, MemberLifecycleChangeRequest, MemberRemovalPreviewRequest,
    MembershipRole, MembershipTerms, NetworkDiscoveryRecord, NetworkId, NetworkJoinPreview,
    NetworkMembership, NetworkProfileWarning, NetworkProfileWarningCode, NetworkRecord, NodeId,
    OperationId, TrafficRoutingWorkflowState, JOIN_REQUEST_DEFAULT_EXPIRY_MS,
};
use fuckipv6_common::{Identity, JoinRequestBatchReviewItem, NetworkTicket};

use super::runtime_control::{
    local_exit_unsupported_error, network_setup_problem_code, runtime_control_problem,
    RestartSummary,
};
use super::state::{
    effective_membership_state, NodeNetworkProfileSnapshot, NodeSignedNetworkProfileSnapshot,
};
use super::{NetworkRuntimeManager, RuntimeControlError, StartSummary};
use super::{
    NodeCommandContext, NodeCommandFuture, NodeCommandHandler, NodeCommandOutcome,
    NodeCommandRequest, NodeCommandResult, NodeNetworkJoinPreview, NodeNetworkStatus,
    NodePeerProbeSnapshot, NodeProblem, NodeProblemCode, NodeStateStore, NodeValidationIssue,
};
use crate::config_manager::{ConfigManager, NetworkProfileError};
use crate::config_transaction::{ConfigurationTransactionError, ConfigurationValidationCode};
use crate::discovery_index::{
    DiscoveryIndexError, DiscoveryIndexManager, NodeDiscoveryIndexErrorCategory,
    NodeDiscoveryIndexSnapshot,
};
use crate::file_share::FileOwnerService;
use crate::ipc::MultiNetworkRegistry;
use crate::network_setup::NetworkSetupStage;
use crate::node::command::{
    NodeChangeMemberLifecycleBatchCommand, NodeChangeMemberLifecycleCommand,
    NodeJoinRequestListResult, NodeJoinRequestReviewAck, NodeJoinRequestReviewOutcome,
    NodeMemberRemovalPreviewCommand, NodeNetworkProfileCommand, NodeResubmitJoinRequestCommand,
    NodeSubmitJoinRequestCommand,
};
use crate::policy_transaction::{
    PolicyCurrent, PolicySnapshot, PolicyTransactionError, PolicyTransactionStore,
};
use crate::symmetric::EmbeddedServiceError;
use crate::symmetric::EmbeddedServiceManager;
use crate::traffic_policy_runtime::{
    build_traffic_routing_page_model, fallback_traffic_policy, validate_supported_runtime_matchers,
    validation_context_from_snapshot, ProductionTrafficPolicyRuntimeAdapter,
    OBSERVATION_UNAVAILABLE_REASON,
};
use crate::traffic_policy_transaction::{
    TrafficPolicyAuthorization, TrafficPolicyTransactionError, TrafficPolicyTransactionStore,
};

const EMBEDDED_SERVICE_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
struct NodeCommandAuditContext {
    actor: String,
    source: String,
    operation_id: Option<OperationId>,
}

/// Owns the producers that project persisted and observed data into the
/// shared node state. Snapshot commands only read that state.
#[derive(Clone)]
pub(crate) struct NodeStateRefresher {
    state: NodeStateStore,
    registry: MultiNetworkRegistry,
    services: EmbeddedServiceManager,
    runtime: Option<NetworkRuntimeManager>,
    configs: Option<ConfigManager>,
    policy_store: Option<PolicyTransactionStore>,
    traffic_policy_store: Option<TrafficPolicyTransactionStore>,
    discovery: Option<DiscoveryIndexManager>,
    policy_gate: Arc<Mutex<()>>,
    traffic_policy_gate: Arc<Mutex<()>>,
    traffic_policy_recovered: Arc<AtomicBool>,
    embedded_file_owner: Option<FileOwnerService>,
    embedded: bool,
}

impl NodeStateRefresher {
    pub(crate) async fn refresh_once(&self) {
        tokio::join!(
            self.refresh_embedded_runtime(),
            self.refresh_policy(),
            self.refresh_discovery(),
            self.refresh_profiles(),
            self.refresh_memberships(),
            self.refresh_local_exit_intent(),
            self.refresh_services(),
            self.refresh_interfaces(),
            self.refresh_traffic_policy(),
        );
    }

    pub(crate) fn spawn_periodic_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut tasks = Vec::new();

        let refresher = self.clone();
        tasks.push(spawn_refresh_task(move || {
            let refresher = refresher.clone();
            async move { refresher.refresh_policy().await }
        }));
        let refresher = self.clone();
        tasks.push(spawn_refresh_task(move || {
            let refresher = refresher.clone();
            async move { refresher.refresh_discovery().await }
        }));
        let refresher = self.clone();
        tasks.push(spawn_refresh_task(move || {
            let refresher = refresher.clone();
            async move { refresher.refresh_profiles().await }
        }));
        let refresher = self.clone();
        tasks.push(spawn_refresh_task(move || {
            let refresher = refresher.clone();
            async move { refresher.refresh_memberships().await }
        }));
        let refresher = self.clone();
        tasks.push(spawn_refresh_task(move || {
            let refresher = refresher.clone();
            async move { refresher.refresh_local_exit_intent().await }
        }));
        let refresher = self.clone();
        tasks.push(spawn_refresh_task(move || {
            let refresher = refresher.clone();
            async move { refresher.refresh_services().await }
        }));
        let refresher = self.clone();
        tasks.push(spawn_refresh_task(move || {
            let refresher = refresher.clone();
            async move { refresher.refresh_interfaces().await }
        }));
        let refresher = self.clone();
        tasks.push(spawn_refresh_task(move || {
            let refresher = refresher.clone();
            async move { refresher.refresh_traffic_policy().await }
        }));
        if self.embedded {
            let refresher = self.clone();
            tasks.push(spawn_refresh_task(move || {
                let refresher = refresher.clone();
                async move { refresher.refresh_embedded_runtime().await }
            }));
        }

        tasks
    }

    async fn refresh_policy(&self) {
        let Some(policy_store) = self.policy_store.as_ref() else {
            return;
        };
        let _guard = self.policy_gate.lock().await;
        if let Err(error) = refresh_policy_state(&self.state, policy_store).await {
            tracing::warn!(%error, "刷新策略状态失败，保留上一份快照");
        }
    }

    async fn refresh_discovery(&self) {
        if let Some(discovery) = self.discovery.as_ref() {
            self.state
                .replace_discovery_index(discovery.snapshot())
                .await;
        }
    }

    async fn refresh_profiles(&self) {
        if let Some(configs) = self.configs.as_ref() {
            refresh_network_profiles(&self.state, configs).await;
        }
    }

    async fn refresh_memberships(&self) {
        if let Some(configs) = self.configs.as_ref() {
            let result = refresh_network_memberships(&self.state, configs).await;
            self.state
                .record_source_read(
                    super::state::NodeReadSource::Memberships,
                    result.as_ref().map(|_| ()).map_err(String::as_str),
                )
                .await;
        }
    }

    async fn refresh_local_exit_intent(&self) {
        if let Some(configs) = self.configs.as_ref() {
            refresh_local_exit_owner_intent(&self.state, configs).await;
        }
    }

    async fn refresh_services(&self) {
        refresh_embedded_services(&self.state, &self.services).await;
    }

    async fn refresh_interfaces(&self) {
        use super::state::NodeReadSource::Runtime;

        let live_tun_names = match self.runtime.as_ref() {
            Some(runtime) => match runtime.live_tun_names().await {
                Ok(names) => Some(names),
                Err(error) => {
                    self.state
                        .record_source_read(Runtime, Err(&error.to_string()))
                        .await;
                    return;
                }
            },
            None => None,
        };
        let capture = if self.embedded {
            super::network_interfaces::InterfaceCapture::default()
        } else {
            super::network_interfaces::collect_interfaces(
                live_tun_names.clone().unwrap_or_default(),
            )
            .await
        };
        if let Some(problem) = capture.problems.first() {
            self.state
                .record_source_read(Runtime, Err(&problem.message))
                .await;
            return;
        }
        self.state
            .refresh_interface_capture(capture, live_tun_names.as_ref())
            .await;
        self.state.record_source_read(Runtime, Ok(())).await;
    }

    async fn refresh_traffic_policy(&self) {
        let (Some(store), Some(runtime)) =
            (self.traffic_policy_store.as_ref(), self.runtime.as_ref())
        else {
            return;
        };
        let Ok(_guard) = self.traffic_policy_gate.try_lock() else {
            return;
        };
        if let Err(error) = refresh_traffic_policy_state(
            &self.state,
            store,
            runtime,
            &self.traffic_policy_recovered,
            self.embedded,
        )
        .await
        {
            if !matches!(&error, TrafficPolicyTransactionError::RuntimeFailed { stage, .. } if stage == "startup_sync")
            {
                tracing::warn!(%error, "刷新流量设置失败");
            }
        }
    }

    async fn refresh_embedded_runtime(&self) {
        if let Some(file_owner) = self.embedded_file_owner.as_ref() {
            crate::multi_network::refresh_runtime_state(&self.state, &self.registry, file_owner)
                .await;
        }
    }
}

fn spawn_refresh_task<F, Fut>(mut refresh: F) -> tokio::task::JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            refresh().await;
        }
    })
}

/// Production handler for operations backed by the live node runtime.
///
/// Every UI adapter submits the same commands through this handler. Commands
/// whose runtime backend is not wired yet are rejected with a stable error
/// instead of reporting a false success.
pub struct NodeRuntimeHandler {
    state: NodeStateStore,
    registry: MultiNetworkRegistry,
    services: EmbeddedServiceManager,
    runtime: Option<NetworkRuntimeManager>,
    configs: Option<ConfigManager>,
    policy_store: Option<PolicyTransactionStore>,
    traffic_policy_store: Option<TrafficPolicyTransactionStore>,
    discovery: Option<DiscoveryIndexManager>,
    join_gate: Arc<Mutex<()>>,
    policy_gate: Arc<Mutex<()>>,
    traffic_policy_gate: Arc<Mutex<()>>,
    traffic_policy_recovered: Arc<AtomicBool>,
    embedded_file_owner: Option<FileOwnerService>,
}

impl NodeRuntimeHandler {
    pub fn new(state: NodeStateStore, registry: MultiNetworkRegistry) -> Self {
        Self::with_services(state, registry, EmbeddedServiceManager::spawn(8))
    }

    fn with_services(
        state: NodeStateStore,
        registry: MultiNetworkRegistry,
        services: EmbeddedServiceManager,
    ) -> Self {
        Self {
            state,
            registry,
            services,
            runtime: None,
            configs: None,
            policy_store: None,
            traffic_policy_store: None,
            discovery: None,
            join_gate: Arc::new(Mutex::new(())),
            policy_gate: Arc::new(Mutex::new(())),
            traffic_policy_gate: Arc::new(Mutex::new(())),
            traffic_policy_recovered: Arc::new(AtomicBool::new(false)),
            embedded_file_owner: None,
        }
    }

    pub(crate) fn with_runtime(
        state: NodeStateStore,
        registry: MultiNetworkRegistry,
        services: EmbeddedServiceManager,
        runtime: NetworkRuntimeManager,
        configs: ConfigManager,
    ) -> Self {
        let discovery = DiscoveryIndexManager::production(&configs);
        let policy_store = PolicyTransactionStore::new(configs.config_dir().to_path_buf());
        let traffic_policy_store =
            TrafficPolicyTransactionStore::new(configs.config_dir().to_path_buf());
        Self {
            state,
            registry,
            services,
            runtime: Some(runtime),
            configs: Some(configs),
            policy_store: Some(policy_store),
            traffic_policy_store: Some(traffic_policy_store),
            discovery: Some(discovery),
            join_gate: Arc::new(Mutex::new(())),
            policy_gate: Arc::new(Mutex::new(())),
            traffic_policy_gate: Arc::new(Mutex::new(())),
            traffic_policy_recovered: Arc::new(AtomicBool::new(false)),
            embedded_file_owner: None,
        }
    }

    pub(crate) fn with_embedded_file_owner(mut self, file_owner: FileOwnerService) -> Self {
        self.embedded_file_owner = Some(file_owner);
        self
    }

    pub(crate) fn state_refresher(&self) -> NodeStateRefresher {
        NodeStateRefresher {
            state: self.state.clone(),
            registry: self.registry.clone(),
            services: self.services.clone(),
            runtime: self.runtime.clone(),
            configs: self.configs.clone(),
            policy_store: self.policy_store.clone(),
            traffic_policy_store: self.traffic_policy_store.clone(),
            discovery: self.discovery.clone(),
            policy_gate: self.policy_gate.clone(),
            traffic_policy_gate: self.traffic_policy_gate.clone(),
            traffic_policy_recovered: self.traffic_policy_recovered.clone(),
            embedded_file_owner: self.embedded_file_owner.clone(),
            embedded: self.embedded_file_owner.is_some(),
        }
    }

    fn execute(
        &self,
        context: Option<NodeCommandAuditContext>,
        request: NodeCommandRequest,
        cancel: Option<watch::Receiver<bool>>,
    ) -> NodeCommandFuture {
        let state = self.state.clone();
        let registry = self.registry.clone();
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        let configs = self.configs.clone();
        let policy_store = self.policy_store.clone();
        let traffic_policy_store = self.traffic_policy_store.clone();
        let discovery = self.discovery.clone();
        let join_gate = self.join_gate.clone();
        let policy_gate = self.policy_gate.clone();
        let traffic_policy_gate = self.traffic_policy_gate.clone();
        let traffic_policy_recovered = self.traffic_policy_recovered.clone();
        let embedded_file_owner = self.embedded_file_owner.clone();
        let embedded = embedded_file_owner.is_some();

        Box::pin(async move {
            let request_id = request.request_id;
            if let Err(problem) = request.validate() {
                return NodeCommandResult::rejected(request_id, problem);
            }

            if embedded
                && matches!(
                    request.command,
                    super::NodeCommand::GetDiagnostics
                        | super::NodeCommand::ApplyTrafficPolicy(_)
                        | super::NodeCommand::RollbackTrafficPolicy(_)
                )
            {
                return NodeCommandResult::rejected(
                    request_id,
                    NodeProblem::new(
                        NodeProblemCode::Unsupported,
                        "Host diagnostics and host traffic-policy installation require an embedded platform adapter",
                    ),
                );
            }

            match request.command {
                super::NodeCommand::GetSnapshot => {
                    NodeCommandResult::snapshot(request_id, state.snapshot().await)
                }
                super::NodeCommand::GetUiManifest => {
                    NodeCommandResult::ui_manifest(request_id, super::node_ui_manifest())
                }
                super::NodeCommand::SetNodeDisplayName(command) => match configs {
                    Some(configs) => {
                        set_node_display_name(&state, &configs, request_id, command).await
                    }
                    None => unavailable(request_id, "修改节点显示名需要节点配置管理器"),
                },
                super::NodeCommand::RotateNodeIdentity(command) => match configs {
                    Some(configs) => {
                        rotate_node_identity(&state, &configs, request_id, command).await
                    }
                    None => unavailable(request_id, "轮换节点身份需要节点配置管理器"),
                },
                super::NodeCommand::GetConfiguration => match configs {
                    Some(configs) => configuration_document(&configs, request_id).await,
                    None => unavailable(request_id, "读取配置需要节点配置管理器"),
                },
                super::NodeCommand::PreviewConfiguration(command) => match configs {
                    Some(configs) => {
                        preview_configuration(
                            &configs,
                            request_id,
                            command.expected_revision,
                            command.networks,
                        )
                        .await
                    }
                    None => unavailable(request_id, "配置预览需要节点配置管理器"),
                },
                super::NodeCommand::ApplyConfiguration(command) => match (configs, context) {
                    (Some(configs), Some(context)) => {
                        apply_configuration(
                            &configs,
                            request_id,
                            command.expected_revision,
                            command.networks,
                            context.actor,
                            context.source,
                        )
                        .await
                    }
                    (None, _) => unavailable(request_id, "配置应用需要节点配置管理器"),
                    (_, None) => unavailable(request_id, "配置应用缺少受信任的认证上下文"),
                },
                super::NodeCommand::RollbackConfiguration(command) => match (configs, context) {
                    (Some(configs), Some(context)) => {
                        rollback_configuration(
                            &configs,
                            request_id,
                            command.expected_revision,
                            command.target_revision,
                            context.actor,
                            context.source,
                        )
                        .await
                    }
                    (None, _) => unavailable(request_id, "配置回滚需要节点配置管理器"),
                    (_, None) => unavailable(request_id, "配置回滚缺少受信任的认证上下文"),
                },
                super::NodeCommand::GetConfigurationHistory => match configs {
                    Some(configs) => configuration_history(&configs, request_id).await,
                    None => unavailable(request_id, "读取配置历史需要节点配置管理器"),
                },
                super::NodeCommand::GetPolicy => get_policy(&state, request_id).await,
                super::NodeCommand::PreviewPolicy(command) => match policy_store {
                    Some(policy_store) => {
                        preview_policy(&state, &policy_store, request_id, command).await
                    }
                    None => unavailable(request_id, "策略预览需要节点配置管理器"),
                },
                super::NodeCommand::PreviewPolicyRollback(command) => match policy_store {
                    Some(policy_store) => {
                        preview_policy_rollback(&state, &policy_store, request_id, command).await
                    }
                    None => unavailable(request_id, "策略回滚预览需要节点配置管理器"),
                },
                super::NodeCommand::ApplyPolicy(command) => match (policy_store, context) {
                    (Some(policy_store), Some(context)) => {
                        apply_policy(
                            &state,
                            &policy_store,
                            &policy_gate,
                            request_id,
                            command,
                            context.actor,
                            context.source,
                        )
                        .await
                    }
                    (None, _) => unavailable(request_id, "策略应用需要节点配置管理器"),
                    (_, None) => unavailable(request_id, "策略应用缺少受信任的认证上下文"),
                },
                super::NodeCommand::RollbackPolicy(command) => match (policy_store, context) {
                    (Some(policy_store), Some(context)) => {
                        rollback_policy(
                            &state,
                            &policy_store,
                            &policy_gate,
                            request_id,
                            command,
                            context.actor,
                            context.source,
                        )
                        .await
                    }
                    (None, _) => unavailable(request_id, "策略回滚需要节点配置管理器"),
                    (_, None) => unavailable(request_id, "策略回滚缺少受信任的认证上下文"),
                },
                super::NodeCommand::GetPolicyHistory => match policy_store {
                    Some(policy_store) => policy_history(&state, &policy_store, request_id).await,
                    None => unavailable(request_id, "读取策略历史需要节点配置管理器"),
                },
                super::NodeCommand::GetTrafficPolicy => match (traffic_policy_store, runtime) {
                    (Some(store), Some(runtime)) => {
                        get_traffic_policy(
                            &state,
                            &store,
                            &runtime,
                            &traffic_policy_gate,
                            &traffic_policy_recovered,
                            embedded,
                            request_id,
                        )
                        .await
                    }
                    _ => unavailable(
                        request_id,
                        "读取流量策略需要已接入的生产节点运行时与配置管理器",
                    ),
                },
                super::NodeCommand::PreviewTrafficPolicy(command) => {
                    match (traffic_policy_store, runtime) {
                        (Some(store), Some(runtime)) => {
                            preview_traffic_policy(
                                &state,
                                &store,
                                &runtime,
                                &traffic_policy_gate,
                                &traffic_policy_recovered,
                                embedded,
                                request_id,
                                command,
                            )
                            .await
                        }
                        _ => unavailable(
                            request_id,
                            "流量策略预览需要已接入的生产节点运行时与配置管理器",
                        ),
                    }
                }
                super::NodeCommand::PreviewTrafficPolicyRollback(command) => {
                    match (traffic_policy_store, runtime) {
                        (Some(store), Some(runtime)) => {
                            preview_traffic_policy_rollback(
                                &state,
                                &store,
                                &runtime,
                                &traffic_policy_gate,
                                &traffic_policy_recovered,
                                embedded,
                                request_id,
                                command,
                            )
                            .await
                        }
                        _ => unavailable(
                            request_id,
                            "流量策略回滚预览需要已接入的生产节点运行时与配置管理器",
                        ),
                    }
                }
                super::NodeCommand::ApplyTrafficPolicy(command) => {
                    match (traffic_policy_store, runtime, context) {
                        (Some(store), Some(runtime), Some(context)) => {
                            apply_traffic_policy(
                                &state,
                                &store,
                                &runtime,
                                &traffic_policy_gate,
                                &traffic_policy_recovered,
                                embedded,
                                request_id,
                                command,
                                context.actor,
                                context.source,
                            )
                            .await
                        }
                        (None, _, _) | (_, None, _) => unavailable(
                            request_id,
                            "流量策略应用需要已接入的生产节点运行时与配置管理器",
                        ),
                        (_, _, None) => {
                            unavailable(request_id, "流量策略应用缺少受信任的认证上下文")
                        }
                    }
                }
                super::NodeCommand::RollbackTrafficPolicy(command) => {
                    match (traffic_policy_store, runtime, context) {
                        (Some(store), Some(runtime), Some(context)) => {
                            rollback_traffic_policy(
                                &state,
                                &store,
                                &runtime,
                                &traffic_policy_gate,
                                &traffic_policy_recovered,
                                embedded,
                                request_id,
                                command,
                                context.actor,
                                context.source,
                            )
                            .await
                        }
                        (None, _, _) | (_, None, _) => unavailable(
                            request_id,
                            "流量策略回滚需要已接入的生产节点运行时与配置管理器",
                        ),
                        (_, _, None) => {
                            unavailable(request_id, "流量策略回滚缺少受信任的认证上下文")
                        }
                    }
                }
                super::NodeCommand::GetTrafficPolicyHistory => {
                    match (traffic_policy_store, runtime) {
                        (Some(store), Some(runtime)) => {
                            traffic_policy_history(
                                &state,
                                &store,
                                &runtime,
                                &traffic_policy_gate,
                                &traffic_policy_recovered,
                                embedded,
                                request_id,
                            )
                            .await
                        }
                        _ => unavailable(
                            request_id,
                            "读取流量策略历史需要已接入的生产节点运行时与配置管理器",
                        ),
                    }
                }
                super::NodeCommand::TestTrafficPolicy(command) => match command.compare() {
                    Ok(comparison) => NodeCommandResult::completed(
                        request_id,
                        NodeCommandOutcome::TrafficPolicyTest(Box::new(comparison)),
                    ),
                    Err(problem) => NodeCommandResult::rejected(request_id, problem),
                },
                super::NodeCommand::GetDiagnostics => match runtime {
                    Some(runtime) => diagnostics_runtime(&runtime, request_id, cancel).await,
                    None => {
                        unavailable(request_id, "读取运行时诊断需要运行中的多网络监督器控制通道")
                    }
                },
                super::NodeCommand::StopNetworks { networks, all } => match runtime {
                    Some(runtime) => {
                        stop_runtime_networks(&runtime, request_id, networks, all).await
                    }
                    None => stop_networks(&registry, request_id, &networks, all).await,
                },
                super::NodeCommand::RestartNetworks { networks, all } => match runtime {
                    Some(runtime) => {
                        restart_runtime_networks(&runtime, request_id, networks, all).await
                    }
                    None => unavailable(request_id, "重启网络需要运行中的多网络监督器控制通道"),
                },
                super::NodeCommand::RebuildTun { network_name } => match runtime {
                    Some(runtime) => rebuild_runtime_tun(&runtime, request_id, network_name).await,
                    None => unavailable(request_id, "重建 TUN 需要运行中的多网络监督器控制通道"),
                },
                super::NodeCommand::ProbePeer(command) => {
                    probe_peer(&registry, request_id, command).await
                }
                super::NodeCommand::Shutdown => {
                    let result = stop_all(&registry, request_id).await;
                    if !result.is_success() {
                        return result;
                    }
                    // The supervisor owns the runtime manager and will stop
                    // all sessions and embedded services after receiving the
                    // shutdown signal. Do not close the shared service actor
                    // from this request first.
                    if runtime.is_some() {
                        return result;
                    }
                    match services.shutdown().await {
                        Ok(_) => result,
                        Err(error) => unavailable(
                            request_id,
                            format!("网络停止指令已下发，但释放内嵌网络服务失败: {error}"),
                        ),
                    }
                }
                super::NodeCommand::StartNetworks { selection } => match runtime {
                    Some(runtime) => start_runtime_networks(&runtime, request_id, selection).await,
                    None => unavailable(
                        request_id,
                        "动态启动网络尚未接入监督器；请先完成运行时 actor 化",
                    ),
                },
                super::NodeCommand::StartNode => match runtime {
                    Some(runtime) => start_runtime_node(&runtime, request_id).await,
                    None => unavailable(request_id, "启动节点需要运行中的多网络监督器控制通道"),
                },
                super::NodeCommand::StopNode => match runtime {
                    Some(runtime) => stop_runtime_node(&runtime, request_id).await,
                    None => {
                        unavailable(request_id, "停止节点数据面需要运行中的多网络监督器控制通道")
                    }
                },
                super::NodeCommand::RestartNode => match runtime {
                    Some(runtime) => restart_runtime_node(&runtime, request_id).await,
                    None => unavailable(request_id, "重启节点需要运行中的多网络监督器控制通道"),
                },
                super::NodeCommand::CleanupResiduals { networks, all } => match runtime {
                    Some(runtime) => {
                        cleanup_runtime_residuals(&runtime, request_id, networks, all).await
                    }
                    None => {
                        unavailable(request_id, "清理运行时残留需要运行中的多网络监督器控制通道")
                    }
                },
                super::NodeCommand::CreateNetwork(command) => match runtime {
                    Some(runtime) => create_runtime_network(&runtime, request_id, command).await,
                    None => unavailable(request_id, "创建网络尚未接入内嵌网络服务 actor"),
                },
                super::NodeCommand::PreviewNetworkProfile(command) => match configs {
                    Some(configs) => {
                        preview_network_profile(&state, &configs, request_id, command).await
                    }
                    None => unavailable(request_id, "网络资料预览需要节点配置管理器"),
                },
                super::NodeCommand::UpdateNetworkProfile(command) => match (configs, context) {
                    (Some(configs), Some(context)) => {
                        update_network_profile(
                            &state,
                            &configs,
                            request_id,
                            command,
                            context.actor,
                            context.source,
                            context.operation_id,
                        )
                        .await
                    }
                    (None, _) => unavailable(request_id, "更新网络资料需要节点配置管理器"),
                    (_, None) => unavailable(request_id, "更新网络资料缺少受信任的认证上下文"),
                },
                super::NodeCommand::PublishNetworkDiscovery(command) => {
                    match (configs, discovery) {
                        (Some(configs), Some(discovery)) => {
                            let operation_id = context
                                .as_ref()
                                .and_then(|context| context.operation_id.clone());
                            let result = discovery
                                .publish(
                                    &state,
                                    &configs,
                                    &command.network_name,
                                    &command.index_url,
                                    operation_id,
                                )
                                .await;
                            discovery_command_result(request_id, result)
                        }
                        (None, _) => unavailable(request_id, "发布发现索引需要节点配置管理器"),
                        (_, None) => unavailable(request_id, "发现索引管理器尚未初始化"),
                    }
                }
                super::NodeCommand::UpdateNetworkDiscovery(command) => match (configs, discovery) {
                    (Some(configs), Some(discovery)) => {
                        let operation_id = context
                            .as_ref()
                            .and_then(|context| context.operation_id.clone());
                        let result = discovery
                            .update(
                                &state,
                                &configs,
                                &command.network_name,
                                &command.index_url,
                                operation_id,
                            )
                            .await;
                        discovery_command_result(request_id, result)
                    }
                    (None, _) => unavailable(request_id, "更新发现索引需要节点配置管理器"),
                    (_, None) => unavailable(request_id, "发现索引管理器尚未初始化"),
                },
                super::NodeCommand::UnpublishNetworkDiscovery(command) => {
                    match (configs, discovery) {
                        (Some(configs), Some(discovery)) => {
                            let operation_id = context
                                .as_ref()
                                .and_then(|context| context.operation_id.clone());
                            let result = discovery
                                .unpublish(
                                    &state,
                                    &configs,
                                    &command.network_name,
                                    &command.index_url,
                                    operation_id,
                                )
                                .await;
                            discovery_command_result(request_id, result)
                        }
                        (None, _) => unavailable(request_id, "下线发现索引需要节点配置管理器"),
                        (_, None) => unavailable(request_id, "发现索引管理器尚未初始化"),
                    }
                }
                super::NodeCommand::RefreshDiscoveryIndex { index_url } => match discovery {
                    Some(discovery) => {
                        let result = discovery
                            .refresh_cancellable(&state, index_url.as_deref(), cancel)
                            .await;
                        discovery_command_result(request_id, result)
                    }
                    None => unavailable(request_id, "发现索引管理器尚未初始化"),
                },
                super::NodeCommand::RetryDiscoveryIndex => match discovery {
                    Some(discovery) => {
                        let result = discovery.retry_cancellable(&state, cancel).await;
                        discovery_command_result(request_id, result)
                    }
                    None => unavailable(request_id, "发现索引管理器尚未初始化"),
                },
                super::NodeCommand::PreviewJoinNetwork(command) => match discovery {
                    Some(discovery) => {
                        preview_discovery_join(
                            &discovery,
                            &state,
                            configs.as_ref(),
                            request_id,
                            command.network_id,
                        )
                        .await
                    }
                    None => unavailable(request_id, "加入预览需要持久化签名发现记录"),
                },
                super::NodeCommand::AcknowledgeMembershipPolicy(command) => match configs {
                    Some(configs) => {
                        acknowledge_membership_policy(&state, &configs, request_id, command).await
                    }
                    None => unavailable(request_id, "确认成员策略需要节点配置管理器"),
                },
                super::NodeCommand::LeaveNetwork(command) => match (runtime, configs) {
                    (Some(runtime), Some(configs)) => {
                        leave_runtime_network(
                            &runtime, &state, &configs, &join_gate, request_id, command,
                        )
                        .await
                    }
                    _ => unavailable(request_id, "退出网络需要节点配置和运行时清理能力"),
                },
                super::NodeCommand::JoinNetwork(command) => match (runtime, discovery) {
                    (Some(runtime), discovery) => {
                        join_runtime_network(
                            &runtime,
                            discovery.as_ref(),
                            &state,
                            configs.as_ref(),
                            &join_gate,
                            request_id,
                            command,
                        )
                        .await
                    }
                    (None, _) => unavailable(request_id, "加入网络尚未接入内嵌网络服务 actor"),
                },
                super::NodeCommand::SubmitJoinRequest(command) => {
                    match (runtime, discovery, configs) {
                        (Some(runtime), Some(discovery), Some(configs)) => {
                            submit_join_request(&runtime, &discovery, &configs, request_id, command)
                                .await
                        }
                        _ => unavailable(request_id, "提交加入申请需要节点配置、发现索引和运行时"),
                    }
                }
                super::NodeCommand::ListJoinRequests(command) => match runtime {
                    Some(runtime) => {
                        list_join_requests(
                            &runtime,
                            discovery.as_ref(),
                            request_id,
                            command.network_id,
                        )
                        .await
                    }
                    None => unavailable(request_id, "列出加入申请需要运行中的节点控制面"),
                },
                super::NodeCommand::ListNetworkGroups { network_id } => {
                    execute_network_groups(
                        runtime.as_ref(),
                        discovery.as_ref(),
                        context.as_ref(),
                        request_id,
                        network_id,
                        fuckipv6_common::domain::NetworkGroupOperation::Read,
                    )
                    .await
                }
                super::NodeCommand::PreviewNetworkGroups(command) => {
                    edit_network_groups(
                        runtime.as_ref(),
                        discovery.as_ref(),
                        &state,
                        configs.as_ref(),
                        context.as_ref(),
                        request_id,
                        command,
                        false,
                    )
                    .await
                }
                super::NodeCommand::ApplyNetworkGroups(command) => {
                    let _guard = policy_gate.lock().await;
                    edit_network_groups(
                        runtime.as_ref(),
                        discovery.as_ref(),
                        &state,
                        configs.as_ref(),
                        context.as_ref(),
                        request_id,
                        command,
                        true,
                    )
                    .await
                }
                super::NodeCommand::ListNetworkMembers(command) => match runtime {
                    Some(runtime) => {
                        list_network_members(
                            &runtime,
                            discovery.as_ref(),
                            &state,
                            request_id,
                            command.network_id,
                        )
                        .await
                    }
                    None => unavailable(request_id, "列出成员目录需要运行中的节点控制面"),
                },
                super::NodeCommand::PreviewMemberRemoval(command) => match runtime {
                    Some(runtime) => {
                        preview_member_removal(&runtime, discovery.as_ref(), request_id, command)
                            .await
                    }
                    None => unavailable(request_id, "预览成员移除需要运行中的节点控制面"),
                },
                super::NodeCommand::ChangeMemberLifecycle(command) => match runtime {
                    Some(runtime) => {
                        change_member_lifecycle(&runtime, discovery.as_ref(), request_id, command)
                            .await
                    }
                    None => unavailable(request_id, "变更成员生命周期需要运行中的节点控制面"),
                },
                super::NodeCommand::ChangeMemberLifecycleBatch(command) => match runtime {
                    Some(runtime) => {
                        change_member_lifecycle_batch(
                            &runtime,
                            discovery.as_ref(),
                            request_id,
                            command,
                        )
                        .await
                    }
                    None => unavailable(request_id, "批量变更成员生命周期需要运行中的节点控制面"),
                },
                super::NodeCommand::ReviewJoinRequest(command) => match runtime {
                    Some(runtime) => {
                        review_join_requests(
                            &runtime,
                            request_id,
                            command.network_id,
                            vec![command.review],
                        )
                        .await
                    }
                    None => unavailable(request_id, "审批加入申请需要运行中的节点控制面"),
                },
                super::NodeCommand::BatchReviewJoinRequests(command) => match runtime {
                    Some(runtime) => {
                        review_join_requests(
                            &runtime,
                            request_id,
                            command.network_id,
                            command.reviews,
                        )
                        .await
                    }
                    None => unavailable(request_id, "批量审批加入申请需要运行中的节点控制面"),
                },
                super::NodeCommand::WithdrawJoinRequest(command) => match runtime {
                    Some(runtime) => {
                        withdraw_join_request(
                            &runtime,
                            discovery.as_ref(),
                            request_id,
                            command.network_id,
                            command.request_id,
                        )
                        .await
                    }
                    None => unavailable(request_id, "撤回加入申请需要运行中的节点控制面"),
                },
                super::NodeCommand::ResubmitJoinRequest(command) => match runtime {
                    Some(runtime) => {
                        resubmit_join_request(&runtime, discovery.as_ref(), request_id, command)
                            .await
                    }
                    None => unavailable(request_id, "重申加入申请需要运行中的节点控制面"),
                },
                super::NodeCommand::CreateInvitation(command) => match runtime {
                    Some(runtime) => create_invitation(&runtime, request_id, command).await,
                    None => unavailable(request_id, "创建邀请需要运行中的节点控制面"),
                },
                super::NodeCommand::ListInvitations(command) => match runtime {
                    Some(runtime) => list_invitations(&runtime, request_id, command).await,
                    None => unavailable(request_id, "列出邀请需要运行中的节点控制面"),
                },
                super::NodeCommand::GetInvitationStatus(command) => match runtime {
                    Some(runtime) => get_invitation_status(&runtime, request_id, command).await,
                    None => unavailable(request_id, "读取邀请状态需要运行中的节点控制面"),
                },
                super::NodeCommand::RevokeInvitation(command) => match runtime {
                    Some(runtime) => revoke_invitation(&runtime, request_id, command).await,
                    None => unavailable(request_id, "撤销邀请需要运行中的节点控制面"),
                },
                super::NodeCommand::PreviewInvitation(command) => match runtime {
                    Some(runtime) => preview_invitation(&runtime, request_id, command).await,
                    None => unavailable(request_id, "预览邀请需要运行中的节点控制面"),
                },
                super::NodeCommand::RedeemInvitation(command) => match (runtime, configs) {
                    (Some(runtime), Some(configs)) => {
                        redeem_invitation(&runtime, &configs, &state, request_id, command).await
                    }
                    _ => unavailable(request_id, "接受邀请需要节点配置和运行中的控制面"),
                },
                super::NodeCommand::UpdateRouting(command) => {
                    let capabilities = state.snapshot().await.exit_node_capabilities;
                    if command.is_exit_node && !capabilities.supported {
                        NodeCommandResult::rejected(
                            request_id,
                            NodeProblem::new(
                                NodeProblemCode::Unsupported,
                                capabilities.unsupported_explanation(),
                            ),
                        )
                    } else {
                        match runtime {
                            Some(runtime) => {
                                update_runtime_routing(&runtime, request_id, command).await
                            }
                            None => unavailable(
                                request_id,
                                "路由热更新需要运行中的多网络监督器控制通道",
                            ),
                        }
                    }
                }
                super::NodeCommand::SetLocalExitCapability(command) => {
                    if command.enabled {
                        let capabilities = state.snapshot().await.exit_node_capabilities;
                        if let Some(error) = local_exit_unsupported_error(&capabilities) {
                            return runtime_rejection(request_id, error);
                        }
                    }
                    match runtime {
                        Some(runtime) => {
                            match runtime.set_local_exit_capability(command.enabled).await {
                                Ok(snapshot) => NodeCommandResult::completed(
                                    request_id,
                                    NodeCommandOutcome::LocalExitCapability(Box::new(snapshot)),
                                ),
                                Err(error) => runtime_rejection(request_id, error),
                            }
                        }
                        None => unavailable(
                            request_id,
                            "本机 Exit 能力启停需要运行中的本机 Exit 控制面",
                        ),
                    }
                }
                super::NodeCommand::SetNetworkRole(command) => {
                    let capabilities = state.snapshot().await.exit_node_capabilities;
                    if command.role == super::NodeNetworkRole::ExitNode
                        && command.enabled
                        && !capabilities.supported
                    {
                        NodeCommandResult::rejected(
                            request_id,
                            NodeProblem::new(
                                NodeProblemCode::Unsupported,
                                capabilities.unsupported_explanation(),
                            ),
                        )
                    } else {
                        match runtime {
                            Some(runtime) => {
                                set_runtime_network_role(&runtime, request_id, command).await
                            }
                            None => unavailable(
                                request_id,
                                "网络角色热更新需要运行中的多网络监督器控制通道",
                            ),
                        }
                    }
                }
                super::NodeCommand::GetBlacklist { network_name } => {
                    match services.get_blacklist(network_name.clone()).await {
                        Ok(snapshot) => NodeCommandResult::completed(
                            request_id,
                            NodeCommandOutcome::Blacklist(snapshot),
                        ),
                        Err(EmbeddedServiceError::NotFound(_)) if runtime.is_some() => {
                            match runtime
                                .as_ref()
                                .unwrap()
                                .admin_get_blacklist(network_name)
                                .await
                            {
                                Ok(snapshot) => NodeCommandResult::completed(
                                    request_id,
                                    NodeCommandOutcome::Blacklist(snapshot),
                                ),
                                Err(error) => runtime_rejection(request_id, error),
                            }
                        }
                        Err(error) => embedded_service_rejection(request_id, &network_name, error),
                    }
                }
                super::NodeCommand::BanClient(command) => {
                    let client_id = command.normalized_client_id();
                    match services
                        .ban_client(command.network_name.clone(), client_id.clone())
                        .await
                    {
                        Ok(snapshot) => NodeCommandResult::completed(
                            request_id,
                            NodeCommandOutcome::Blacklist(snapshot),
                        ),
                        Err(EmbeddedServiceError::NotFound(_)) if runtime.is_some() => {
                            match runtime
                                .as_ref()
                                .unwrap()
                                .admin_ban_client(command.network_name, client_id)
                                .await
                            {
                                Ok(snapshot) => NodeCommandResult::completed(
                                    request_id,
                                    NodeCommandOutcome::Blacklist(snapshot),
                                ),
                                Err(error) => runtime_rejection(request_id, error),
                            }
                        }
                        Err(error) => {
                            embedded_service_rejection(request_id, &command.network_name, error)
                        }
                    }
                }
                super::NodeCommand::UnbanClient(command) => {
                    let client_id = command.normalized_client_id();
                    match services
                        .unban_client(command.network_name.clone(), client_id.clone())
                        .await
                    {
                        Ok(snapshot) => NodeCommandResult::completed(
                            request_id,
                            NodeCommandOutcome::Blacklist(snapshot),
                        ),
                        Err(EmbeddedServiceError::NotFound(_)) if runtime.is_some() => {
                            match runtime
                                .as_ref()
                                .unwrap()
                                .admin_unban_client(command.network_name, client_id)
                                .await
                            {
                                Ok(snapshot) => NodeCommandResult::completed(
                                    request_id,
                                    NodeCommandOutcome::Blacklist(snapshot),
                                ),
                                Err(error) => runtime_rejection(request_id, error),
                            }
                        }
                        Err(error) => {
                            embedded_service_rejection(request_id, &command.network_name, error)
                        }
                    }
                }
                super::NodeCommand::GetNetworkAllocation { network_name } => {
                    match services.get_network_allocation(network_name.clone()).await {
                        Ok(snapshot) => NodeCommandResult::completed(
                            request_id,
                            NodeCommandOutcome::NetworkAllocation(snapshot),
                        ),
                        Err(EmbeddedServiceError::NotFound(_)) if runtime.is_some() => {
                            match runtime
                                .as_ref()
                                .unwrap()
                                .admin_get_network_allocation(network_name)
                                .await
                            {
                                Ok(snapshot) => NodeCommandResult::completed(
                                    request_id,
                                    NodeCommandOutcome::NetworkAllocation(snapshot),
                                ),
                                Err(error) => runtime_rejection(request_id, error),
                            }
                        }
                        Err(error) => embedded_service_rejection(request_id, &network_name, error),
                    }
                }
                super::NodeCommand::UpdateNetworkAllocation(command) => {
                    let network_name = command.network_name.clone();
                    match services
                        .update_network_allocation(network_name.clone(), command.allocation.clone())
                        .await
                    {
                        Ok(snapshot) => NodeCommandResult::completed(
                            request_id,
                            NodeCommandOutcome::NetworkAllocation(snapshot),
                        ),
                        Err(EmbeddedServiceError::NotFound(_)) if runtime.is_some() => {
                            match runtime
                                .as_ref()
                                .unwrap()
                                .admin_update_network_allocation(network_name, command.allocation)
                                .await
                            {
                                Ok(snapshot) => NodeCommandResult::completed(
                                    request_id,
                                    NodeCommandOutcome::NetworkAllocation(snapshot),
                                ),
                                Err(error) => runtime_rejection(request_id, error),
                            }
                        }
                        Err(error) => embedded_service_rejection(request_id, &network_name, error),
                    }
                }
                super::NodeCommand::GetCoordinatorCandidates(command) => {
                    let network_name = command.network_name;
                    match runtime {
                        Some(runtime) => match runtime
                            .get_coordinator_candidates(network_name.clone())
                            .await
                        {
                            Ok(status) => NodeCommandResult::completed(
                                request_id,
                                NodeCommandOutcome::CoordinatorCandidates(Box::new(status)),
                            ),
                            Err(error) => runtime_rejection(request_id, error),
                        },
                        None => match services
                            .get_coordinator_candidates(network_name.clone())
                            .await
                        {
                            Ok(status) => NodeCommandResult::completed(
                                request_id,
                                NodeCommandOutcome::CoordinatorCandidates(Box::new(status)),
                            ),
                            Err(error) => {
                                embedded_service_rejection(request_id, &network_name, error)
                            }
                        },
                    }
                }
                super::NodeCommand::UpdateCoordinatorCandidates(command) => {
                    let network_name = command.network_name.clone();
                    match runtime {
                        Some(runtime) => match runtime.update_coordinator_candidates(command).await
                        {
                            Ok(status) => NodeCommandResult::completed(
                                request_id,
                                NodeCommandOutcome::CoordinatorCandidates(Box::new(status)),
                            ),
                            Err(error) => runtime_rejection(request_id, error),
                        },
                        None => {
                            let effective_from_unix_ms = command
                                .effective_from_unix_ms
                                .unwrap_or_else(coordinator_now_unix_ms);
                            match services
                                .update_coordinator_candidates(
                                    network_name.clone(),
                                    command.expected_revision,
                                    command.candidates,
                                    effective_from_unix_ms,
                                    command.expires_at_unix_ms,
                                    command.credential,
                                )
                                .await
                            {
                                Ok(status) => NodeCommandResult::completed(
                                    request_id,
                                    NodeCommandOutcome::CoordinatorCandidates(Box::new(status)),
                                ),
                                Err(error) => {
                                    embedded_service_rejection(request_id, &network_name, error)
                                }
                            }
                        }
                    }
                }
                super::NodeCommand::PublishCoordinatorCandidateDeclaration(command) => {
                    let network_name = command.network_name.clone();
                    match runtime {
                        Some(runtime) => match runtime
                            .publish_coordinator_candidate_declaration(command)
                            .await
                        {
                            Ok(status) => NodeCommandResult::completed(
                                request_id,
                                NodeCommandOutcome::CoordinatorCandidates(Box::new(status)),
                            ),
                            Err(error) => runtime_rejection(request_id, error),
                        },
                        None => match services
                            .publish_coordinator_candidate_declaration(
                                network_name.clone(),
                                command.willingness,
                                command.public_reachability,
                                command.resources,
                                command.validity_ms,
                            )
                            .await
                        {
                            Ok(status) => NodeCommandResult::completed(
                                request_id,
                                NodeCommandOutcome::CoordinatorCandidates(Box::new(status)),
                            ),
                            Err(error) => {
                                embedded_service_rejection(request_id, &network_name, error)
                            }
                        },
                    }
                }
                super::NodeCommand::SubmitAdminRecovery(command) => match runtime {
                    Some(runtime) => match runtime.submit_admin_recovery(command).await {
                        Ok(status) => NodeCommandResult::completed(
                            request_id,
                            NodeCommandOutcome::AdminRecoveryStatus(Box::new(status)),
                        ),
                        Err(error) => runtime_rejection(request_id, error),
                    },
                    None => runtime_rejection(
                        request_id,
                        RuntimeControlError::Unavailable(
                            "管理员恢复必须通过活动的数据面运行时会话执行".into(),
                        ),
                    ),
                },
                super::NodeCommand::GetAdminRecoveryStatus(command) => match runtime {
                    Some(runtime) => match runtime.get_admin_recovery_status(command).await {
                        Ok(status) => NodeCommandResult::completed(
                            request_id,
                            NodeCommandOutcome::AdminRecoveryStatus(Box::new(status)),
                        ),
                        Err(error) => runtime_rejection(request_id, error),
                    },
                    None => runtime_rejection(
                        request_id,
                        RuntimeControlError::Unavailable(
                            "管理员恢复状态必须通过活动的数据面运行时查询".into(),
                        ),
                    ),
                },
                super::NodeCommand::ListAdminRecoveries(command) => match runtime {
                    Some(runtime) => match runtime.list_admin_recoveries(command).await {
                        Ok(statuses) => NodeCommandResult::completed(
                            request_id,
                            NodeCommandOutcome::AdminRecoveries(statuses),
                        ),
                        Err(error) => runtime_rejection(request_id, error),
                    },
                    None => runtime_rejection(
                        request_id,
                        RuntimeControlError::Unavailable(
                            "管理员恢复列表必须通过活动的数据面运行时查询".into(),
                        ),
                    ),
                },
                super::NodeCommand::RevokeAdminRecovery(command) => match runtime {
                    Some(runtime) => match runtime.revoke_admin_recovery(command).await {
                        Ok(status) => NodeCommandResult::completed(
                            request_id,
                            NodeCommandOutcome::AdminRecoveryStatus(Box::new(status)),
                        ),
                        Err(error) => runtime_rejection(request_id, error),
                    },
                    None => runtime_rejection(
                        request_id,
                        RuntimeControlError::Unavailable(
                            "管理员恢复撤销必须通过活动的数据面运行时执行".into(),
                        ),
                    ),
                },
                super::NodeCommand::ExecuteAdminRecovery(command) => match runtime {
                    Some(runtime) => match runtime.execute_admin_recovery(command).await {
                        Ok(status) => NodeCommandResult::completed(
                            request_id,
                            NodeCommandOutcome::AdminRecoveryStatus(Box::new(status)),
                        ),
                        Err(error) => runtime_rejection(request_id, error),
                    },
                    None => runtime_rejection(
                        request_id,
                        RuntimeControlError::Unavailable(
                            "管理员恢复执行必须通过活动的数据面运行时执行".into(),
                        ),
                    ),
                },
                super::NodeCommand::TestPolicy(input) => NodeCommandResult::completed(
                    request_id,
                    NodeCommandOutcome::PolicyTest(Box::new(input.evaluate())),
                ),
            }
        })
    }
}

impl NodeCommandHandler for NodeRuntimeHandler {
    fn handle(&self, request: NodeCommandRequest) -> NodeCommandFuture {
        self.execute(None, request, None)
    }

    fn resolve_command_groups(
        &self,
        network_id: NetworkId,
        actor: NodeId,
        group_ids: std::collections::BTreeSet<fuckipv6_common::domain::GroupId>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Option<fuckipv6_common::domain::ResolvedNetworkGroups>>
                + Send
                + '_,
        >,
    > {
        use fuckipv6_common::domain::{NetworkGroupOperation, NetworkGroupReply};
        Box::pin(async move {
            let runtime = self.runtime.as_ref()?;
            let url = approval_coordinator_url(self.discovery.as_ref(), &network_id).await;
            match runtime
                .network_groups(
                    network_id,
                    actor.to_string(),
                    url,
                    NetworkGroupOperation::Resolve {
                        subject: actor,
                        group_ids,
                    },
                )
                .await
                .ok()?
            {
                NetworkGroupReply::Resolved(evidence) => Some(evidence),
                _ => None,
            }
        })
    }

    fn handle_authorized(
        &self,
        context: NodeCommandContext,
        request: NodeCommandRequest,
    ) -> NodeCommandFuture {
        self.execute(
            Some(NodeCommandAuditContext {
                actor: context.actor().as_str().to_owned(),
                source: context.source().to_owned(),
                operation_id: context.audit_operation_id().cloned(),
            }),
            request,
            None,
        )
    }

    fn handle_authorized_cancellable(
        &self,
        context: NodeCommandContext,
        request: NodeCommandRequest,
        cancel: watch::Receiver<bool>,
    ) -> NodeCommandFuture {
        self.execute(
            Some(NodeCommandAuditContext {
                actor: context.actor().as_str().to_owned(),
                source: context.source().to_owned(),
                operation_id: context.audit_operation_id().cloned(),
            }),
            request,
            Some(cancel),
        )
    }
}

async fn refresh_network_profiles(state: &NodeStateStore, configs: &ConfigManager) {
    let configs = configs.clone();
    use super::state::NodeReadSource::Profiles;

    let profiles = tokio::task::spawn_blocking(move || {
        let mut profiles = Vec::new();
        for network in configs.list_networks().map_err(|error| error.to_string())? {
            if let Some(record) = configs
                .load_optional_network_record(&network.name)
                .map_err(|error| error.to_string())?
            {
                profiles.push(network_profile_snapshot(record));
            }
        }
        profiles.sort_by(|left, right| left.name.cmp(&right.name));
        Ok::<_, String>(profiles)
    })
    .await
    .map_err(|error| error.to_string())
    .and_then(|profiles| profiles);
    match profiles {
        Ok(profiles) => {
            state.replace_network_profiles(profiles).await;
            state.record_source_read(Profiles, Ok(())).await;
        }
        Err(error) => state.record_source_read(Profiles, Err(&error)).await,
    }
}

async fn refresh_local_exit_owner_intent(state: &NodeStateStore, configs: &ConfigManager) {
    let configs = configs.clone();
    let intent = tokio::task::spawn_blocking(move || configs.node_local_exit_enabled()).await;
    let current = state.snapshot().await;
    let projected = match intent {
        Ok(Ok(enabled)) => project_local_exit_owner_intent(
            &current.local_exit,
            enabled,
            &current.exit_node_capabilities,
        ),
        Ok(Err(error)) => {
            let error = RuntimeControlError::Persistence(format!(
                "读取本机 Exit owner intent 失败: {error:#}"
            ));
            let mut failed = current.local_exit.clone();
            failed.stage = super::LocalExitCapabilityStage::Failed;
            failed.healthy = false;
            failed.problem = Some(runtime_control_problem(&error));
            failed
        }
        Err(error) => {
            let error = RuntimeControlError::Persistence(format!(
                "读取本机 Exit owner intent 的任务异常终止: {error}"
            ));
            let mut failed = current.local_exit.clone();
            failed.stage = super::LocalExitCapabilityStage::Failed;
            failed.healthy = false;
            failed.problem = Some(runtime_control_problem(&error));
            failed
        }
    };

    if projected != current.local_exit {
        state
            .update(|snapshot| {
                snapshot.local_exit = projected.clone();
                snapshot.local_exit.last_transition_at_unix_ms = unix_time_ms();
            })
            .await;
    }
}

fn project_local_exit_owner_intent(
    current: &super::LocalExitCapabilitySnapshot,
    owner_exit_enabled: bool,
    capabilities: &fuckipv6_common::ExitNodeCapabilities,
) -> super::LocalExitCapabilitySnapshot {
    if !owner_exit_enabled {
        if matches!(
            current.stage,
            super::LocalExitCapabilityStage::Draining
                | super::LocalExitCapabilityStage::Cleaning
                | super::LocalExitCapabilityStage::Failed
        ) {
            let mut projected = current.clone();
            projected.owner_exit_enabled = false;
            projected.healthy = false;
            return projected;
        }
        return super::LocalExitCapabilitySnapshot {
            last_transition_at_unix_ms: current.last_transition_at_unix_ms,
            ..super::LocalExitCapabilitySnapshot::default()
        };
    }

    if let Some(error) = local_exit_unsupported_error(capabilities) {
        return super::LocalExitCapabilitySnapshot {
            owner_exit_enabled: true,
            stage: super::LocalExitCapabilityStage::Failed,
            problem: Some(runtime_control_problem(&error)),
            last_transition_at_unix_ms: current.last_transition_at_unix_ms,
            ..super::LocalExitCapabilitySnapshot::default()
        };
    }

    if !current.owner_exit_enabled {
        return super::LocalExitCapabilitySnapshot {
            owner_exit_enabled: true,
            network_allowed: true,
            stage: super::LocalExitCapabilityStage::HealthChecking,
            last_transition_at_unix_ms: current.last_transition_at_unix_ms,
            ..super::LocalExitCapabilitySnapshot::default()
        };
    }

    let mut projected = current.clone();
    projected.owner_exit_enabled = true;
    projected.network_allowed = true;
    if matches!(
        projected.stage,
        super::LocalExitCapabilityStage::Disabled
            | super::LocalExitCapabilityStage::WaitingForNetworkAuthorization
    ) {
        projected.stage = super::LocalExitCapabilityStage::HealthChecking;
        projected.healthy = false;
    }
    projected
}

async fn refresh_network_memberships(
    state: &NodeStateStore,
    configs: &ConfigManager,
) -> Result<(), String> {
    let snapshot = state.snapshot().await;
    let runtime_states = snapshot
        .networks
        .iter()
        .map(|network| (network.name.clone(), network.status))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut current_terms = snapshot
        .discovery_index
        .records
        .iter()
        .filter(|record| record.discoverable)
        .map(|record| {
            let document = &record.record.document;
            (
                document.network_id.as_str().to_owned(),
                fuckipv6_common::domain::MembershipTerms {
                    network_policy_revision: document.policy_revision,
                    privacy_policy_revision: document.privacy_policy_revision,
                    exit_contribution: document.exit_contribution,
                    exit_contribution_scope: document.exit_contribution_scope,
                    exit_contribution_mode: document.exit_contribution_mode,
                    member_limit: document.member_limit,
                },
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let configs = configs.clone();
    let memberships = tokio::task::spawn_blocking(move || {
        // Unlisted networks are intentionally absent from the public discovery
        // index. Their owner still keeps the authoritative signed network
        // record in the local network directory, so use it to keep the local
        // membership projection current. Only inspect records referenced by an
        // existing membership so one unrelated corrupt directory cannot block
        // every membership refresh.
        for joined in configs
            .list_joined_memberships()
            .map_err(|error| error.to_string())?
        {
            let Ok(record) = configs.load_network_record(&joined.network_name) else {
                continue;
            };
            if record.network_id == joined.membership.network_id {
                current_terms.insert(
                    record.network_id.as_str().to_owned(),
                    record.membership_terms(),
                );
            }
        }
        configs
            .observe_joined_membership_policies(&current_terms, unix_time_ms())
            .map_err(|error| error.to_string())?;
        let mut memberships = configs
            .list_joined_memberships()
            .map_err(|error| error.to_string())?;
        memberships.sort_by(|left, right| left.network_name.cmp(&right.network_name));
        Ok::<_, String>(
            memberships
                .iter()
                .map(|joined| {
                    network_membership_snapshot(
                        joined,
                        runtime_states.get(&joined.network_name).copied(),
                    )
                })
                .collect::<Vec<_>>(),
        )
    })
    .await
    .map_err(|error| format!("成员关系刷新任务失败: {error}"))??;
    state.replace_memberships(memberships).await;
    Ok(())
}

fn network_membership_snapshot(
    joined: &crate::config_manager::JoinedNetworkMembership,
    runtime: Option<NodeNetworkStatus>,
) -> super::NodeNetworkMembershipSnapshot {
    let membership = &joined.membership;
    super::NodeNetworkMembershipSnapshot {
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

fn network_profile_snapshot(record: NetworkRecord) -> NodeNetworkProfileSnapshot {
    NodeNetworkProfileSnapshot {
        network_id: record.network_id.as_str().to_owned(),
        name: record.name,
        purpose: record.purpose,
        icon: record.icon,
        language: record.language,
        region: record.region,
        tags: record.tags,
        capability_declarations: record.capability_declarations,
        visibility: record.visibility,
        join_mode: record.join_mode,
        exit_contribution: record.exit_contribution,
        exit_contribution_scope: record.exit_contribution_scope,
        exit_contribution_mode: record.exit_contribution_mode,
        revision: record.revision,
        policy_revision: record.policy_revision,
        signed_profile: record
            .signed_profile
            .map(|signed| NodeSignedNetworkProfileSnapshot {
                schema_version: signed.document.schema_version,
                issued_at_unix_ms: signed.document.issued_at_unix_ms,
                expires_at_unix_ms: signed.document.expires_at_unix_ms,
            }),
    }
}

async fn preview_network_profile(
    state: &NodeStateStore,
    configs: &ConfigManager,
    request_id: u64,
    command: NodeNetworkProfileCommand,
) -> NodeCommandResult {
    let capabilities = state.snapshot().await.capabilities;
    let configs = configs.clone();
    let network_name = command.network_name.clone();
    let result = tokio::task::spawn_blocking(move || {
        configs.preview_network_profile(&network_name, command.expected_revision, command.update)
    })
    .await;
    match result {
        Ok(Ok(mut preview)) => {
            append_capability_warnings(
                &mut preview.warnings,
                &preview
                    .projections
                    .public_card
                    .candidate
                    .capability_declarations,
                &capabilities,
            );
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::NetworkProfilePreview(Box::new(preview)),
            )
        }
        Ok(Err(error)) => network_profile_rejection(request_id, error),
        Err(_) => unavailable(request_id, "网络资料预览任务异常终止"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn update_network_profile(
    state: &NodeStateStore,
    configs: &ConfigManager,
    request_id: u64,
    command: NodeNetworkProfileCommand,
    actor: String,
    source: String,
    operation_id: Option<OperationId>,
) -> NodeCommandResult {
    let capabilities = state.snapshot().await.capabilities;
    let configs_for_update = configs.clone();
    let result = tokio::task::spawn_blocking(move || {
        configs_for_update.update_network_profile(
            &command.network_name,
            command.expected_revision,
            command.update,
            &actor,
            &source,
            operation_id,
        )
    })
    .await;
    match result {
        Ok(Ok(mut applied)) => {
            append_capability_warnings(
                &mut applied.warnings,
                &applied.signed_profile.document.capability_declarations,
                &capabilities,
            );
            refresh_network_profiles(state, configs).await;
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::NetworkProfileUpdated(Box::new(applied)),
            )
        }
        Ok(Err(error)) => network_profile_rejection(request_id, error),
        Err(_) => unavailable(request_id, "网络资料更新任务异常终止"),
    }
}

fn append_capability_warnings(
    warnings: &mut Vec<NetworkProfileWarning>,
    declared: &[CapabilityKind],
    capabilities: &super::state::NodeCapabilityRegistrySnapshot,
) {
    for capability in declared {
        if !capabilities.state(*capability).is_operational() {
            warnings.push(NetworkProfileWarning::capability(
                NetworkProfileWarningCode::CapabilityNotObserved,
                *capability,
                format!(
                    "网络资料声明了 {} 能力，但当前节点运行时未观察到该能力处于可用状态",
                    capability.wire_name()
                ),
            ));
        }
    }
    for capability in CapabilityKind::ALL {
        if capabilities.state(capability).is_operational() && !declared.contains(&capability) {
            warnings.push(NetworkProfileWarning::capability(
                NetworkProfileWarningCode::CapabilityUndeclared,
                capability,
                format!(
                    "当前节点已观察到 {} 能力，但网络公开资料未声明该能力",
                    capability.wire_name()
                ),
            ));
        }
    }
}

fn network_profile_rejection(request_id: u64, error: NetworkProfileError) -> NodeCommandResult {
    match error {
        NetworkProfileError::Invalid(message) => NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::InvalidRequest, message)
                .with_message_key("error.network_profile_invalid"),
        ),
        NetworkProfileError::RevisionConflict { expected, actual } => NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(
                NodeProblemCode::Conflict,
                format!("网络资料已在别处更新；期望 revision {expected}，当前 revision {actual}"),
            )
            .with_message_key("error.network_profile_revision_conflict")
            .with_revision_conflict(expected, actual),
        ),
        NetworkProfileError::NotFound(network_name) => NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::NotFound, "网络资料不存在")
                .with_message_key("error.network_profile_not_found")
                .for_network(network_name),
        ),
        NetworkProfileError::RestoreFailed { write, restore } => {
            tracing::error!(%write, %restore, "无法恢复上一版网络资料");
            NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::Internal,
                    "无法恢复上一版网络资料。请重新读取后再编辑。",
                )
                .with_message_key("error.network_profile_restore_failed"),
            )
        }
        NetworkProfileError::Storage(message) => NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::Internal, message)
                .with_message_key("error.network_profile_storage")
                .retryable(true),
        ),
    }
}

async fn set_node_display_name(
    state: &NodeStateStore,
    configs: &ConfigManager,
    request_id: u64,
    command: super::NodeSetNodeDisplayNameCommand,
) -> NodeCommandResult {
    if state.snapshot().await.identity.is_none() {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::NotFound, "节点身份尚未初始化"),
        );
    }

    let configs = configs.clone();
    let avatar_update = command.avatar.clone();
    let persisted = tokio::task::spawn_blocking(move || {
        configs.set_node_display_name(command.display_name.as_deref())?;
        if let Some(avatar) = avatar_update.as_deref() {
            configs.set_node_avatar(Some(avatar))?;
        }
        Ok::<_, anyhow::Error>((configs.node_display_name()?, configs.node_avatar()?))
    })
    .await;
    let (display_name, avatar) = match persisted {
        Ok(Ok(values)) => values,
        Ok(Err(_)) => return configuration_io_rejection(request_id, "保存节点资料失败"),
        Err(_) => return configuration_io_rejection(request_id, "保存节点资料任务异常终止"),
    };

    let snapshot = state
        .update(|snapshot| {
            if let Some(identity) = snapshot.identity.as_mut() {
                identity.display_name = display_name;
                identity.avatar = avatar;
            }
        })
        .await;
    NodeCommandResult::snapshot(request_id, snapshot)
}

async fn rotate_node_identity(
    state: &NodeStateStore,
    configs: &ConfigManager,
    request_id: u64,
    command: super::NodeRotateNodeIdentityCommand,
) -> NodeCommandResult {
    let snapshot = state.snapshot().await;
    let Some(identity) = snapshot.identity.as_ref() else {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::NotFound, "节点身份尚未初始化"),
        );
    };
    if identity.public_key_fingerprint != command.expected_fingerprint {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(
                NodeProblemCode::Conflict,
                "节点身份已变化，请刷新后重新确认轮换",
            ),
        );
    }
    if snapshot.lifecycle.active_networks > 0 {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(
                NodeProblemCode::Conflict,
                "请先停止所有活动网络再轮换节点身份",
            )
            .with_param(
                "active_networks",
                snapshot.lifecycle.active_networks.to_string(),
            ),
        );
    }

    let configs = configs.clone();
    let expected_fingerprint = command.expected_fingerprint;
    let rotation = tokio::task::spawn_blocking(move || {
        crate::owner_security::rotation::rotate_node_identity(&configs, &expected_fingerprint)
    })
    .await;
    let rotation = match rotation {
        Ok(Ok(rotation)) => rotation,
        Ok(Err(error)) => {
            let text = format!("{error:#}");
            if text.contains("身份已变化") || text.contains("所有者") {
                return NodeCommandResult::rejected(
                    request_id,
                    NodeProblem::new(
                        NodeProblemCode::Conflict,
                        "节点身份状态已变化，请刷新后再试",
                    ),
                );
            }
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::Internal,
                    "节点身份轮换失败；旧身份保持不变，若新密钥已写入将在下次加载时恢复事务",
                ),
            );
        }
        Err(_) => {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(NodeProblemCode::Internal, "节点身份轮换任务异常终止"),
            );
        }
    };

    state
        .update(|snapshot| {
            let identity = snapshot
                .identity
                .as_mut()
                .expect("rotation preflight requires an identity snapshot");
            identity.node_id = rotation.new_node_id.clone();
            identity.public_key_fingerprint = rotation.new_fingerprint.clone();
            identity.created_at_unix_ms = Some(rotation.new_created_at_unix_ms);
        })
        .await;

    NodeCommandResult::completed(
        request_id,
        NodeCommandOutcome::IdentityRotated(super::NodeIdentityRotationSnapshot {
            old_node_id: rotation.old_node_id,
            old_fingerprint: rotation.old_fingerprint,
            new_node_id: rotation.new_node_id,
            new_fingerprint: rotation.new_fingerprint,
            created_at_unix_ms: rotation.new_created_at_unix_ms,
            owner_initialized: rotation.owner_initialized,
            owner_sessions_invalidated: rotation.owner_sessions_invalidated,
            affected_configured_network_count: rotation.affected_network_count,
        }),
    )
}

async fn configuration_document(configs: &ConfigManager, request_id: u64) -> NodeCommandResult {
    let configs = configs.clone();
    match tokio::task::spawn_blocking(move || configs.configuration_document()).await {
        Ok(Ok(document)) => {
            NodeCommandResult::completed(request_id, NodeCommandOutcome::Configuration(document))
        }
        Ok(Err(_)) => configuration_io_rejection(request_id, "读取配置失败"),
        Err(_) => configuration_io_rejection(request_id, "读取配置任务异常终止"),
    }
}

async fn preview_configuration(
    configs: &ConfigManager,
    request_id: u64,
    expected_revision: u64,
    networks: std::collections::BTreeMap<String, serde_json::Value>,
) -> NodeCommandResult {
    let configs = configs.clone();
    match tokio::task::spawn_blocking(move || {
        configs.preview_configuration(expected_revision, networks)
    })
    .await
    {
        Ok(Ok(preview)) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::ConfigurationPreview(Box::new(preview)),
        ),
        Ok(Err(_)) => configuration_io_rejection(request_id, "配置预览失败"),
        Err(_) => configuration_io_rejection(request_id, "配置预览任务异常终止"),
    }
}

async fn apply_configuration(
    configs: &ConfigManager,
    request_id: u64,
    expected_revision: u64,
    networks: std::collections::BTreeMap<String, serde_json::Value>,
    actor: String,
    source: String,
) -> NodeCommandResult {
    let configs = configs.clone();
    match tokio::task::spawn_blocking(move || {
        configs.apply_configuration(expected_revision, networks, &actor, &source)
    })
    .await
    {
        Ok(Ok(result)) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::ConfigurationApplied(Box::new(result)),
        ),
        Ok(Err(error)) => {
            NodeCommandResult::rejected(request_id, configuration_transaction_problem(error))
        }
        Err(_) => configuration_io_rejection(request_id, "配置应用任务异常终止"),
    }
}

async fn rollback_configuration(
    configs: &ConfigManager,
    request_id: u64,
    expected_revision: u64,
    target_revision: u64,
    actor: String,
    source: String,
) -> NodeCommandResult {
    let configs = configs.clone();
    match tokio::task::spawn_blocking(move || {
        configs.rollback_configuration(expected_revision, target_revision, &actor, &source)
    })
    .await
    {
        Ok(Ok(result)) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::ConfigurationApplied(Box::new(result)),
        ),
        Ok(Err(error)) => {
            NodeCommandResult::rejected(request_id, configuration_transaction_problem(error))
        }
        Err(_) => configuration_io_rejection(request_id, "配置回滚任务异常终止"),
    }
}

async fn configuration_history(configs: &ConfigManager, request_id: u64) -> NodeCommandResult {
    let configs = configs.clone();
    match tokio::task::spawn_blocking(move || configs.configuration_history()).await {
        Ok(Ok(history)) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::ConfigurationHistory(history),
        ),
        Ok(Err(_)) => configuration_io_rejection(request_id, "读取配置历史失败"),
        Err(_) => configuration_io_rejection(request_id, "读取配置历史任务异常终止"),
    }
}

fn configuration_io_rejection(request_id: u64, message: &str) -> NodeCommandResult {
    NodeCommandResult::rejected(
        request_id,
        NodeProblem::new(NodeProblemCode::Internal, message),
    )
}

fn configuration_transaction_problem(error: ConfigurationTransactionError) -> NodeProblem {
    match error {
        ConfigurationTransactionError::RevisionConflict { expected, current } => {
            NodeProblem::new(NodeProblemCode::Conflict, "配置已被其他操作修改")
                .with_param("expected_revision", expected.to_string())
                .with_param("current_revision", current.to_string())
                .with_revision_conflict(expected, current)
        }
        ConfigurationTransactionError::InvalidCandidate(preview) => {
            let issues = preview
                .validation_errors
                .into_iter()
                .map(|issue| NodeValidationIssue {
                    path: issue.path,
                    code: validation_code_name(issue.code).into(),
                    message: issue.message,
                })
                .collect::<Vec<_>>();
            NodeProblem::new(NodeProblemCode::InvalidRequest, "配置校验失败")
                .with_param("candidate_revision", preview.candidate_revision.to_string())
                .with_validation_issues(issues)
        }
        ConfigurationTransactionError::RevisionNotFound(revision) => {
            NodeProblem::new(NodeProblemCode::NotFound, "目标配置 revision 不存在")
                .with_param("target_revision", revision.to_string())
        }
        ConfigurationTransactionError::Persistence(_) => NodeProblem::new(
            NodeProblemCode::Internal,
            "配置持久化失败，旧 revision 保持不变",
        ),
    }
}

fn validation_code_name(code: ConfigurationValidationCode) -> &'static str {
    match code {
        ConfigurationValidationCode::InvalidType => "invalid_type",
        ConfigurationValidationCode::MissingRequired => "missing_required",
        ConfigurationValidationCode::UnknownNetwork => "unknown_network",
        ConfigurationValidationCode::MissingNetwork => "missing_network",
        ConfigurationValidationCode::InvalidValue => "invalid_value",
        ConfigurationValidationCode::Unsupported => "unsupported",
    }
}

fn policy_snapshot_from_state(snapshot: &super::NodeSnapshot) -> PolicySnapshot {
    PolicySnapshot {
        local_policy: snapshot.access_control.local_policy.clone(),
        network_acls: snapshot.access_control.network_acls.clone(),
    }
}

async fn policy_fallback(state: &NodeStateStore) -> PolicySnapshot {
    policy_snapshot_from_state(&state.snapshot().await)
}

/// Replace only the policy-owned portion of the authoritative snapshot. Field
/// privacy documents are governed separately and must survive policy writes.
async fn publish_policy_current(state: &NodeStateStore, current: PolicyCurrent) -> bool {
    state.publish_policy_current(current).await
}

async fn refresh_policy_state(
    state: &NodeStateStore,
    store: &PolicyTransactionStore,
) -> std::result::Result<(), PolicyTransactionError> {
    let fallback = policy_fallback(state).await;
    let store = store.clone();
    let current = tokio::task::spawn_blocking(move || store.current(&fallback))
        .await
        .map_err(|error| PolicyTransactionError::Persistence(error.to_string()))??;
    publish_policy_current(state, current).await;
    Ok(())
}

fn policy_transaction_rejection(
    request_id: u64,
    error: PolicyTransactionError,
) -> NodeCommandResult {
    let problem = match error {
        PolicyTransactionError::RevisionConflict { expected, current } => {
            NodeProblem::new(NodeProblemCode::Conflict, "策略已被其他操作修改")
                .with_message_key("policy.error.revision_conflict")
                .with_param("expected_revision", expected.to_string())
                .with_param("current_revision", current.to_string())
                .with_revision_conflict(expected, current)
        }
        PolicyTransactionError::ScopeMismatch { declared, actual } => NodeProblem::new(
            NodeProblemCode::InvalidRequest,
            "声明的策略影响范围与候选实际变更不一致",
        )
        .with_message_key("policy.error.scope_mismatch")
        .with_param("declared_networks", declared.join(","))
        .with_param("actual_networks", actual.join(","))
        .with_validation_issues(vec![NodeValidationIssue {
            path: "network_ids".into(),
            code: "scope_mismatch".into(),
            message: "必须准确声明预览中受影响的所有网络和本地策略".into(),
        }]),
        PolicyTransactionError::InvalidCandidate(message) => {
            NodeProblem::new(NodeProblemCode::InvalidRequest, "策略候选校验失败")
                .with_message_key("policy.error.invalid_candidate")
                .with_validation_issues(vec![NodeValidationIssue {
                    path: "candidate".into(),
                    code: "invalid_candidate".into(),
                    message,
                }])
        }
        PolicyTransactionError::ExplicitConfirmationRequired => NodeProblem::new(
            NodeProblemCode::InvalidRequest,
            "高风险权限扩大必须显式确认后才能应用",
        )
        .with_message_key("policy.error.explicit_confirmation_required")
        .with_param("confirmation_required", "true"),
        PolicyTransactionError::RevisionNotFound(revision) => {
            NodeProblem::new(NodeProblemCode::NotFound, "目标策略 revision 不存在")
                .with_message_key("policy.error.target_revision_not_found")
                .with_param("target_revision", revision.to_string())
        }
        PolicyTransactionError::Persistence(details) => {
            tracing::error!(%details, "策略事务持久化失败，旧策略保持有效");
            NodeProblem::new(
                NodeProblemCode::Internal,
                "策略持久化失败，旧 revision 保持不变",
            )
            .with_message_key("policy.error.persistence_failed")
        }
    };
    NodeCommandResult::rejected(request_id, problem)
}

async fn get_policy(state: &NodeStateStore, request_id: u64) -> NodeCommandResult {
    NodeCommandResult::completed(
        request_id,
        NodeCommandOutcome::Policy(state.policy_current().await),
    )
}

async fn preview_policy(
    state: &NodeStateStore,
    store: &PolicyTransactionStore,
    request_id: u64,
    command: super::NodePreviewPolicyCommand,
) -> NodeCommandResult {
    let fallback = policy_fallback(state).await;
    let store = store.clone();
    match tokio::task::spawn_blocking(move || {
        store.preview(&fallback, command.expected_revision, command.candidate)
    })
    .await
    {
        Ok(Ok(preview)) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::PolicyPreview(Box::new(preview)),
        ),
        Ok(Err(error)) => policy_transaction_rejection(request_id, error),
        Err(error) => policy_transaction_rejection(
            request_id,
            PolicyTransactionError::Persistence(format!("策略预览任务异常终止: {error}")),
        ),
    }
}

async fn preview_policy_rollback(
    state: &NodeStateStore,
    store: &PolicyTransactionStore,
    request_id: u64,
    command: super::NodePreviewPolicyRollbackCommand,
) -> NodeCommandResult {
    let fallback = policy_fallback(state).await;
    let store = store.clone();
    match tokio::task::spawn_blocking(move || {
        store.preview_rollback(
            &fallback,
            command.expected_revision,
            command.target_revision,
        )
    })
    .await
    {
        Ok(Ok(preview)) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::PolicyPreview(Box::new(preview)),
        ),
        Ok(Err(error)) => policy_transaction_rejection(request_id, error),
        Err(error) => policy_transaction_rejection(
            request_id,
            PolicyTransactionError::Persistence(format!("策略回滚预览任务异常终止: {error}")),
        ),
    }
}

async fn authoritative_policy_snapshot(
    store: &PolicyTransactionStore,
    fallback: &PolicySnapshot,
    result_snapshot: &PolicySnapshot,
) -> PolicySnapshot {
    let store = store.clone();
    let fallback = fallback.clone();
    match tokio::task::spawn_blocking(move || store.current_snapshot(&fallback)).await {
        Ok(Ok(snapshot)) => snapshot,
        Ok(Err(error)) => {
            tracing::warn!(%error, "策略已提交但读取最新权威快照失败，先发布本次提交快照");
            result_snapshot.clone()
        }
        Err(error) => {
            tracing::warn!(%error, "策略已提交但权威快照任务异常，先发布本次提交快照");
            result_snapshot.clone()
        }
    }
}

async fn apply_policy(
    state: &NodeStateStore,
    store: &PolicyTransactionStore,
    policy_gate: &Mutex<()>,
    request_id: u64,
    command: super::NodeApplyPolicyCommand,
    actor: String,
    source: String,
) -> NodeCommandResult {
    let _guard = policy_gate.lock().await;
    let fallback = policy_fallback(state).await;
    let authoritative_store = store.clone();
    let store = store.clone();
    match tokio::task::spawn_blocking(move || {
        store.apply(
            &fallback,
            command.expected_revision,
            command.candidate,
            &command.network_ids,
            command.includes_local_policy,
            command.confirm_privilege_expansion,
            &actor,
            &source,
        )
    })
    .await
    {
        Ok(Ok(result)) => {
            if !result.no_op {
                let fallback = policy_fallback(state).await;
                let snapshot = authoritative_policy_snapshot(
                    &authoritative_store,
                    &fallback,
                    &result.snapshot,
                )
                .await;
                publish_policy_current(
                    state,
                    PolicyCurrent {
                        revision: result.revision,
                        snapshot,
                    },
                )
                .await;
            }
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::PolicyApplied(Box::new(result)),
            )
        }
        Ok(Err(error)) => policy_transaction_rejection(request_id, error),
        Err(error) => policy_transaction_rejection(
            request_id,
            PolicyTransactionError::Persistence(format!("策略应用任务异常终止: {error}")),
        ),
    }
}

async fn rollback_policy(
    state: &NodeStateStore,
    store: &PolicyTransactionStore,
    policy_gate: &Mutex<()>,
    request_id: u64,
    command: super::NodeRollbackPolicyCommand,
    actor: String,
    source: String,
) -> NodeCommandResult {
    let _guard = policy_gate.lock().await;
    let fallback = policy_fallback(state).await;
    let authoritative_store = store.clone();
    let store = store.clone();
    match tokio::task::spawn_blocking(move || {
        store.rollback(
            &fallback,
            command.expected_revision,
            command.target_revision,
            &command.network_ids,
            command.includes_local_policy,
            command.confirm_privilege_expansion,
            &actor,
            &source,
        )
    })
    .await
    {
        Ok(Ok(result)) => {
            let fallback = policy_fallback(state).await;
            let snapshot =
                authoritative_policy_snapshot(&authoritative_store, &fallback, &result.snapshot)
                    .await;
            publish_policy_current(
                state,
                PolicyCurrent {
                    revision: result.revision,
                    snapshot,
                },
            )
            .await;
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::PolicyRolledBack(Box::new(result)),
            )
        }
        Ok(Err(error)) => policy_transaction_rejection(request_id, error),
        Err(error) => policy_transaction_rejection(
            request_id,
            PolicyTransactionError::Persistence(format!("策略回滚任务异常终止: {error}")),
        ),
    }
}

async fn policy_history(
    state: &NodeStateStore,
    store: &PolicyTransactionStore,
    request_id: u64,
) -> NodeCommandResult {
    let fallback = policy_fallback(state).await;
    let store = store.clone();
    match tokio::task::spawn_blocking(move || store.history_snapshot(&fallback)).await {
        Ok(Ok(history)) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::PolicyHistory(Box::new(history)),
        ),
        Ok(Err(error)) => policy_transaction_rejection(request_id, error),
        Err(error) => policy_transaction_rejection(
            request_id,
            PolicyTransactionError::Persistence(format!("读取策略历史任务异常终止: {error}")),
        ),
    }
}

async fn ensure_traffic_policy_recovered(
    state: &NodeStateStore,
    store: &TrafficPolicyTransactionStore,
    runtime: &NetworkRuntimeManager,
    recovered: &AtomicBool,
    embedded: bool,
) -> std::result::Result<
    Option<crate::traffic_policy_transaction::TrafficPolicyCurrent>,
    TrafficPolicyTransactionError,
> {
    let snapshot = state.snapshot().await;
    if snapshot.identity.is_none() {
        return Ok(None);
    }
    let fallback = fallback_traffic_policy(&snapshot)?;
    if !recovered.load(Ordering::Acquire) {
        let store_clone = store.clone();
        let fallback_clone = fallback.clone();
        let adapter = ProductionTrafficPolicyRuntimeAdapter::new(
            runtime.clone(),
            tokio::runtime::Handle::current(),
        );
        let recovery = tokio::task::spawn_blocking(move || {
            store_clone.recover_pending(&fallback_clone, &adapter)
        })
        .await
        .map_err(|error| TrafficPolicyTransactionError::Persistence(error.to_string()))??;
        if let Some(tx_id) = recovery.transaction_id.as_deref() {
            tracing::warn!(
                transaction_id = tx_id,
                rolled_back_to = ?recovery.rolled_back_to_revision,
                "已恢复未完成的流量策略事务"
            );
        }
        let store_clone = store.clone();
        let fallback_clone = fallback.clone();
        let current = tokio::task::spawn_blocking(move || store_clone.current(&fallback_clone))
            .await
            .map_err(|error| TrafficPolicyTransactionError::Persistence(error.to_string()))??;
        if !embedded {
            let installed = match runtime.apply_traffic_policy(current.policy.clone()).await {
                Ok(()) => {
                    runtime
                        .verify_traffic_policy(current.revision, current.content_hash.clone())
                        .await
                }
                Err(error) => Err(error),
            };
            if let Err(error) = installed {
                let reason_code = format!("runtime_sync.{}", error.message_key());
                let workflow = TrafficRoutingWorkflowState::Stale {
                    revision: current.revision,
                    reason_code: reason_code.clone(),
                };
                if snapshot
                    .traffic_routing_page
                    .as_ref()
                    .map(|page| &page.workflow)
                    != Some(&workflow)
                {
                    tracing::warn!(revision = current.revision, %error, "已保存的流量设置尚未在运行时生效");
                }
                publish_traffic_routing_page(state, runtime, &current.policy, workflow, embedded)
                    .await;
                return Err(TrafficPolicyTransactionError::RuntimeFailed {
                    stage: "startup_sync".into(),
                    reason_code,
                    message: error.to_string(),
                });
            }
        }
        recovered.store(true, Ordering::Release);
        return Ok(Some(current));
    }

    let store_clone = store.clone();
    let current = tokio::task::spawn_blocking(move || store_clone.current(&fallback))
        .await
        .map_err(|error| TrafficPolicyTransactionError::Persistence(error.to_string()))??;
    Ok(Some(current))
}

async fn publish_traffic_routing_page(
    state: &NodeStateStore,
    runtime: &NetworkRuntimeManager,
    policy: &fuckipv6_common::domain::TrafficPolicy,
    workflow: TrafficRoutingWorkflowState,
    embedded: bool,
) {
    let observation = if embedded {
        fuckipv6_common::domain::TrafficRoutingObservation::unavailable(
            OBSERVATION_UNAVAILABLE_REASON,
        )
    } else {
        runtime.traffic_policy_observation().await
    };
    let snapshot = state.snapshot().await;
    match build_traffic_routing_page_model(&snapshot, policy, workflow, observation, embedded) {
        Ok(page) => {
            if snapshot.traffic_routing_page.as_ref() == Some(&page) {
                return;
            }
            state
                .update(|current| {
                    current.traffic_routing_page = Some(page);
                })
                .await;
        }
        Err(error) => {
            tracing::warn!(%error, "构建权威流量路由页面投影失败，保留上一份视图");
        }
    }
}

fn loaded_traffic_workflow(revision: u64, embedded: bool) -> TrafficRoutingWorkflowState {
    if embedded {
        return TrafficRoutingWorkflowState::Stale {
            revision,
            reason_code: "runtime_not_available".into(),
        };
    }
    TrafficRoutingWorkflowState::Applied { revision }
}

async fn refresh_traffic_policy_state(
    state: &NodeStateStore,
    store: &TrafficPolicyTransactionStore,
    runtime: &NetworkRuntimeManager,
    recovered: &AtomicBool,
    embedded: bool,
) -> std::result::Result<(), TrafficPolicyTransactionError> {
    let Some(current) =
        ensure_traffic_policy_recovered(state, store, runtime, recovered, embedded).await?
    else {
        return Ok(());
    };
    publish_traffic_routing_page(
        state,
        runtime,
        &current.policy,
        loaded_traffic_workflow(current.revision, embedded),
        embedded,
    )
    .await;
    Ok(())
}

fn traffic_policy_transaction_rejection(
    request_id: u64,
    error: TrafficPolicyTransactionError,
) -> NodeCommandResult {
    let problem = match error {
        TrafficPolicyTransactionError::RevisionConflict { expected, current } => {
            NodeProblem::new(NodeProblemCode::Conflict, "流量策略已被其他操作修改")
                .with_message_key("traffic_policy.error.revision_conflict")
                .with_param("expected_revision", expected.to_string())
                .with_param("current_revision", current.to_string())
                .with_revision_conflict(expected, current)
        }
        TrafficPolicyTransactionError::InvalidCandidate(message) => {
            NodeProblem::new(NodeProblemCode::InvalidRequest, "流量策略候选校验失败")
                .with_message_key("traffic_policy.error.invalid_candidate")
                .with_validation_issues(vec![NodeValidationIssue {
                    path: "draft".into(),
                    code: "invalid_candidate".into(),
                    message,
                }])
        }
        TrafficPolicyTransactionError::PermissionDenied {
            reason_code,
            message,
        } => NodeProblem::new(NodeProblemCode::PermissionDenied, message)
            .with_message_key("error.permission_denied")
            .with_param("reason_code", reason_code),
        TrafficPolicyTransactionError::InvalidAuthorization(message) => {
            NodeProblem::new(NodeProblemCode::InvalidRequest, message)
                .with_message_key("error.invalid_request")
        }
        TrafficPolicyTransactionError::MissingTarget { kind, id } => NodeProblem::new(
            NodeProblemCode::NotFound,
            format!("流量策略目标不存在: {kind} [{id}]"),
        )
        .with_message_key("traffic_policy.error.missing_target")
        .with_param("target_kind", kind)
        .with_param("target_id", id),
        TrafficPolicyTransactionError::CapabilityUnavailable(message) => {
            NodeProblem::new(NodeProblemCode::Unsupported, message)
                .with_message_key("error.capability_unavailable")
        }
        TrafficPolicyTransactionError::RevisionNotFound(revision) => {
            NodeProblem::new(NodeProblemCode::NotFound, "目标流量策略 revision 不存在")
                .with_message_key("traffic_policy.error.target_revision_not_found")
                .with_param("target_revision", revision.to_string())
        }
        TrafficPolicyTransactionError::RecoveryRequired(transaction_id) => NodeProblem::new(
            NodeProblemCode::Conflict,
            "存在未完成的流量策略事务，需要先完成恢复后才能继续操作",
        )
        .with_message_key("traffic_policy.error.recovery_required")
        .with_param("transaction_id", transaction_id),
        TrafficPolicyTransactionError::RuntimeFailed {
            stage,
            reason_code,
            message,
        } => NodeProblem::new(NodeProblemCode::Unavailable, message)
            .with_message_key("traffic_policy.error.runtime_failed")
            .with_param("stage", stage)
            .with_param("reason_code", reason_code)
            .retryable(true),
        TrafficPolicyTransactionError::CompensationFailed(details) => {
            tracing::error!(%details, "流量策略运行时补偿失败，保留待恢复日志");
            NodeProblem::new(
                NodeProblemCode::Internal,
                "流量策略运行时应用与自动补偿均失败，请检查节点诊断后重试恢复",
            )
            .with_message_key("traffic_policy.error.compensation_failed")
            .with_param("original_stage", details.original_stage)
            .with_param("rollback_stage", details.rollback_stage)
        }
        TrafficPolicyTransactionError::Persistence(details) => {
            tracing::error!(%details, "流量策略持久化失败，旧策略保持有效");
            NodeProblem::new(
                NodeProblemCode::Internal,
                "流量策略持久化失败，旧 revision 保持不变",
            )
            .with_message_key("traffic_policy.error.persistence_failed")
        }
    };
    NodeCommandResult::rejected(request_id, problem)
}

async fn get_traffic_policy(
    state: &NodeStateStore,
    store: &TrafficPolicyTransactionStore,
    runtime: &NetworkRuntimeManager,
    gate: &Mutex<()>,
    recovered: &AtomicBool,
    embedded: bool,
    request_id: u64,
) -> NodeCommandResult {
    let _guard = gate.lock().await;
    match ensure_traffic_policy_recovered(state, store, runtime, recovered, embedded).await {
        Ok(Some(current)) => {
            publish_traffic_routing_page(
                state,
                runtime,
                &current.policy,
                loaded_traffic_workflow(current.revision, embedded),
                embedded,
            )
            .await;
            NodeCommandResult::completed(request_id, NodeCommandOutcome::TrafficPolicy(current))
        }
        Ok(None) => traffic_policy_transaction_rejection(
            request_id,
            TrafficPolicyTransactionError::CapabilityUnavailable(
                "节点身份尚未初始化，无法读取流量策略".into(),
            ),
        ),
        Err(error) => traffic_policy_transaction_rejection(request_id, error),
    }
}

#[allow(clippy::too_many_arguments)]
async fn preview_traffic_policy(
    state: &NodeStateStore,
    store: &TrafficPolicyTransactionStore,
    runtime: &NetworkRuntimeManager,
    gate: &Mutex<()>,
    recovered: &AtomicBool,
    embedded: bool,
    request_id: u64,
    command: super::NodePreviewTrafficPolicyCommand,
) -> NodeCommandResult {
    let _guard = gate.lock().await;
    if let Err(error) =
        ensure_traffic_policy_recovered(state, store, runtime, recovered, embedded).await
    {
        return traffic_policy_transaction_rejection(request_id, error);
    }
    let snapshot = state.snapshot().await;
    let fallback = match fallback_traffic_policy(&snapshot) {
        Ok(policy) => policy,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };
    let context = match validation_context_from_snapshot(&snapshot) {
        Ok(context) => context,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };
    let candidate_check = match command.draft.candidate(1) {
        Ok(candidate) => candidate,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };
    if let Err(error) = validate_supported_runtime_matchers(&candidate_check) {
        return traffic_policy_transaction_rejection(request_id, error);
    }
    let store = store.clone();
    match tokio::task::spawn_blocking(move || {
        store.preview(
            &fallback,
            command.expected_revision,
            command.draft,
            &context,
        )
    })
    .await
    {
        Ok(Ok(preview)) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::TrafficPolicyPreview(Box::new(preview)),
        ),
        Ok(Err(error)) => traffic_policy_transaction_rejection(request_id, error),
        Err(error) => traffic_policy_transaction_rejection(
            request_id,
            TrafficPolicyTransactionError::Persistence(format!(
                "流量策略预览任务异常终止: {error}"
            )),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn preview_traffic_policy_rollback(
    state: &NodeStateStore,
    store: &TrafficPolicyTransactionStore,
    runtime: &NetworkRuntimeManager,
    gate: &Mutex<()>,
    recovered: &AtomicBool,
    embedded: bool,
    request_id: u64,
    command: super::NodePreviewTrafficPolicyRollbackCommand,
) -> NodeCommandResult {
    let _guard = gate.lock().await;
    if let Err(error) =
        ensure_traffic_policy_recovered(state, store, runtime, recovered, embedded).await
    {
        return traffic_policy_transaction_rejection(request_id, error);
    }
    let snapshot = state.snapshot().await;
    let fallback = match fallback_traffic_policy(&snapshot) {
        Ok(policy) => policy,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };
    let context = match validation_context_from_snapshot(&snapshot) {
        Ok(context) => context,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };
    let store = store.clone();
    match tokio::task::spawn_blocking(move || {
        store.preview_rollback(
            &fallback,
            command.expected_revision,
            command.target_revision,
            &context,
        )
    })
    .await
    {
        Ok(Ok(preview)) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::TrafficPolicyPreview(Box::new(preview)),
        ),
        Ok(Err(error)) => traffic_policy_transaction_rejection(request_id, error),
        Err(error) => traffic_policy_transaction_rejection(
            request_id,
            TrafficPolicyTransactionError::Persistence(format!(
                "流量策略回滚预览任务异常终止: {error}"
            )),
        ),
    }
}

fn candidate_requires_risk_confirmation(
    candidate: &fuckipv6_common::domain::TrafficPolicy,
) -> bool {
    if candidate.failure_policy.direct_fallback.is_some() {
        return true;
    }
    candidate
        .risk_report()
        .map(|reports| {
            reports
                .iter()
                .any(|report| report.enabled && !report.risks.is_empty())
        })
        .unwrap_or(true)
}

#[allow(clippy::too_many_arguments)]
async fn apply_traffic_policy(
    state: &NodeStateStore,
    store: &TrafficPolicyTransactionStore,
    runtime: &NetworkRuntimeManager,
    gate: &Mutex<()>,
    recovered: &AtomicBool,
    embedded: bool,
    request_id: u64,
    command: super::NodeApplyTrafficPolicyCommand,
    actor: String,
    source: String,
) -> NodeCommandResult {
    let _guard = gate.lock().await;
    let current =
        match ensure_traffic_policy_recovered(state, store, runtime, recovered, embedded).await {
            Ok(Some(current)) => current,
            Ok(None) => {
                return traffic_policy_transaction_rejection(
                    request_id,
                    TrafficPolicyTransactionError::CapabilityUnavailable(
                        "节点身份尚未初始化，无法应用流量策略".into(),
                    ),
                );
            }
            Err(error) => return traffic_policy_transaction_rejection(request_id, error),
        };
    let snapshot = state.snapshot().await;
    let fallback = match fallback_traffic_policy(&snapshot) {
        Ok(policy) => policy,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };
    let context = match validation_context_from_snapshot(&snapshot) {
        Ok(context) => context,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };
    let candidate_check = match command.draft.candidate(current.revision.saturating_add(1)) {
        Ok(candidate) => candidate,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };
    if let Err(error) = validate_supported_runtime_matchers(&candidate_check) {
        return traffic_policy_transaction_rejection(request_id, error);
    }
    if candidate_requires_risk_confirmation(&candidate_check) && !command.confirm_risk {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(
                NodeProblemCode::InvalidRequest,
                "包含广范围规则或显式直连回退的流量策略必须显式确认风险后才能应用",
            )
            .with_message_key("traffic_policy.error.risk_confirmation_required")
            .with_param("confirm_risk", "required"),
        );
    }

    let store_clone = store.clone();
    let authorization = TrafficPolicyAuthorization::allowed(actor, source);
    let adapter = ProductionTrafficPolicyRuntimeAdapter::new(
        runtime.clone(),
        tokio::runtime::Handle::current(),
    );
    let expected_revision = command.expected_revision;
    let candidate_revision = current.revision.saturating_add(1);
    match tokio::task::spawn_blocking(move || {
        store_clone.apply(
            &fallback,
            expected_revision,
            command.draft,
            &context,
            &authorization,
            &adapter,
        )
    })
    .await
    {
        Ok(Ok(result)) => {
            publish_traffic_routing_page(
                state,
                runtime,
                &result.policy,
                TrafficRoutingWorkflowState::Applied {
                    revision: result.revision,
                },
                embedded,
            )
            .await;
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::TrafficPolicyApplied(Box::new(result)),
            )
        }
        Ok(Err(error)) => {
            if let TrafficPolicyTransactionError::RuntimeFailed {
                ref stage,
                ref reason_code,
                ..
            } = error
            {
                publish_traffic_routing_page(
                    state,
                    runtime,
                    &current.policy,
                    TrafficRoutingWorkflowState::Failed {
                        base_revision: current.revision,
                        candidate_revision,
                        stage: stage.clone(),
                        reason_code: reason_code.clone(),
                    },
                    embedded,
                )
                .await;
            }
            traffic_policy_transaction_rejection(request_id, error)
        }
        Err(error) => traffic_policy_transaction_rejection(
            request_id,
            TrafficPolicyTransactionError::Persistence(format!(
                "流量策略应用任务异常终止: {error}"
            )),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn rollback_traffic_policy(
    state: &NodeStateStore,
    store: &TrafficPolicyTransactionStore,
    runtime: &NetworkRuntimeManager,
    gate: &Mutex<()>,
    recovered: &AtomicBool,
    embedded: bool,
    request_id: u64,
    command: super::NodeRollbackTrafficPolicyCommand,
    actor: String,
    source: String,
) -> NodeCommandResult {
    let _guard = gate.lock().await;
    let current =
        match ensure_traffic_policy_recovered(state, store, runtime, recovered, embedded).await {
            Ok(Some(current)) => current,
            Ok(None) => {
                return traffic_policy_transaction_rejection(
                    request_id,
                    TrafficPolicyTransactionError::CapabilityUnavailable(
                        "节点身份尚未初始化，无法回滚流量策略".into(),
                    ),
                );
            }
            Err(error) => return traffic_policy_transaction_rejection(request_id, error),
        };
    let snapshot = state.snapshot().await;
    let fallback = match fallback_traffic_policy(&snapshot) {
        Ok(policy) => policy,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };
    let context = match validation_context_from_snapshot(&snapshot) {
        Ok(context) => context,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };

    let preview_store = store.clone();
    let preview_fallback = fallback.clone();
    let preview_context = context.clone();
    let preview = match tokio::task::spawn_blocking(move || {
        preview_store.preview_rollback(
            &preview_fallback,
            command.expected_revision,
            command.target_revision,
            &preview_context,
        )
    })
    .await
    {
        Ok(Ok(preview)) => preview,
        Ok(Err(error)) => return traffic_policy_transaction_rejection(request_id, error),
        Err(error) => {
            return traffic_policy_transaction_rejection(
                request_id,
                TrafficPolicyTransactionError::Persistence(format!(
                    "流量策略回滚预检任务异常终止: {error}"
                )),
            );
        }
    };
    if let Err(error) = validate_supported_runtime_matchers(&preview.candidate) {
        return traffic_policy_transaction_rejection(request_id, error);
    }
    if candidate_requires_risk_confirmation(&preview.candidate) && !command.confirm_risk {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(
                NodeProblemCode::InvalidRequest,
                "回滚目标包含广范围规则或显式直连回退，必须显式确认风险后才能执行",
            )
            .with_message_key("traffic_policy.error.risk_confirmation_required")
            .with_param("confirm_risk", "required"),
        );
    }

    let store_clone = store.clone();
    let authorization = TrafficPolicyAuthorization::allowed(actor, source);
    let adapter = ProductionTrafficPolicyRuntimeAdapter::new(
        runtime.clone(),
        tokio::runtime::Handle::current(),
    );
    let candidate_revision = current.revision.saturating_add(1);
    match tokio::task::spawn_blocking(move || {
        store_clone.rollback(
            &fallback,
            command.expected_revision,
            command.target_revision,
            &context,
            &authorization,
            &adapter,
        )
    })
    .await
    {
        Ok(Ok(result)) => {
            publish_traffic_routing_page(
                state,
                runtime,
                &result.policy,
                TrafficRoutingWorkflowState::Applied {
                    revision: result.revision,
                },
                embedded,
            )
            .await;
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::TrafficPolicyRolledBack(Box::new(result)),
            )
        }
        Ok(Err(error)) => {
            if let TrafficPolicyTransactionError::RuntimeFailed {
                ref stage,
                ref reason_code,
                ..
            } = error
            {
                publish_traffic_routing_page(
                    state,
                    runtime,
                    &current.policy,
                    TrafficRoutingWorkflowState::Failed {
                        base_revision: current.revision,
                        candidate_revision,
                        stage: stage.clone(),
                        reason_code: reason_code.clone(),
                    },
                    embedded,
                )
                .await;
            }
            traffic_policy_transaction_rejection(request_id, error)
        }
        Err(error) => traffic_policy_transaction_rejection(
            request_id,
            TrafficPolicyTransactionError::Persistence(format!(
                "流量策略回滚任务异常终止: {error}"
            )),
        ),
    }
}

async fn traffic_policy_history(
    state: &NodeStateStore,
    store: &TrafficPolicyTransactionStore,
    runtime: &NetworkRuntimeManager,
    gate: &Mutex<()>,
    recovered: &AtomicBool,
    embedded: bool,
    request_id: u64,
) -> NodeCommandResult {
    let _guard = gate.lock().await;
    if let Err(error) =
        ensure_traffic_policy_recovered(state, store, runtime, recovered, embedded).await
    {
        return traffic_policy_transaction_rejection(request_id, error);
    }
    let snapshot = state.snapshot().await;
    let fallback = match fallback_traffic_policy(&snapshot) {
        Ok(policy) => policy,
        Err(error) => return traffic_policy_transaction_rejection(request_id, error),
    };
    let store = store.clone();
    match tokio::task::spawn_blocking(move || store.history_snapshot(&fallback)).await {
        Ok(Ok(history)) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::TrafficPolicyHistory(Box::new(history)),
        ),
        Ok(Err(error)) => traffic_policy_transaction_rejection(request_id, error),
        Err(error) => traffic_policy_transaction_rejection(
            request_id,
            TrafficPolicyTransactionError::Persistence(format!(
                "读取流量策略历史任务异常终止: {error}"
            )),
        ),
    }
}

fn coordinator_now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().try_into().unwrap_or(u64::MAX))
        .unwrap_or_default()
}

fn embedded_service_rejection(
    request_id: u64,
    network_name: &str,
    error: crate::symmetric::EmbeddedServiceError,
) -> NodeCommandResult {
    use crate::symmetric::EmbeddedServiceError;

    let (code, retryable, reason_code) = match &error {
        EmbeddedServiceError::InvalidRequest(_) => (NodeProblemCode::InvalidRequest, false, None),
        EmbeddedServiceError::NotFound(_) => (NodeProblemCode::NotFound, false, None),
        EmbeddedServiceError::PersistenceFailed { .. }
        | EmbeddedServiceError::OperationFailed { .. }
        | EmbeddedServiceError::ActorClosed => (NodeProblemCode::Unavailable, true, None),
        EmbeddedServiceError::AlreadyRunning(_)
        | EmbeddedServiceError::StartFailed { .. }
        | EmbeddedServiceError::StopFailed { .. }
        | EmbeddedServiceError::ShutdownFailed { .. } => (NodeProblemCode::Unavailable, true, None),
        EmbeddedServiceError::RelayStartFailed { reason_code, .. }
        | EmbeddedServiceError::RelayStopFailed { reason_code, .. } => match *reason_code {
            "relay.start.platform_unsupported" => {
                (NodeProblemCode::Unsupported, false, Some(*reason_code))
            }
            "relay.start.permission_denied" => {
                (NodeProblemCode::PermissionDenied, false, Some(*reason_code))
            }
            _ => (NodeProblemCode::Unavailable, true, Some(*reason_code)),
        },
    };
    let message = match &error {
        EmbeddedServiceError::NotFound(_) => {
            format!("当前节点未托管网络「{network_name}」的协调服务，请在托管该网络的节点上执行此操作")
        }
        _ => error.to_string(),
    };
    let mut problem = NodeProblem::new(code, message)
        .for_network(network_name)
        .retryable(retryable);
    if let Some(reason_code) = reason_code {
        problem = problem.with_param("reason", reason_code);
    }
    NodeCommandResult::rejected(request_id, problem)
}

async fn start_runtime_networks(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    selection: super::NodeNetworkSelection,
) -> NodeCommandResult {
    match runtime.start_selection(selection).await {
        Ok(summary) if summary.requested == 0 => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::Completed {
                message: "没有需要启动的网络".into(),
            },
        ),
        Ok(summary) if !summary.failed.is_empty() => {
            NodeCommandResult::rejected(request_id, start_failure_problem(&summary, "启动网络失败"))
        }
        Ok(summary) => completed_summary(request_id, summary, "启动网络"),
        Err(error) => runtime_rejection(request_id, error),
    }
}

async fn start_runtime_node(runtime: &NetworkRuntimeManager, request_id: u64) -> NodeCommandResult {
    match runtime.start_node().await {
        Ok(summary) if !summary.failed.is_empty() => {
            NodeCommandResult::rejected(request_id, start_failure_problem(&summary, "启动节点失败"))
        }
        Ok(summary) => completed_summary(request_id, summary, "启动节点"),
        Err(error) => runtime_rejection(request_id, error),
    }
}

async fn stop_runtime_node(runtime: &NetworkRuntimeManager, request_id: u64) -> NodeCommandResult {
    match runtime.stop_node().await {
        Ok(summary) if summary.is_success() => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::Completed {
                message: summary.message(),
            },
        ),
        Ok(summary) => NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::Unavailable, summary.message()).retryable(true),
        ),
        Err(error) => runtime_rejection(request_id, error),
    }
}

async fn restart_runtime_node(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
) -> NodeCommandResult {
    match runtime.restart_node().await {
        Ok(summary) if summary.failed.is_empty() => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::Completed {
                message: summary.message(),
            },
        ),
        Ok(summary) => NodeCommandResult::rejected(request_id, restart_failure_problem(&summary)),
        Err(error) => runtime_rejection(request_id, error),
    }
}

async fn diagnostics_runtime(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    cancel: Option<watch::Receiver<bool>>,
) -> NodeCommandResult {
    let result = match cancel {
        Some(cancel) => runtime.diagnostics_cancellable(cancel).await,
        None => runtime.diagnostics().await,
    };
    match result {
        Ok(diagnostics) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::Diagnostics(Box::new(diagnostics)),
        ),
        Err(error) => runtime_rejection(request_id, error),
    }
}

async fn cleanup_runtime_residuals(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    networks: Vec<String>,
    all: bool,
) -> NodeCommandResult {
    match runtime.cleanup_residuals(networks, all).await {
        Ok(summary) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::Cleanup(summary.to_public_cleanup_result()),
        ),
        Err(error) => runtime_rejection(request_id, error),
    }
}

async fn create_runtime_network(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    command: super::NodeCreateNetworkCommand,
) -> NodeCommandResult {
    match runtime.create(command).await {
        Ok(result) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::NetworkCreated(super::NodeCreatedNetwork {
                network_name: result.network_name,
                network_id: result.network_id,
                public_key: result.public_key,
                owner_role: result.owner_role,
                config_saved: result.config_saved,
                started: result.started,
                next_steps: result.next_steps,
                invitation_ticket: result.ticket,
            }),
        ),
        Err(error) => runtime_rejection(request_id, error),
    }
}

fn discovery_command_result(
    request_id: u64,
    result: Result<NodeDiscoveryIndexSnapshot, DiscoveryIndexError>,
) -> NodeCommandResult {
    match result {
        Ok(snapshot) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::Completed {
                message: format!(
                    "发现索引状态: {}；已验证记录: {}；数据面受影响: {}",
                    snapshot.state.as_str(),
                    snapshot.records.len(),
                    snapshot.data_plane_affected
                ),
            },
        ),
        Err(error) => NodeCommandResult::rejected(request_id, discovery_problem(error)),
    }
}

fn discovery_problem(error: DiscoveryIndexError) -> NodeProblem {
    let code = match error.category {
        NodeDiscoveryIndexErrorCategory::Unsupported
        | NodeDiscoveryIndexErrorCategory::IncompatibleVersion => NodeProblemCode::Unsupported,
        NodeDiscoveryIndexErrorCategory::Rejected | NodeDiscoveryIndexErrorCategory::Signature => {
            NodeProblemCode::InvalidRequest
        }
        NodeDiscoveryIndexErrorCategory::Storage => NodeProblemCode::Internal,
        NodeDiscoveryIndexErrorCategory::Cancelled => NodeProblemCode::Cancelled,
        NodeDiscoveryIndexErrorCategory::Offline
        | NodeDiscoveryIndexErrorCategory::Timeout
        | NodeDiscoveryIndexErrorCategory::Tls
        | NodeDiscoveryIndexErrorCategory::PartialCorruption
        | NodeDiscoveryIndexErrorCategory::InvalidResponse
        | NodeDiscoveryIndexErrorCategory::Server => NodeProblemCode::Unavailable,
    };
    NodeProblem::new(
        code,
        format!("发现索引请求失败: {}", error.category.as_str()),
    )
    .with_message_key(error.message_key())
    .with_param("discovery_error", error.category.as_str())
    .retryable(error.retryable())
}

async fn preview_discovery_join(
    discovery: &DiscoveryIndexManager,
    state: &NodeStateStore,
    configs: Option<&ConfigManager>,
    request_id: u64,
    network_id: String,
) -> NodeCommandResult {
    let already_member = join_membership_exists(state, configs, &network_id).await;
    let mut preview = match discovery
        .preview_join_record(&network_id, already_member)
        .await
    {
        Ok(preview) => preview,
        Err(error) => return NodeCommandResult::rejected(request_id, discovery_problem(error)),
    };
    let snapshot = state.snapshot().await;
    apply_local_join_capabilities(&mut preview, &snapshot);
    NodeCommandResult::completed(
        request_id,
        NodeCommandOutcome::NetworkJoinPreview(Box::new(preview)),
    )
}

fn apply_local_join_capabilities(
    preview: &mut NodeNetworkJoinPreview,
    snapshot: &super::NodeSnapshot,
) {
    preview.locally_contributed_capabilities = snapshot
        .capabilities
        .capabilities
        .iter()
        .filter(|capability| capability.state.is_operational())
        .map(|capability| capability.kind)
        .collect();
    preview.local_exit_available = snapshot.exit_node_capabilities.supported;
    preview.local_exit_enabled = snapshot.local_exit.owner_exit_enabled;
    if preview.exit_contribution_mode.requires_join_commitment() && !preview.local_exit_available {
        preview.can_join = false;
        preview.blocked_reason_key = Some("join.error.exit_capability_required".into());
    }
}

async fn join_membership_exists(
    state: &NodeStateStore,
    configs: Option<&ConfigManager>,
    network_id: &str,
) -> bool {
    if state
        .snapshot()
        .await
        .memberships
        .iter()
        .any(|membership| membership.network_id == network_id)
    {
        return true;
    }
    if let Some(configs) = configs {
        let configs = configs.clone();
        let network_id = network_id.to_owned();
        if tokio::task::spawn_blocking(move || {
            configs
                .joined_membership(&network_id)
                .ok()
                .flatten()
                .is_some()
        })
        .await
        .unwrap_or(false)
        {
            return true;
        }
    }
    configs.is_some_and(|configs| {
        configs.list_networks().is_ok_and(|networks| {
            networks
                .iter()
                .any(|network| network.network_id.as_deref() == Some(network_id))
        })
    })
}

fn join_target_from_record(
    record: &fuckipv6_common::domain::NetworkDiscoveryRecord,
) -> Option<String> {
    record
        .document
        .endpoints
        .iter()
        .find(|endpoint| {
            endpoint.transport == fuckipv6_common::domain::DiscoveryTransport::Websocket
        })
        .map(|endpoint| {
            let host = endpoint.host.trim();
            let host = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            format!("ws://{host}:{}", endpoint.port)
        })
}

fn join_request_rejection(
    request_id: u64,
    message_key: &'static str,
    message: impl Into<String>,
) -> NodeCommandResult {
    NodeCommandResult::rejected(
        request_id,
        NodeProblem::new(NodeProblemCode::InvalidRequest, message).with_message_key(message_key),
    )
}

async fn approval_coordinator_url(
    discovery: Option<&DiscoveryIndexManager>,
    network_id: &NetworkId,
) -> Option<String> {
    let record = discovery?
        .approval_join_record(network_id.as_str())
        .await
        .ok()?;
    join_target_from_record(&record)
}

fn approval_join_request_from_record(
    record: &NetworkDiscoveryRecord,
    identity: &Identity,
    display_name: Option<String>,
    reason: String,
    now_unix_ms: u64,
) -> Result<JoinRequest, String> {
    let document = &record.document;
    let applicant_node_id = NodeId::from_public_key(&identity.public_key_bytes());
    let applicant = JoinApplicantProfile {
        node_id: applicant_node_id.clone(),
        display_name,
        public_key_fingerprint: Identity::public_key_fingerprint(&identity.public_key_bytes()),
    };
    let terms = MembershipTerms {
        network_policy_revision: document.policy_revision,
        privacy_policy_revision: document.privacy_policy_revision,
        exit_contribution: document.exit_contribution,
        exit_contribution_scope: document.exit_contribution_scope,
        exit_contribution_mode: document.exit_contribution_mode,
        member_limit: document.member_limit,
    };
    let grant_preview = JoinRequestGrantPreview {
        role: MembershipRole::Member,
        capabilities: document.capability_summary.clone(),
        exit_contribution: document.exit_contribution,
        exit_contribution_scope: document.exit_contribution_scope,
        exit_contribution_mode: document.exit_contribution_mode,
        file_access: document.capability_summary.contains(&CapabilityKind::File),
        grants_data_plane_access: true,
    };
    let submission_nonce = format!(
        "{}:{}",
        document.revision,
        blake3::hash(reason.as_bytes()).to_hex()
    );
    let request_id =
        JoinRequest::derived_id(&document.network_id, &applicant_node_id, &submission_nonce);
    let expires_at_unix_ms = now_unix_ms
        .saturating_add(JOIN_REQUEST_DEFAULT_EXPIRY_MS)
        .min(document.expires_at_unix_ms);
    JoinRequest::new(
        request_id,
        document.network_id.clone(),
        applicant,
        reason,
        terms,
        grant_preview,
        now_unix_ms,
        expires_at_unix_ms,
    )
    .map_err(|error| error.to_string())
}

fn apply_join_request_status(
    request: &mut JoinRequest,
    status: crate::signaling::client::JoinRequestStatusSnapshot,
    reason: Option<String>,
    now_unix_ms: u64,
) {
    request.state = status.state;
    request.revision = status.revision;
    request.updated_at_unix_ms = now_unix_ms;
    request.information_request = status.information_request;
    if let Some(reason) = reason {
        request.reason = Some(reason);
    }
    if request.state.is_terminal() {
        request.decided_at_unix_ms.get_or_insert(now_unix_ms);
        request.reason_retention_until_unix_ms.get_or_insert(
            now_unix_ms.saturating_add(fuckipv6_common::domain::JOIN_REQUEST_REASON_RETENTION_MS),
        );
    }
}

async fn create_invitation(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    command: super::NodeCreateInvitationCommand,
) -> NodeCommandResult {
    let network_id = command.network_id.clone();
    let request = InvitationCreateRequest::new(
        command.network_id,
        command.role,
        command.capabilities,
        command.max_uses,
        command.expires_in_ms,
    );
    match runtime.create_invitation(request).await {
        Ok(issued) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::InvitationCreated(Box::new(issued)),
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

async fn list_invitations(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    command: super::NodeListInvitationsCommand,
) -> NodeCommandResult {
    let network_id = command.network_id;
    match runtime.list_invitations(network_id.clone()).await {
        Ok(invitations) => {
            NodeCommandResult::completed(request_id, NodeCommandOutcome::Invitations(invitations))
        }
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

async fn get_invitation_status(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    command: super::NodeGetInvitationStatusCommand,
) -> NodeCommandResult {
    let network_id = command.network_id;
    match runtime
        .get_invitation_status(network_id.clone(), command.invitation_id)
        .await
    {
        Ok(invitation) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::InvitationStatus(Box::new(invitation)),
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

async fn revoke_invitation(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    command: super::NodeRevokeInvitationCommand,
) -> NodeCommandResult {
    let network_id = command.network_id;
    match runtime
        .revoke_invitation(
            network_id.clone(),
            command.invitation_id,
            command.expected_revision,
        )
        .await
    {
        Ok(invitation) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::InvitationRevoked(Box::new(invitation)),
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

async fn preview_invitation(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    command: super::NodePreviewInvitationCommand,
) -> NodeCommandResult {
    let network_id = command.network_id;
    match runtime
        .preview_invitation(network_id.clone(), command.coordinator_url, command.code)
        .await
    {
        Ok(preview) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::InvitationPreview(Box::new(preview)),
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

fn invitation_conflict(message: impl Into<String>, network_name: Option<&str>) -> NodeProblem {
    let mut problem = NodeProblem::new(NodeProblemCode::Conflict, message)
        .with_message_key("invitation.error.preview_changed")
        .retryable(false);
    if let Some(network_name) = network_name {
        problem = problem.for_network(network_name.to_owned());
    }
    problem
}

fn configured_network_conflicts_with_invitation(
    configured_network_id: Option<&str>,
    invitation_network_id: &NetworkId,
) -> bool {
    configured_network_id.is_some_and(|configured| configured != invitation_network_id.as_str())
}

fn exit_contribution_obligation_audit_value(
    obligation: ExitContributionObligation,
) -> &'static str {
    match obligation {
        ExitContributionObligation::Required => "required",
        ExitContributionObligation::NotRequired => "not_required",
    }
}

fn exit_contribution_mode_audit_value(mode: ExitContributionMode) -> &'static str {
    match mode {
        ExitContributionMode::Autonomous => "autonomous",
        ExitContributionMode::RequiredOnJoin => "required_on_join",
        ExitContributionMode::Disabled => "disabled",
        ExitContributionMode::ApprovalRequired => "approval_required",
    }
}

fn exit_contribution_scope_audit_value(scope: ExitContributionScope) -> &'static str {
    match scope {
        ExitContributionScope::NotApplicable => "not_applicable",
        ExitContributionScope::JoiningMembers => "joining_members",
        ExitContributionScope::AllMembers => "all_members",
    }
}

/// Enforce the two independent conditions for an Exit contribution obligation.
/// Network policy can require informed consent, but it can never manufacture
/// host capability or enable the local Exit service.
fn validate_exit_contribution_admission(
    snapshot: &super::NodeSnapshot,
    obligation: ExitContributionObligation,
    scope: ExitContributionScope,
    mode: ExitContributionMode,
    acknowledged: Option<bool>,
    network_name: &str,
) -> Result<(), NodeProblem> {
    if validate_exit_contribution_policy(obligation, scope, mode).is_err() {
        return Err(NodeProblem::new(
            NodeProblemCode::InvalidRequest,
            "Exit 贡献模式与兼容义务字段不一致",
        )
        .with_message_key("join.error.invalid_exit_contribution_policy")
        .with_param(
            "policy_exit_contribution_mode",
            exit_contribution_mode_audit_value(mode),
        )
        .with_param(
            "policy_exit_contribution",
            exit_contribution_obligation_audit_value(obligation),
        )
        .with_param(
            "policy_exit_contribution_scope",
            exit_contribution_scope_audit_value(scope),
        )
        .retryable(false)
        .for_network(network_name.to_owned()));
    }
    if !mode.requires_join_commitment() {
        return Ok(());
    }
    if !snapshot.exit_node_capabilities.supported {
        return Err(NodeProblem::new(
            NodeProblemCode::Unsupported,
            "当前节点不支持 Exit 能力，无法接受要求贡献 Exit 的网络",
        )
        .with_message_key("join.error.exit_capability_required")
        .with_param(
            "policy_exit_contribution",
            exit_contribution_obligation_audit_value(obligation),
        )
        .with_param(
            "policy_exit_contribution_scope",
            exit_contribution_scope_audit_value(scope),
        )
        .retryable(false)
        .for_network(network_name.to_owned()));
    }
    if acknowledged != Some(true) {
        return Err(NodeProblem::new(
            NodeProblemCode::InvalidRequest,
            "加入前必须单独确认 Exit 贡献用途、带宽、日志边界与关闭条件",
        )
        .with_message_key("join.error.exit_contribution_consent_required")
        .with_param(
            "policy_exit_contribution",
            exit_contribution_obligation_audit_value(obligation),
        )
        .with_param(
            "policy_exit_contribution_scope",
            exit_contribution_scope_audit_value(scope),
        )
        .retryable(false)
        .for_network(network_name.to_owned()));
    }
    Ok(())
}

/// Bind consent to the exact preview digest and independently verify every
/// security-relevant field before the credential is sent to the Coordinator.
fn validate_invitation_preview(
    request: &InvitationRedeemRequest,
    preview: &InvitationPreview,
    now_unix_ms: u64,
) -> Result<(), NodeProblem> {
    let computed = preview.compute_digest().map_err(|error| {
        invitation_conflict(
            format!("无法验证邀请预览摘要: {error}"),
            Some(&preview.network_name),
        )
    })?;
    if request.network_id != preview.network_id {
        return Err(invitation_conflict(
            "邀请预览的网络 ID 与确认内容不一致",
            Some(&preview.network_name),
        ));
    }
    if request.invitation_id != preview.invitation_id
        || request.expected_invitation_revision != preview.invitation_revision
    {
        return Err(invitation_conflict(
            "邀请已更新，请重新预览后再确认",
            Some(&preview.network_name),
        ));
    }
    if request.preview_digest != computed || request.terms_hash != preview.terms_hash {
        return Err(invitation_conflict(
            "邀请条款或权限预览已变化，请重新预览并确认",
            Some(&preview.network_name),
        )
        .with_param(
            "policy_network_revision",
            preview.terms.network_policy_revision.to_string(),
        )
        .with_param(
            "policy_privacy_revision",
            preview.terms.privacy_policy_revision.to_string(),
        )
        .with_param("policy_terms_hash", preview.terms_hash.as_str()));
    }
    if preview.state != InvitationState::Active
        || !preview.can_accept
        || preview.denial_key.is_some()
        || preview.remaining_uses == 0
    {
        return Err(invitation_conflict(
            preview
                .denial_key
                .clone()
                .unwrap_or_else(|| "邀请已过期、撤销或耗尽，无法接受".into()),
            Some(&preview.network_name),
        ));
    }
    if !matches!(
        preview.role,
        MembershipRole::Member | MembershipRole::Administrator
    ) {
        return Err(invitation_conflict(
            "邀请不能授予网络所有者身份",
            Some(&preview.network_name),
        ));
    }
    if preview
        .capabilities
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != preview.capabilities.len()
    {
        return Err(invitation_conflict(
            "邀请能力列表包含重复项",
            Some(&preview.network_name),
        ));
    }
    if preview.creates_permanent_membership {
        return Err(invitation_conflict(
            "邀请必须创建普通成员关系，不能创建永久身份",
            Some(&preview.network_name),
        ));
    }
    if preview
        .terms
        .exit_contribution_mode
        .requires_join_commitment()
        && request.exit_contribution_acknowledged != Some(true)
    {
        return Err(NodeProblem::new(
            NodeProblemCode::InvalidRequest,
            "接受邀请前必须单独确认 Exit 贡献义务",
        )
        .with_message_key("join.error.exit_contribution_consent_required")
        .with_param(
            "policy_exit_contribution_mode",
            exit_contribution_mode_audit_value(preview.terms.exit_contribution_mode),
        )
        .with_param(
            "policy_exit_contribution",
            exit_contribution_obligation_audit_value(preview.terms.exit_contribution),
        )
        .with_param(
            "policy_exit_contribution_scope",
            exit_contribution_scope_audit_value(preview.terms.exit_contribution_scope),
        )
        .with_param(
            "policy_network_revision",
            preview.terms.network_policy_revision.to_string(),
        )
        .with_param(
            "policy_privacy_revision",
            preview.terms.privacy_policy_revision.to_string(),
        )
        .with_param("policy_terms_hash", preview.terms_hash.as_str())
        .retryable(false)
        .for_network(preview.network_name.clone()));
    }
    if now_unix_ms
        > request
            .acknowledged_at_unix_ms
            .saturating_add(5 * 60 * 1000)
        || preview.is_expired_at(request.acknowledged_at_unix_ms)
    {
        return Err(invitation_conflict(
            "接受确认已过期，请重新预览并确认",
            Some(&preview.network_name),
        ));
    }
    Ok(())
}

fn validate_invitation_redemption(
    preview: &InvitationPreview,
    redemption: &InvitationRedemption,
) -> Result<(), NodeProblem> {
    if redemption.invitation_id != preview.invitation_id
        || redemption.network_id != preview.network_id
        || redemption.role != preview.role
        || redemption.capabilities != preview.capabilities
        || redemption.invitation_revision < preview.invitation_revision
        || redemption.network_revision < preview.network_revision
    {
        return Err(invitation_conflict(
            "协调服务器返回的成员权限与已确认预览不一致",
            Some(&preview.network_name),
        ));
    }
    if redemption.grants_permanent_membership {
        return Err(invitation_conflict(
            "协调服务器返回了永久成员身份，已拒绝写入本地",
            Some(&preview.network_name),
        ));
    }
    Ok(())
}

async fn persist_invitation_membership(
    configs: &ConfigManager,
    preview: InvitationPreview,
    acknowledged_at_unix_ms: u64,
    joined_at_unix_ms: u64,
) -> Result<(crate::config_manager::JoinedNetworkMembership, bool), String> {
    let configs = configs.clone();
    tokio::task::spawn_blocking(move || {
        let identity = configs
            .load_node_identity()
            .map_err(|error| error.to_string())?;
        let node_id = NodeId::from_public_key(&identity.public_key_bytes());
        let mut membership = NetworkMembership::new(
            preview.network_id.clone(),
            node_id,
            preview.role,
            acknowledged_at_unix_ms,
        );
        membership
            .begin_apply(
                preview.terms.clone(),
                JoinTermsAck {
                    terms_hash: preview.terms_hash.clone(),
                    acknowledged_at_unix_ms,
                },
                acknowledged_at_unix_ms,
            )
            .map_err(|error| error.to_string())?;
        membership
            .accept(joined_at_unix_ms.max(acknowledged_at_unix_ms))
            .map_err(|error| error.to_string())?;
        configs
            .upsert_joined_membership(&preview.network_name, membership)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("邀请成员关系写入任务失败: {error}"))?
}

async fn redeem_invitation(
    runtime: &NetworkRuntimeManager,
    configs: &ConfigManager,
    state: &NodeStateStore,
    request_id: u64,
    command: super::NodeRedeemInvitationCommand,
) -> NodeCommandResult {
    let network_id = command.request.network_id.clone();
    let preview = match runtime
        .preview_invitation(
            network_id.clone(),
            command.coordinator_url.clone(),
            command.request.code.clone(),
        )
        .await
    {
        Ok(preview) => preview,
        Err(error) => {
            return runtime_rejection_for_network(request_id, error, network_id.to_string());
        }
    };
    if let Err(problem) = validate_invitation_preview(&command.request, &preview, unix_time_ms()) {
        return NodeCommandResult::rejected(request_id, problem);
    }
    if let Err(problem) = validate_exit_contribution_admission(
        &state.snapshot().await,
        preview.terms.exit_contribution,
        preview.terms.exit_contribution_scope,
        preview.terms.exit_contribution_mode,
        command.request.exit_contribution_acknowledged,
        &preview.network_name,
    ) {
        return NodeCommandResult::rejected(request_id, problem);
    }

    let conflicting_config = configs.list_networks().ok().and_then(|networks| {
        networks.into_iter().find(|network| {
            network.name == preview.network_name
                && configured_network_conflicts_with_invitation(
                    network.network_id.as_deref(),
                    &preview.network_id,
                )
        })
    });
    if conflicting_config.is_some() {
        return NodeCommandResult::rejected(
            request_id,
            invitation_conflict(
                "本地已存在同名但不同网络 ID 的配置",
                Some(&preview.network_name),
            ),
        );
    }

    let redemption = match runtime
        .redeem_invitation(command.coordinator_url.clone(), command.request.clone())
        .await
    {
        Ok(redemption) => redemption,
        Err(error) => {
            return runtime_rejection_for_network(request_id, error, network_id.to_string());
        }
    };
    if let Err(problem) = validate_invitation_redemption(&preview, &redemption) {
        return NodeCommandResult::rejected(request_id, problem);
    }

    match persist_invitation_membership(
        configs,
        preview.clone(),
        command.request.acknowledged_at_unix_ms,
        redemption.joined_at_unix_ms,
    )
    .await
    {
        Ok(_) => {}
        Err(error) => {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::Unavailable,
                    format!("邀请已兑换，但保存本地普通成员关系失败: {error}"),
                )
                .with_message_key("invitation.error.storage")
                .with_param("error_kind", "storage")
                .retryable(true)
                .for_network(preview.network_name.clone()),
            );
        }
    }
    if let Err(error) = refresh_network_memberships(state, configs).await {
        tracing::warn!(%error, network = %preview.network_name, "邀请接受后刷新成员关系失败");
    }

    let join_command = super::NodeJoinNetworkCommand {
        target: command.coordinator_url,
        network_name: Some(preview.network_name.clone()),
        start: false,
        discovery_record: None,
        network_id: Some(preview.network_id.to_string()),
        preview_digest: Some(command.request.preview_digest.as_str().to_owned()),
        network_policy_revision: Some(preview.terms.network_policy_revision),
        privacy_policy_revision: Some(preview.terms.privacy_policy_revision),
        terms_hash: Some(command.request.terms_hash.clone()),
        acknowledged_at_unix_ms: Some(command.request.acknowledged_at_unix_ms),
        exit_contribution_acknowledged: command.request.exit_contribution_acknowledged,
        signed_join_preview: None,
    };
    if let Err(problem) = activate_invited_network(runtime, join_command).await {
        return NodeCommandResult::rejected(request_id, *problem);
    }

    NodeCommandResult::completed(
        request_id,
        NodeCommandOutcome::InvitationRedeemed(Box::new(redemption)),
    )
}

pub(super) async fn activate_invited_network(
    runtime: &NetworkRuntimeManager,
    mut join_command: super::NodeJoinNetworkCommand,
) -> Result<(), Box<NodeProblem>> {
    // Admission has already been accepted. Keep the saved configuration even
    // if the local data plane fails to start.
    join_command.start = false;
    let joined = runtime.join(join_command).await.map_err(|error| {
        tracing::warn!(%error, "邀请已兑换，但保存网络配置失败");
        Box::new(
            NodeProblem::new(
                error.problem_code(),
                format!("邀请已接受，但保存网络配置失败: {error}"),
            )
            .with_message_key("invitation.error.join_config")
            .retryable(false),
        )
    })?;
    let network_name = &joined.network_name;
    let result = runtime
        .start_selection(super::NodeNetworkSelection::Named(vec![
            network_name.clone()
        ]))
        .await;
    let (code, detail) = match result {
        Ok(summary) if !summary.started.is_empty() || !summary.already_running.is_empty() => {
            return Ok(());
        }
        Ok(summary) => (NodeProblemCode::Unavailable, summary.message("连接网络")),
        Err(error) => (error.problem_code(), error.to_string()),
    };
    tracing::warn!(%detail, network = network_name, "邀请已兑换，但连接失败");
    Err(Box::new(
        NodeProblem::new(code, format!("已加入 {network_name}，但连接失败: {detail}"))
            .with_message_key("invitation.error.connection_failed")
            .retryable(false)
            .for_network(network_name),
    ))
}

async fn acknowledge_membership_policy(
    state: &NodeStateStore,
    configs: &ConfigManager,
    request_id: u64,
    command: crate::node::NodeAcknowledgeMembershipPolicyCommand,
) -> NodeCommandResult {
    let loaded_configs = configs.clone();
    let network_id = command.network_id.clone();
    let loaded = tokio::task::spawn_blocking(move || loaded_configs.joined_membership(&network_id))
        .await
        .map_err(|error| format!("读取成员策略任务失败: {error}"));
    let joined = match loaded {
        Ok(Ok(Some(joined))) => joined,
        Ok(Ok(None)) => {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(NodeProblemCode::NotFound, "本地不存在该网络的成员关系")
                    .with_message_key("membership.policy.error.not_found")
                    .retryable(false),
            );
        }
        Ok(Err(error)) => {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::Unavailable,
                    format!("读取成员策略失败: {error}"),
                )
                .with_message_key("membership.policy.error.storage")
                .retryable(true),
            );
        }
        Err(error) => {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::Unavailable,
                    format!("读取成员策略任务失败: {error}"),
                )
                .with_message_key("membership.policy.error.storage")
                .retryable(true),
            );
        }
    };
    let Some(current_terms) = joined.membership.current_terms.as_ref() else {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::Conflict, "尚无待确认的成员策略")
                .with_message_key("membership.policy.error.no_pending_policy")
                .retryable(true)
                .for_network(joined.network_name.clone()),
        );
    };
    let Ok(current_hash) = current_terms.content_hash() else {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::Internal, "成员策略内容哈希失败")
                .with_message_key("membership.policy.error.invalid_terms")
                .retryable(false)
                .for_network(joined.network_name.clone()),
        );
    };
    if current_hash != command.expected_terms_hash {
        let mut problem = NodeProblem::new(
            NodeProblemCode::Conflict,
            "成员策略在确认前已变化，请查看最新条款后重新确认",
        )
        .with_message_key("membership.policy.error.changed")
        .retryable(true)
        .for_network(joined.network_name.clone());
        problem.details = Some(Box::new(super::NodeProblemDetails {
            current_revision: Some(current_terms.network_policy_revision),
            ..Default::default()
        }));
        return NodeCommandResult::rejected(request_id, problem);
    }
    let now = unix_time_ms();
    if command.acknowledged_at_unix_ms > now.saturating_add(5 * 60 * 1000)
        || now
            > command
                .acknowledged_at_unix_ms
                .saturating_add(5 * 60 * 1000)
    {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::Conflict, "成员策略确认已过期，请重新确认")
                .with_message_key("membership.policy.error.stale_consent")
                .retryable(true)
                .for_network(joined.network_name.clone()),
        );
    }
    if let Err(problem) = validate_exit_contribution_admission(
        &state.snapshot().await,
        current_terms.exit_contribution,
        current_terms.exit_contribution_scope,
        current_terms.exit_contribution_mode,
        command.exit_contribution_acknowledged,
        &joined.network_name,
    ) {
        return NodeCommandResult::rejected(request_id, problem);
    }

    let ack = JoinTermsAck {
        terms_hash: current_hash,
        acknowledged_at_unix_ms: command.acknowledged_at_unix_ms,
    };
    let saved_configs = configs.clone();
    let expected_hash = command.expected_terms_hash;
    let saved = tokio::task::spawn_blocking(move || {
        saved_configs.acknowledge_joined_membership_policy(
            joined.membership.network_id.as_str(),
            &expected_hash,
            ack,
            command.acknowledged_at_unix_ms,
        )
    })
    .await;
    let saved = match saved {
        Ok(Ok(saved)) => saved,
        Ok(Err(error)) => {
            let error = error.to_string();
            let code = if error.contains("策略变化") {
                NodeProblemCode::Conflict
            } else {
                NodeProblemCode::Unavailable
            };
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(code, format!("保存成员策略确认失败: {error}"))
                    .with_message_key("membership.policy.error.storage")
                    .retryable(code == NodeProblemCode::Unavailable),
            );
        }
        Err(error) => {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::Unavailable,
                    format!("保存成员策略确认任务失败: {error}"),
                )
                .with_message_key("membership.policy.error.storage")
                .retryable(true),
            );
        }
    };
    if let Err(error) = refresh_network_memberships(state, configs).await {
        tracing::warn!(%error, "成员策略确认后刷新成员关系失败");
    }
    let snapshot = state.snapshot().await;
    let membership = snapshot
        .memberships
        .iter()
        .find(|membership| membership.network_id == saved.membership.network_id.as_str())
        .cloned()
        .unwrap_or_else(|| {
            network_membership_snapshot(
                &saved,
                snapshot
                    .networks
                    .iter()
                    .find(|network| network.name == saved.network_name)
                    .map(|network| network.status),
            )
        });
    NodeCommandResult::completed(
        request_id,
        NodeCommandOutcome::MembershipPolicyAcknowledged(Box::new(membership)),
    )
}

async fn submit_join_request(
    runtime: &NetworkRuntimeManager,
    discovery: &DiscoveryIndexManager,
    configs: &ConfigManager,
    request_id: u64,
    command: NodeSubmitJoinRequestCommand,
) -> NodeCommandResult {
    let network_id = match NetworkId::parse(command.network_id) {
        Ok(network_id) => network_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "join_request.error.invalid_network_id",
                "网络 ID 格式无效",
            );
        }
    };
    let record = match discovery.approval_join_record(network_id.as_str()).await {
        Ok(record) => record,
        Err(error) => return NodeCommandResult::rejected(request_id, discovery_problem(error)),
    };
    let Some(coordinator_url) = join_target_from_record(&record) else {
        return unavailable(request_id, "签名发现记录没有可用的 Websocket 审批端点");
    };
    let identity = match configs.load_node_identity() {
        Ok(identity) => identity,
        Err(error) => return unavailable(request_id, format!("加载节点身份失败: {error:#}")),
    };
    let display_name = match configs.node_display_name() {
        Ok(display_name) => display_name,
        Err(error) => return unavailable(request_id, format!("加载节点显示名称失败: {error:#}")),
    };
    let now = unix_time_ms();
    let mut request = match approval_join_request_from_record(
        &record,
        &identity,
        display_name,
        command.reason,
        now,
    ) {
        Ok(request) => request,
        Err(error) => {
            return join_request_rejection(
                request_id,
                "join_request.error.invalid_request",
                format!("构造加入申请失败: {error}"),
            );
        }
    };
    match runtime
        .submit_join_request(request.clone(), Some(coordinator_url.clone()))
        .await
    {
        Ok(status) => {
            apply_join_request_status(&mut request, status, None, unix_time_ms());
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::JoinRequestSubmitted(Box::new(request)),
            )
        }
        Err(error) => {
            runtime_rejection_for_network(request_id, error, request.network_id.to_string())
        }
    }
}

async fn list_join_requests(
    runtime: &NetworkRuntimeManager,
    discovery: Option<&DiscoveryIndexManager>,
    request_id: u64,
    network_id: String,
) -> NodeCommandResult {
    let network_id = match NetworkId::parse(network_id) {
        Ok(network_id) => network_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "join_request.error.invalid_network_id",
                "网络 ID 格式无效",
            );
        }
    };
    let coordinator_url = approval_coordinator_url(discovery, &network_id).await;
    match runtime
        .list_join_requests(network_id.clone(), coordinator_url)
        .await
    {
        Ok(requests) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::JoinRequests(Box::new(NodeJoinRequestListResult {
                network_id: network_id.to_string(),
                requests,
            })),
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn edit_network_groups(
    runtime: Option<&NetworkRuntimeManager>,
    discovery: Option<&DiscoveryIndexManager>,
    state: &NodeStateStore,
    configs: Option<&ConfigManager>,
    context: Option<&NodeCommandAuditContext>,
    request_id: u64,
    change: fuckipv6_common::domain::NetworkGroupChange,
    apply: bool,
) -> NodeCommandResult {
    use fuckipv6_common::domain::NetworkGroupOperation;
    let network_id = change.network_id.clone();
    let snapshot = state.snapshot().await;
    let Ok(acl) = snapshot.access_control.network_acl_for(&network_id) else {
        return unavailable(request_id, "network access policy unavailable");
    };
    let acl = acl.cloned().map(Box::new);
    let local_policy = snapshot
        .access_control
        .local_policy
        .as_ref()
        .filter(|policy| policy.network_scope.allows(&network_id));
    let share = if let Some(configs) = configs {
        match crate::file_share::FileShareConfigStore::at(configs.config_dir()).load() {
            Ok(config) => config.share,
            Err(error) => {
                tracing::warn!(%error, "could not load File group references");
                return unavailable(request_id, "File group references unavailable");
            }
        }
    } else {
        None
    };
    let local_rules = local_group_reference_rules(&network_id, local_policy, share.as_ref());
    let operation = if apply {
        NetworkGroupOperation::Apply {
            change,
            acl,
            local_rules,
        }
    } else {
        NetworkGroupOperation::Preview {
            change,
            acl,
            local_rules,
        }
    };
    execute_network_groups(
        runtime, discovery, context, request_id, network_id, operation,
    )
    .await
}

/// Project service references into the catalog's deletion check without
/// disclosing share paths or treating service rules as network ACL grants.
fn local_group_reference_rules(
    network_id: &NetworkId,
    local_policy: Option<&fuckipv6_common::domain::NodeLocalAccessPolicy>,
    share: Option<&fuckipv6_common::domain::FileShare>,
) -> Vec<fuckipv6_common::domain::PermissionRule> {
    use fuckipv6_common::domain::{
        ExitContributionMemberScope, PermissionEffect, PermissionRule, PolicyAction, ResourceKind,
        SecurityRuleId, SubjectSelector,
    };

    let mut rules = local_policy.map_or_else(Vec::new, |policy| policy.rules.clone());
    let mut reference = |id: SecurityRuleId, resource, subjects: Vec<SubjectSelector>| {
        if !subjects.is_empty() {
            rules.push(PermissionRule {
                rule_id: id,
                effect: PermissionEffect::Allow,
                subjects,
                resources: vec![resource],
                actions: vec![PolicyAction::Use],
                conditions: Vec::new(),
            });
        }
    };
    if let Some(ExitContributionMemberScope::Selected { groups, .. }) = local_policy
        .and_then(|policy| policy.exit_contribution.as_ref())
        .map(|restrictions| &restrictions.members)
    {
        reference(
            SecurityRuleId::from_public_key(format!("exit-members:{network_id}").as_bytes()),
            ResourceKind::ExitGrant,
            groups.iter().cloned().map(SubjectSelector::Group).collect(),
        );
    }
    if let Some(share) = share.filter(|share| &share.network_id == network_id) {
        for (layer, acl) in [("network", &share.network_acl), ("local", &share.local_acl)] {
            for rule in &acl.rules {
                reference(
                    SecurityRuleId::from_public_key(
                        format!("file:{}:{layer}:{}", share.id, rule.id).as_bytes(),
                    ),
                    ResourceKind::FileShare,
                    rule.subjects
                        .iter()
                        .filter(|subject| matches!(subject, SubjectSelector::Group(_)))
                        .cloned()
                        .collect(),
                );
            }
        }
    }
    rules
}

async fn execute_network_groups(
    runtime: Option<&NetworkRuntimeManager>,
    discovery: Option<&DiscoveryIndexManager>,
    context: Option<&NodeCommandAuditContext>,
    request_id: u64,
    network_id: NetworkId,
    operation: fuckipv6_common::domain::NetworkGroupOperation,
) -> NodeCommandResult {
    use fuckipv6_common::domain::{NetworkGroupError, NetworkGroupReply};
    let Some(runtime) = runtime else {
        return unavailable(request_id, "network runtime unavailable");
    };
    let Some(context) = context else {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(
                NodeProblemCode::PermissionDenied,
                "Authenticated actor required",
            ),
        );
    };
    let url = approval_coordinator_url(discovery, &network_id).await;
    let reply = match runtime
        .network_groups(network_id.clone(), context.actor.clone(), url, operation)
        .await
    {
        Ok(reply) => reply,
        Err(error) => {
            return runtime_rejection_for_network(request_id, error, network_id.to_string());
        }
    };
    let error = match reply {
        NetworkGroupReply::State(state) => {
            return NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::NetworkGroups(state),
            );
        }
        NetworkGroupReply::Preview(preview) => {
            return NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::NetworkGroupPreview(preview),
            );
        }
        NetworkGroupReply::Rejected(error) => error,
        NetworkGroupReply::Resolved(_) => NetworkGroupError::Invalid,
    };
    let (code, key, message) = match error {
        NetworkGroupError::Forbidden => (
            NodeProblemCode::PermissionDenied,
            "groups.error.forbidden",
            "Network owner or administrator required",
        ),
        NetworkGroupError::Frozen => (
            NodeProblemCode::PermissionDenied,
            "groups.error.frozen",
            "Coordinator governance is frozen",
        ),
        NetworkGroupError::StaleRevision => (
            NodeProblemCode::Conflict,
            "groups.error.stale",
            "Group catalog changed",
        ),
        NetworkGroupError::Referenced => (
            NodeProblemCode::Conflict,
            "groups.error.referenced",
            "Group is referenced",
        ),
        NetworkGroupError::Unavailable => (
            NodeProblemCode::Unavailable,
            "groups.error.unavailable",
            "Group catalog unavailable",
        ),
        NetworkGroupError::Invalid => (
            NodeProblemCode::InvalidRequest,
            "groups.error.invalid",
            "Invalid group change",
        ),
        NetworkGroupError::Cycle => (
            NodeProblemCode::InvalidRequest,
            "groups.error.cycle",
            "Nested groups form a cycle",
        ),
        NetworkGroupError::DepthLimit => (
            NodeProblemCode::InvalidRequest,
            "groups.error.depth",
            "Nested groups are too deep",
        ),
        NetworkGroupError::UnknownGroup => (
            NodeProblemCode::InvalidRequest,
            "groups.error.unknown",
            "Group does not exist",
        ),
    };
    NodeCommandResult::rejected(
        request_id,
        NodeProblem::new(code, message)
            .with_message_key(key)
            .for_network(network_id.to_string()),
    )
}

async fn list_network_members(
    runtime: &NetworkRuntimeManager,
    discovery: Option<&DiscoveryIndexManager>,
    state: &NodeStateStore,
    request_id: u64,
    network_id: String,
) -> NodeCommandResult {
    let network_id = match NetworkId::parse(network_id) {
        Ok(network_id) => network_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "join_request.error.invalid_network_id",
                "网络 ID 格式无效",
            );
        }
    };
    let coordinator_url = approval_coordinator_url(discovery, &network_id).await;
    match runtime
        .list_network_members(network_id, coordinator_url)
        .await
    {
        Ok(directory) => {
            // Cache the authoritative roster so the derived topology reflects
            // the same members without issuing a second Coordinator request.
            state.set_member_directory(directory.clone()).await;
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::NetworkMembers(Box::new(directory)),
            )
        }
        Err(error) => runtime_rejection(request_id, error),
    }
}

async fn preview_member_removal(
    runtime: &NetworkRuntimeManager,
    discovery: Option<&DiscoveryIndexManager>,
    request_id: u64,
    command: NodeMemberRemovalPreviewCommand,
) -> NodeCommandResult {
    let network_id = match NetworkId::parse(command.network_id) {
        Ok(network_id) => network_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "member_lifecycle.error.invalid_network",
                "网络 ID 格式无效",
            );
        }
    };
    let target_node_id = match NodeId::parse(command.target_node_id) {
        Ok(node_id) => node_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "member_lifecycle.error.invalid_target",
                "目标节点 ID 格式无效",
            );
        }
    };
    let coordinator_url = approval_coordinator_url(discovery, &network_id).await;
    let request = MemberRemovalPreviewRequest {
        network_id: network_id.clone(),
        target_node_id,
    };
    match runtime
        .preview_member_removal(request, coordinator_url)
        .await
    {
        Ok(preview) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::MemberRemovalPreview(Box::new(preview)),
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

async fn change_member_lifecycle(
    runtime: &NetworkRuntimeManager,
    discovery: Option<&DiscoveryIndexManager>,
    request_id: u64,
    command: NodeChangeMemberLifecycleCommand,
) -> NodeCommandResult {
    let network_id = match NetworkId::parse(command.network_id) {
        Ok(network_id) => network_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "member_lifecycle.error.invalid_network",
                "网络 ID 格式无效",
            );
        }
    };
    let target_node_id = match NodeId::parse(command.target_node_id) {
        Ok(node_id) => node_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "member_lifecycle.error.invalid_target",
                "目标节点 ID 格式无效",
            );
        }
    };
    let request = member_lifecycle_request(
        network_id.clone(),
        target_node_id,
        command.action,
        command.role,
        command.expected_revision,
        command.reason.as_deref(),
    );
    let coordinator_url = approval_coordinator_url(discovery, &network_id).await;
    match runtime
        .change_member_lifecycle(request, coordinator_url)
        .await
    {
        Ok(change) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::MemberLifecycleChanged(Box::new(change)),
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

async fn change_member_lifecycle_batch(
    runtime: &NetworkRuntimeManager,
    discovery: Option<&DiscoveryIndexManager>,
    request_id: u64,
    command: NodeChangeMemberLifecycleBatchCommand,
) -> NodeCommandResult {
    let network_id = command.network_id.clone();
    let coordinator_url = approval_coordinator_url(discovery, &network_id).await;
    match runtime
        .change_member_lifecycle_batch(command, coordinator_url)
        .await
    {
        Ok(batch) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::MemberLifecycleBatch(Box::new(batch)),
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

pub(super) fn member_lifecycle_request(
    network_id: NetworkId,
    target_node_id: NodeId,
    action: MemberLifecycleAction,
    role: MembershipRole,
    expected_revision: u64,
    reason: Option<&str>,
) -> MemberLifecycleChangeRequest {
    let reason = reason.map(|reason| reason.trim().to_owned());
    let nonce = if expected_revision == 0 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
    } else {
        0
    };
    let idempotency_seed = serde_json::to_vec(&(
        network_id.as_str(),
        target_node_id.as_str(),
        action,
        role,
        expected_revision,
        nonce,
        reason.as_deref(),
    ))
    .unwrap_or_else(|_| {
        format!(
            "{}:{}:{:?}:{:?}:{}",
            network_id, target_node_id, action, role, expected_revision
        )
        .into_bytes()
    });
    MemberLifecycleChangeRequest {
        network_id,
        target_node_id,
        action,
        role,
        expected_revision,
        idempotency_key: IdempotencyKey::from_public_key(&idempotency_seed),
        reason,
    }
}

fn domain_join_request_reviews(
    reviews: Vec<crate::node::command::NodeJoinRequestReviewItem>,
) -> Result<Vec<JoinRequestBatchReviewItem>, NodeProblem> {
    reviews
        .into_iter()
        .map(|review| {
            let request_id = JoinRequestId::parse(review.request_id).map_err(|_| {
                NodeProblem::new(NodeProblemCode::InvalidRequest, "加入申请 ID 格式无效")
                    .with_message_key("join_request.error.invalid_request_id")
            })?;
            Ok(JoinRequestBatchReviewItem {
                request_id,
                expected_revision: review.expected_revision,
                action: review.action,
                note: review.note,
            })
        })
        .collect()
}

async fn review_join_requests(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    network_id: String,
    reviews: Vec<crate::node::command::NodeJoinRequestReviewItem>,
) -> NodeCommandResult {
    let network_id = match NetworkId::parse(network_id) {
        Ok(network_id) => network_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "join_request.error.invalid_network_id",
                "网络 ID 格式无效",
            );
        }
    };
    let reviews = match domain_join_request_reviews(reviews) {
        Ok(reviews) => reviews,
        Err(problem) => return NodeCommandResult::rejected(request_id, problem),
    };
    match runtime
        .review_join_requests(network_id.clone(), reviews)
        .await
    {
        Ok(reviews) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::JoinRequestsReviewed(Box::new(NodeJoinRequestReviewAck {
                network_id: network_id.to_string(),
                reviews: reviews
                    .into_iter()
                    .map(|review| NodeJoinRequestReviewOutcome {
                        request_id: review.request_id.to_string(),
                        state: review.state,
                        revision: review.revision,
                    })
                    .collect(),
            })),
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

async fn withdraw_join_request(
    runtime: &NetworkRuntimeManager,
    discovery: Option<&DiscoveryIndexManager>,
    request_id: u64,
    network_id: String,
    join_request_id: String,
) -> NodeCommandResult {
    let network_id = match NetworkId::parse(network_id) {
        Ok(network_id) => network_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "join_request.error.invalid_network_id",
                "网络 ID 格式无效",
            );
        }
    };
    let join_request_id = match JoinRequestId::parse(join_request_id) {
        Ok(request_id) => request_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "join_request.error.invalid_request_id",
                "加入申请 ID 格式无效",
            );
        }
    };
    let coordinator_url = approval_coordinator_url(discovery, &network_id).await;
    let mut request = match runtime
        .list_join_requests(network_id.clone(), coordinator_url.clone())
        .await
    {
        Ok(requests) => match requests
            .into_iter()
            .find(|request| request.request_id == join_request_id)
        {
            Some(request) => request,
            None => {
                return runtime_rejection_for_network(
                    request_id,
                    RuntimeControlError::NotFound("加入申请不存在或已被清理".into()),
                    network_id.to_string(),
                );
            }
        },
        Err(error) => {
            return runtime_rejection_for_network(request_id, error, network_id.to_string());
        }
    };
    match runtime
        .withdraw_join_request(network_id.clone(), join_request_id, coordinator_url)
        .await
    {
        Ok(status) => {
            apply_join_request_status(&mut request, status, None, unix_time_ms());
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::JoinRequestUpdated(Box::new(request)),
            )
        }
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

async fn resubmit_join_request(
    runtime: &NetworkRuntimeManager,
    discovery: Option<&DiscoveryIndexManager>,
    request_id: u64,
    command: NodeResubmitJoinRequestCommand,
) -> NodeCommandResult {
    let network_id = match NetworkId::parse(command.network_id) {
        Ok(network_id) => network_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "join_request.error.invalid_network_id",
                "网络 ID 格式无效",
            );
        }
    };
    let join_request_id = match JoinRequestId::parse(command.request_id) {
        Ok(request_id) => request_id,
        Err(_) => {
            return join_request_rejection(
                request_id,
                "join_request.error.invalid_request_id",
                "加入申请 ID 格式无效",
            );
        }
    };
    let coordinator_url = approval_coordinator_url(discovery, &network_id).await;
    let mut request = match runtime
        .list_join_requests(network_id.clone(), coordinator_url.clone())
        .await
    {
        Ok(requests) => match requests
            .into_iter()
            .find(|request| request.request_id == join_request_id)
        {
            Some(request) => request,
            None => {
                return runtime_rejection_for_network(
                    request_id,
                    RuntimeControlError::NotFound("加入申请不存在或已被清理".into()),
                    network_id.to_string(),
                );
            }
        },
        Err(error) => {
            return runtime_rejection_for_network(request_id, error, network_id.to_string());
        }
    };
    let reason = command.reason;
    match runtime
        .resubmit_join_request(
            network_id.clone(),
            join_request_id,
            command.expected_revision,
            reason.clone(),
            coordinator_url,
        )
        .await
    {
        Ok(status) => {
            apply_join_request_status(&mut request, status, Some(reason), unix_time_ms());
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::JoinRequestUpdated(Box::new(request)),
            )
        }
        Err(error) => runtime_rejection_for_network(request_id, error, network_id.to_string()),
    }
}

#[derive(Clone)]
struct JoinAcceptance {
    network_name: String,
    network_id: NetworkId,
    terms: MembershipTerms,
    ack: JoinTermsAck,
}

impl JoinAcceptance {
    fn from_discovery_record(record: &NetworkDiscoveryRecord, ack: JoinTermsAck) -> Self {
        Self {
            network_name: record.document.name.clone(),
            network_id: record.document.network_id.clone(),
            terms: MembershipTerms {
                network_policy_revision: record.document.policy_revision,
                privacy_policy_revision: record.document.privacy_policy_revision,
                exit_contribution: record.document.exit_contribution,
                exit_contribution_scope: record.document.exit_contribution_scope,
                exit_contribution_mode: record.document.exit_contribution_mode,
                member_limit: record.document.member_limit,
            },
            ack,
        }
    }

    fn from_signed_preview(preview: &NetworkJoinPreview, ack: JoinTermsAck) -> Self {
        Self {
            network_name: preview.network_name.clone(),
            network_id: preview.network_id.clone(),
            terms: MembershipTerms {
                network_policy_revision: preview.terms.network_policy_revision,
                privacy_policy_revision: preview.terms.privacy_policy_revision,
                exit_contribution: preview.terms.exit_contribution,
                exit_contribution_scope: preview.terms.exit_contribution_scope,
                exit_contribution_mode: preview.terms.exit_contribution_mode,
                member_limit: preview.terms.member_limit,
            },
            ack,
        }
    }
}

fn signed_ticket_join_rejection(
    network_name: impl Into<String>,
    key: &'static str,
    message: impl Into<String>,
) -> NodeProblem {
    NodeProblem::new(NodeProblemCode::InvalidRequest, message)
        .with_message_key(key)
        .retryable(false)
        .for_network(network_name.into())
}

/// Revalidate the Coordinator-signed disclosure against both the join ticket
/// and the command fields. The preview is the local consent record, so none of
/// its security-relevant fields may be trusted merely because the CLI printed it.
fn validate_signed_ticket_join_preview(
    command: &super::NodeJoinNetworkCommand,
    preview: &NetworkJoinPreview,
    now_unix_ms: u64,
) -> Result<JoinTermsAck, NodeProblem> {
    if command.discovery_record.is_some() {
        return Err(signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.preview_conflict",
            "直接票据加入不能同时提交发现记录",
        ));
    }
    let ticket = NetworkTicket::parse(&command.target).map_err(|_| {
        signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.ticket_invalid",
            "直接预览加入必须使用有效的 fk:// 票据",
        )
    })?;
    if ticket.network_name != preview.network_name
        || command
            .network_name
            .as_deref()
            .is_some_and(|name| name != preview.network_name)
    {
        return Err(signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.name_changed",
            "加入票据、网络名称与已验签预览不一致",
        ));
    }
    let expected_network_id = NetworkId::from_public_key(preview.public_key.as_str().as_bytes());
    if preview.network_id != expected_network_id
        || NodeId::from_public_key(&ticket.pubkey) != preview.owner
    {
        return Err(signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.signed_preview_identity_mismatch",
            "已验签预览的网络身份或协调者身份与票据不一致",
        ));
    }
    if preview.terms.validate().is_err()
        || preview.policy_revision != preview.terms.network_policy_revision
        || preview.privacy_policy_revision != preview.terms.privacy_policy_revision
    {
        return Err(signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.signed_preview_invalid",
            "已验签预览的成员条款不一致",
        ));
    }
    let terms_hash = preview.terms.content_hash().map_err(|_| {
        signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.signed_preview_invalid",
            "无法计算已验签预览的成员条款哈希",
        )
    })?;
    let preview_digest = preview.compute_digest().map_err(|_| {
        signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.signed_preview_invalid",
            "无法计算已验签预览摘要",
        )
    })?;
    if terms_hash != preview.terms_hash || preview_digest != preview.preview_digest {
        return Err(signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.signed_preview_changed",
            "已验签预览条款或摘要已变化",
        ));
    }
    if preview.validate_freshness(now_unix_ms).is_err() {
        return Err(signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.signed_preview_expired",
            "加入预览已过期，请重新获取票据预览",
        ));
    }
    if !preview.signature_is_valid(&ticket.pubkey) {
        return Err(signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.signed_preview_signature_invalid",
            "加入预览签名无效",
        ));
    }
    match preview.join_mode {
        fuckipv6_common::domain::NetworkJoinMode::Open => {}
        fuckipv6_common::domain::NetworkJoinMode::ApprovalRequired => {
            return Err(signed_ticket_join_rejection(
                preview.network_name.clone(),
                "join.error.approval_required",
                "该网络需要管理员审批；fk:// 票据只用于定位网络，请提交加入申请",
            ));
        }
        fuckipv6_common::domain::NetworkJoinMode::InviteOnly => {
            return Err(signed_ticket_join_rejection(
                preview.network_name.clone(),
                "join.error.invite_only",
                "该网络仅接受正式邀请；fk:// 票据只用于定位网络，不能作为加入授权",
            ));
        }
    }
    if command
        .network_id
        .as_deref()
        .is_some_and(|network_id| network_id != preview.network_id.as_str())
        || command
            .preview_digest
            .as_deref()
            .is_some_and(|digest| digest != preview.preview_digest.as_str())
        || command
            .network_policy_revision
            .is_some_and(|revision| revision != preview.terms.network_policy_revision)
        || command
            .privacy_policy_revision
            .is_some_and(|revision| revision != preview.terms.privacy_policy_revision)
        || command
            .terms_hash
            .as_ref()
            .is_some_and(|hash| hash != &preview.terms_hash)
    {
        return Err(signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.signed_preview_changed",
            "加入命令字段与已验签预览不一致",
        ));
    }
    let latest_valid_acknowledgement = now_unix_ms.max(preview.issued_at_unix_ms);
    let acknowledged_at_unix_ms = command
        .acknowledged_at_unix_ms
        .unwrap_or(latest_valid_acknowledgement);
    if acknowledged_at_unix_ms < preview.issued_at_unix_ms
        || acknowledged_at_unix_ms > latest_valid_acknowledgement
    {
        return Err(signed_ticket_join_rejection(
            preview.network_name.clone(),
            "join.error.acknowledgement_time_invalid",
            "加入条款确认时间无效",
        ));
    }
    Ok(JoinTermsAck {
        terms_hash: preview.terms_hash.clone(),
        acknowledged_at_unix_ms,
    })
}

async fn join_runtime_network(
    runtime: &NetworkRuntimeManager,
    discovery: Option<&DiscoveryIndexManager>,
    state: &NodeStateStore,
    configs: Option<&ConfigManager>,
    join_gate: &Arc<Mutex<()>>,
    request_id: u64,
    mut command: Box<super::NodeJoinNetworkCommand>,
) -> NodeCommandResult {
    // A complete join owns discovery confirmation, membership persistence,
    // configuration mutation and runtime start. Serializing the whole sequence
    // prevents two UI submissions from racing the member-limit check.
    let _join_guard = join_gate.lock().await;
    let mut confirmed_record = None;
    let mut membership_acceptance = None;

    if let Some(preview) = command.signed_join_preview.clone() {
        let ack =
            match validate_signed_ticket_join_preview(command.as_ref(), &preview, unix_time_ms()) {
                Ok(ack) => ack,
                Err(problem) => return NodeCommandResult::rejected(request_id, problem),
            };
        command.network_name = Some(preview.network_name.clone());
        command.network_id = Some(preview.network_id.to_string());
        command.preview_digest = Some(preview.preview_digest.as_str().to_owned());
        command.network_policy_revision = Some(preview.terms.network_policy_revision);
        command.privacy_policy_revision = Some(preview.terms.privacy_policy_revision);
        command.terms_hash = Some(preview.terms_hash.clone());
        command.acknowledged_at_unix_ms = Some(ack.acknowledged_at_unix_ms);
        membership_acceptance = Some(JoinAcceptance::from_signed_preview(&preview, ack));
    } else if let Some(network_id) = command.network_id.as_deref() {
        let Some(discovery) = discovery else {
            return unavailable(request_id, "加入网络前无法验证持久化签名发现记录");
        };
        let already_member = join_membership_exists(state, configs, network_id).await;
        let record = match discovery
            .confirm_join_record(
                network_id,
                command.preview_digest.as_deref().unwrap_or_default(),
                command.network_policy_revision.unwrap_or_default(),
                command.privacy_policy_revision.unwrap_or_default(),
                command
                    .terms_hash
                    .as_ref()
                    .expect("validated join command has terms hash"),
                already_member,
            )
            .await
        {
            Ok(record) => record,
            Err(error) => {
                return NodeCommandResult::rejected(request_id, discovery_problem(error));
            }
        };
        if command
            .network_name
            .as_deref()
            .is_some_and(|name| name != record.document.name)
        {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::InvalidRequest,
                    "加入网络名称与已确认的签名发现记录不一致",
                )
                .with_message_key("join.error.name_changed")
                .for_network(record.document.name.clone()),
            );
        }
        let Some(target) = join_target_from_record(&record) else {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::InvalidRequest,
                    "已确认网络没有可用的 Websocket 协调端点",
                )
                .with_message_key("join.error.endpoint_unavailable")
                .for_network(record.document.name.clone()),
            );
        };
        command.network_name = Some(record.document.name.clone());
        command.target = target;
        let ack = JoinTermsAck {
            terms_hash: command
                .terms_hash
                .clone()
                .expect("validated join command has terms hash"),
            acknowledged_at_unix_ms: command
                .acknowledged_at_unix_ms
                .expect("validated join command has acknowledgement time"),
        };
        command.discovery_record = Some(record.clone());
        membership_acceptance = Some(JoinAcceptance::from_discovery_record(&record, ack));
        confirmed_record = Some(record);
    } else if let Some(record) = command.discovery_record.take() {
        let Some(discovery) = discovery else {
            return unavailable(request_id, "加入网络前无法验证签名发现记录");
        };
        if let Err(error) = discovery.validate_join_record(&record) {
            return NodeCommandResult::rejected(request_id, discovery_problem(error));
        }
        confirmed_record = Some(record);
    }
    if let Some(record) = confirmed_record.as_ref() {
        if let Err(problem) = validate_exit_contribution_admission(
            &state.snapshot().await,
            record.document.exit_contribution,
            record.document.exit_contribution_scope,
            record.document.exit_contribution_mode,
            command.exit_contribution_acknowledged,
            &record.document.name,
        ) {
            return NodeCommandResult::rejected(request_id, problem);
        }
    } else if let Some(acceptance) = membership_acceptance.as_ref() {
        if let Err(problem) = validate_exit_contribution_admission(
            &state.snapshot().await,
            acceptance.terms.exit_contribution,
            acceptance.terms.exit_contribution_scope,
            acceptance.terms.exit_contribution_mode,
            command.exit_contribution_acknowledged,
            &acceptance.network_name,
        ) {
            return NodeCommandResult::rejected(request_id, problem);
        }
    }

    // Persist acceptance before creating configuration or starting a data
    // plane. On any later failure only the record inserted by this operation is
    // rolled back; memberships for other networks are never touched.
    let persisted = if let Some(acceptance) = membership_acceptance {
        let Some(configs) = configs else {
            return unavailable(request_id, "加入网络需要节点配置管理器");
        };
        match persist_joined_membership(configs, acceptance).await {
            Ok(membership) => Some(membership),
            Err(error) => {
                return NodeCommandResult::rejected(
                    request_id,
                    NodeProblem::new(
                        NodeProblemCode::Unavailable,
                        format!("保存本地成员关系失败: {error}"),
                    )
                    .with_param("error_kind", "storage")
                    .retryable(true),
                );
            }
        }
    } else {
        None
    };

    match runtime.join(*command).await {
        Ok(result) => {
            if let Some(configs) = configs {
                if let Err(error) = refresh_network_memberships(state, configs).await {
                    tracing::warn!(%error, "加入成功后刷新本地网络成员关系失败");
                }
            }
            let snapshot = state.snapshot().await;
            let Some((joined, inserted)) = persisted else {
                return NodeCommandResult::completed(
                    request_id,
                    NodeCommandOutcome::Completed {
                        message: format!(
                            "网络 [{}] 配置{}；{}；协调端点: {}",
                            result.network_name,
                            if result.config_saved {
                                "已保存"
                            } else {
                                "已存在"
                            },
                            if result.started {
                                "运行时已启动"
                            } else {
                                "按请求未自动启动"
                            },
                            result.coordinator_url
                        ),
                    },
                );
            };
            let membership = snapshot
                .memberships
                .iter()
                .find(|membership| membership.network_id == joined.membership.network_id.as_str())
                .cloned()
                .unwrap_or_else(|| {
                    network_membership_snapshot(
                        &joined,
                        snapshot
                            .networks
                            .iter()
                            .find(|network| network.name == joined.network_name)
                            .map(|network| network.status),
                    )
                });
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::NetworkJoined(Box::new(super::NodeNetworkJoinResult {
                    membership,
                    snapshot,
                    idempotent: !inserted,
                    config_saved: result.config_saved,
                    started: result.started,
                })),
            )
        }
        Err(error) => {
            if let Some((joined, true)) = persisted {
                if let Some(configs) = configs {
                    if let Err(rollback) = remove_joined_membership(
                        configs,
                        joined.membership.network_id.as_str().to_owned(),
                    )
                    .await
                    {
                        return NodeCommandResult::rejected(
                            request_id,
                            NodeProblem::new(
                                NodeProblemCode::Unavailable,
                                format!("加入失败: {error}；回滚本地成员关系失败: {rollback}"),
                            )
                            .with_param("error_kind", "storage")
                            .retryable(true)
                            .for_network(joined.network_name.clone()),
                        );
                    }
                    if let Err(refresh) = refresh_network_memberships(state, configs).await {
                        tracing::warn!(
                            %refresh,
                            network = %joined.network_name,
                            "加入失败回滚后刷新成员关系失败，直接更新本地投影"
                        );
                        let mut memberships = state.snapshot().await.memberships;
                        memberships.retain(|membership| {
                            membership.network_id != joined.membership.network_id.as_str()
                        });
                        state.replace_memberships(memberships).await;
                    }
                }
            }
            runtime_rejection(request_id, error)
        }
    }
}

async fn persist_joined_membership(
    configs: &ConfigManager,
    acceptance: JoinAcceptance,
) -> Result<(crate::config_manager::JoinedNetworkMembership, bool), String> {
    let configs = configs.clone();
    tokio::task::spawn_blocking(move || {
        let JoinAcceptance {
            network_name,
            network_id,
            terms,
            ack,
        } = acceptance;
        let now = unix_time_ms().max(ack.acknowledged_at_unix_ms);
        let identity = configs
            .load_node_identity()
            .map_err(|error| error.to_string())?;
        let node_id = NodeId::from_public_key(&identity.public_key_bytes());
        let mut membership = NetworkMembership::new(
            network_id,
            node_id,
            MembershipRole::Member,
            ack.acknowledged_at_unix_ms,
        );
        let acknowledged_at_unix_ms = ack.acknowledged_at_unix_ms;
        membership
            .begin_apply(terms, ack, acknowledged_at_unix_ms)
            .map_err(|error| error.to_string())?;
        membership.accept(now).map_err(|error| error.to_string())?;
        configs
            .upsert_joined_membership(&network_name, membership)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("成员关系写入任务失败: {error}"))?
}

async fn remove_joined_membership(
    configs: &ConfigManager,
    network_id: String,
) -> Result<(), String> {
    let configs = configs.clone();
    tokio::task::spawn_blocking(move || {
        configs
            .remove_joined_membership(&network_id)
            .map(|_| ())
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("成员关系回滚任务失败: {error}"))?
}

async fn leave_runtime_network(
    runtime: &NetworkRuntimeManager,
    state: &NodeStateStore,
    configs: &ConfigManager,
    join_gate: &Arc<Mutex<()>>,
    request_id: u64,
    command: super::NodeLeaveNetworkCommand,
) -> NodeCommandResult {
    let _join_guard = join_gate.lock().await;
    let network_name = command.network_name;
    let configs_for_lookup = configs.clone();
    let network_name_for_lookup = network_name.clone();
    let joined = match tokio::task::spawn_blocking(move || {
        configs_for_lookup.joined_membership_for_network_name(&network_name_for_lookup)
    })
    .await
    {
        Ok(Ok(joined)) => joined,
        Ok(Err(error)) => {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::Unavailable,
                    format!("读取网络 [{network_name}] 的本地成员关系失败: {error}"),
                )
                .with_param("error_kind", "storage")
                .retryable(true)
                .for_network(network_name),
            );
        }
        Err(error) => {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::Internal,
                    format!("读取网络 [{network_name}] 的本地成员关系任务失败: {error}"),
                )
                .retryable(true)
                .for_network(network_name),
            );
        }
    };

    if let Err(error) = runtime.leave(network_name.clone()).await {
        return runtime_rejection_for_network(request_id, error, network_name);
    }

    if let Some(joined) = joined.as_ref() {
        if let Err(error) =
            remove_joined_membership(configs, joined.membership.network_id.as_str().to_owned())
                .await
        {
            return NodeCommandResult::rejected(
                request_id,
                NodeProblem::new(
                    NodeProblemCode::Unavailable,
                    format!(
                        "网络 [{network_name}] 的运行时和配置已退出，但删除本地成员关系失败: {error}"
                    ),
                )
                .with_param("error_kind", "storage")
                .retryable(true)
                .for_network(network_name),
            );
        }
    }

    if let Err(error) = refresh_network_memberships(state, configs).await {
        tracing::warn!(%error, network = %network_name, "退出后刷新成员关系失败，更新本地投影");
        let mut memberships = state.snapshot().await.memberships;
        if let Some(joined) = joined.as_ref() {
            memberships.retain(|membership| {
                membership.network_id != joined.membership.network_id.as_str()
            });
        }
        state.replace_memberships(memberships).await;
    }

    NodeCommandResult::completed(
        request_id,
        NodeCommandOutcome::NetworkLeft(Box::new(super::NodeNetworkLeaveResult {
            network_name,
            left: true,
            snapshot: state.snapshot().await,
        })),
    )
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

async fn stop_runtime_networks(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    networks: Vec<String>,
    all: bool,
) -> NodeCommandResult {
    match runtime.stop(networks, all).await {
        Ok(summary) if summary.is_success() => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::Completed {
                message: if summary.stopped.is_empty() {
                    "没有正在运行或托管服务的网络".into()
                } else {
                    summary.message()
                },
            },
        ),
        Ok(summary) => NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::Unavailable, summary.message()).retryable(true),
        ),
        Err(error) => runtime_rejection(request_id, error),
    }
}

async fn restart_runtime_networks(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    networks: Vec<String>,
    all: bool,
) -> NodeCommandResult {
    match runtime.restart(networks, all).await {
        Ok(summary) if summary.failed.is_empty() => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::Completed {
                message: summary.message(),
            },
        ),
        Ok(summary) => NodeCommandResult::rejected(request_id, restart_failure_problem(&summary)),
        Err(error) => runtime_rejection(request_id, error),
    }
}

async fn rebuild_runtime_tun(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    network_name: String,
) -> NodeCommandResult {
    match runtime.rebuild_tun(network_name.clone()).await {
        Ok(summary)
            if summary.failed.is_empty()
                && summary.restarted.as_slice() == std::slice::from_ref(&network_name) =>
        {
            NodeCommandResult::completed(
                request_id,
                NodeCommandOutcome::Completed {
                    message: format!("网络 [{network_name}] 的 TUN 已重建"),
                },
            )
        }
        Ok(summary) => NodeCommandResult::rejected(
            request_id,
            restart_failure_problem(&summary).for_network(network_name),
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, network_name),
    }
}

async fn update_runtime_routing(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    command: super::NodeUpdateRoutingCommand,
) -> NodeCommandResult {
    let network_name = command.network_name.clone();
    match runtime.update_routing(command).await {
        Ok(result) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::Completed {
                message: format!(
                    "网络 [{network_name}] 路由已热更新: mode={}, exit_node={}, is_exit_node={}",
                    result.mode,
                    result.exit_node.as_deref().unwrap_or("none"),
                    result.is_exit_node
                ),
            },
        ),
        Err(error) => runtime_rejection(request_id, error),
    }
}

async fn set_runtime_network_role(
    runtime: &NetworkRuntimeManager,
    request_id: u64,
    command: super::NodeSetNetworkRoleCommand,
) -> NodeCommandResult {
    let network_name = command.network_name.clone();
    let role = command.role;
    let enabled = command.enabled;
    match runtime.set_network_role(command).await {
        Ok(result) => NodeCommandResult::completed(
            request_id,
            NodeCommandOutcome::Completed {
                message: format!(
                    "网络 [{network_name}] 角色已热更新: {role:?} enabled={enabled}; 当前角色={:?}",
                    result.roles
                ),
            },
        ),
        Err(error) => runtime_rejection_for_network(request_id, error, &network_name),
    }
}

fn completed_summary(request_id: u64, summary: StartSummary, action: &str) -> NodeCommandResult {
    NodeCommandResult::completed(
        request_id,
        NodeCommandOutcome::Completed {
            message: summary.message(action),
        },
    )
}

fn runtime_rejection(request_id: u64, error: RuntimeControlError) -> NodeCommandResult {
    runtime_rejection_scoped(request_id, error, None)
}

fn runtime_rejection_for_network(
    request_id: u64,
    error: RuntimeControlError,
    network_name: impl Into<String>,
) -> NodeCommandResult {
    runtime_rejection_scoped(request_id, error, Some(network_name.into()))
}

fn runtime_rejection_scoped(
    request_id: u64,
    error: RuntimeControlError,
    network_name: Option<String>,
) -> NodeCommandResult {
    let mut problem = runtime_control_problem(&error);
    if let Some(reason) = error.conflict_reason() {
        problem = problem.with_param("reason", reason);
    }
    if error.is_storage_error() {
        problem = problem.with_param("error_kind", "storage");
    }
    if let Some(network_name) = network_name {
        problem = problem.for_network(network_name);
    }
    NodeCommandResult::rejected(request_id, problem)
}

fn network_setup_problem(
    stage: NetworkSetupStage,
    message: impl Into<String>,
    network_name: Option<String>,
) -> NodeProblem {
    let code = network_setup_problem_code(stage);
    let mut problem = NodeProblem::new(code, message)
        .with_message_key(stage.message_key())
        .retryable(!matches!(
            stage,
            NetworkSetupStage::PermissionDenied | NetworkSetupStage::PlatformUnsupported
        ));
    if let Some(network_name) = network_name {
        problem = problem.for_network(network_name);
    }
    problem
}

fn start_failure_problem(summary: &StartSummary, action: &str) -> NodeProblem {
    if let Some(failure) = summary
        .failed
        .iter()
        .find(|failure| failure.problem.is_some())
    {
        return failure
            .problem
            .clone()
            .expect("checked above")
            .for_network(failure.network_name.clone());
    }
    if let Some(failure) = summary
        .failed
        .iter()
        .find(|failure| failure.stage.is_some())
    {
        return network_setup_problem(
            failure.stage.expect("checked above"),
            failure.message.clone(),
            Some(failure.network_name.clone()),
        );
    }

    NodeProblem::new(NodeProblemCode::Unavailable, summary.message(action)).retryable(true)
}

fn restart_failure_problem(summary: &RestartSummary) -> NodeProblem {
    if let Some(failure) = summary
        .failed
        .iter()
        .find(|failure| failure.problem.is_some())
    {
        return failure
            .problem
            .clone()
            .expect("checked above")
            .for_network(failure.network_name.clone());
    }
    if let Some(failure) = summary
        .failed
        .iter()
        .find(|failure| failure.stage.is_some())
    {
        return network_setup_problem(
            failure.stage.expect("checked above"),
            failure.message.clone(),
            Some(failure.network_name.clone()),
        );
    }

    NodeProblem::new(NodeProblemCode::Unavailable, summary.message()).retryable(true)
}

async fn stop_networks(
    registry: &MultiNetworkRegistry,
    request_id: u64,
    networks: &[String],
    all: bool,
) -> NodeCommandResult {
    if all {
        return stop_all(registry, request_id).await;
    }

    let sessions = registry.get_all().await;
    let live_names: std::collections::HashSet<_> = sessions
        .iter()
        .map(|session| session.network_name.as_str())
        .collect();
    let missing: Vec<_> = networks
        .iter()
        .filter(|name| !live_names.contains(name.as_str()))
        .cloned()
        .collect();
    if !missing.is_empty() {
        let message = format!("网络未运行: {}", missing.join(", "));
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(NodeProblemCode::NotFound, message),
        );
    }

    for name in networks {
        if !registry.send_stop(Some(name.clone())) {
            return unavailable(request_id, "节点停止通道未就绪，未能下发停止指令");
        }
    }

    NodeCommandResult::completed(
        request_id,
        NodeCommandOutcome::Completed {
            message: format!("已下发停止 {} 个网络指令", networks.len()),
        },
    )
}

async fn stop_all(registry: &MultiNetworkRegistry, request_id: u64) -> NodeCommandResult {
    if !registry.send_stop(None) {
        return unavailable(request_id, "节点停止通道未就绪，未能下发停止指令");
    }

    NodeCommandResult::completed(
        request_id,
        NodeCommandOutcome::Completed {
            message: "已下发停止全部网络指令".into(),
        },
    )
}

async fn probe_peer(
    registry: &MultiNetworkRegistry,
    request_id: u64,
    command: super::NodeProbePeerCommand,
) -> NodeCommandResult {
    let sessions = registry.get_all().await;
    let Some(session) = sessions
        .iter()
        .find(|session| session.network_name == command.network_name)
    else {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(
                NodeProblemCode::NotFound,
                format!("网络未运行: {}", command.network_name),
            )
            .for_network(command.network_name),
        );
    };

    let timeout_ms = command.timeout_ms.clamp(100, 5_000);
    let Some(outcome) = session
        .p2p
        .probe_peer_now(&command.target, Duration::from_millis(timeout_ms))
        .await
    else {
        return NodeCommandResult::rejected(
            request_id,
            NodeProblem::new(
                NodeProblemCode::NotFound,
                format!("未找到在线 Peer: {}", command.target),
            )
            .for_network(command.network_name),
        );
    };

    NodeCommandResult::completed(
        request_id,
        NodeCommandOutcome::Probe(NodePeerProbeSnapshot {
            peer_id: outcome.client_id,
            virtual_ipv6: outcome.virtual_ip,
            endpoint: outcome.endpoint,
            rtt_us: outcome.rtt_us,
            p2p_active: outcome.p2p_active,
            timed_out: outcome.timed_out,
        }),
    )
}

fn unavailable(request_id: u64, message: impl Into<String>) -> NodeCommandResult {
    NodeCommandResult::rejected(
        request_id,
        NodeProblem::new(NodeProblemCode::Unavailable, message).retryable(true),
    )
}

async fn refresh_embedded_services(state: &NodeStateStore, services: &EmbeddedServiceManager) {
    use super::state::NodeReadSource::Services;

    let previous_services = state.snapshot().await.embedded_services;
    let runtime_services =
        match tokio::time::timeout(EMBEDDED_SERVICE_SNAPSHOT_TIMEOUT, services.list()).await {
            Ok(Ok(services)) => services,
            Ok(Err(error)) => {
                state
                    .record_source_read(Services, Err(&error.to_string()))
                    .await;
                return;
            }
            Err(error) => {
                state
                    .record_source_read(Services, Err(&error.to_string()))
                    .await;
                return;
            }
        };
    state
        .update_if_changed(|snapshot| {
            snapshot.relay_connections = runtime_services
                .iter()
                .flat_map(|service| {
                    service.relay_traffic.iter().map(|traffic| {
                        super::state::NodeRelayTrafficConnection {
                            network_name: service.network_name.clone(),
                            source_ip: traffic.source_ip,
                            destination_ip: traffic.destination_ip,
                            bytes: traffic.bytes,
                            last_seen_unix_ms: traffic.last_seen_unix_ms,
                        }
                    })
                })
                .collect();
            // Commands own lifecycle transitions. Drop only unchanged running entries
            // that the service manager no longer reports.
            snapshot.embedded_services.retain(|service| {
                service.status != super::NodeEmbeddedServiceStatus::Running
                    || !previous_services.contains(service)
                    || runtime_services
                        .iter()
                        .any(|live| live.network_name == service.network_name)
            });
            for service in &runtime_services {
                let projected = super::NodeEmbeddedServiceSnapshot::running_from_embedded(service);
                if let Some(existing) = snapshot
                    .embedded_services
                    .iter_mut()
                    .find(|existing| existing.network_name == projected.network_name)
                {
                    if existing.status == super::NodeEmbeddedServiceStatus::Running
                        && previous_services.contains(existing)
                    {
                        *existing = projected;
                    }
                } else {
                    snapshot.embedded_services.push(projected);
                }
            }
            snapshot
                .embedded_services
                .sort_by(|left, right| left.network_name.cmp(&right.network_name));
        })
        .await;
    state.record_source_read(Services, Ok(())).await;
}

/// Shared command bus backed by a live node runtime.
pub fn spawn_command_bus(
    state: NodeStateStore,
    registry: MultiNetworkRegistry,
    events: super::NodeEventBus,
) -> super::NodeCommandBus {
    let handler = NodeRuntimeHandler::new(state.clone(), registry);
    super::NodeCommandBus::spawn_with_state(Arc::new(handler), events, 32, state)
}

/// Spawn the command bus while sharing embedded service ownership with the
/// node supervisor. This lets UI commands and the supervisor act on the same
/// signaling/relay lifecycle instead of creating competing service owners.
pub fn spawn_command_bus_with_services(
    state: NodeStateStore,
    registry: MultiNetworkRegistry,
    events: super::NodeEventBus,
    services: EmbeddedServiceManager,
) -> super::NodeCommandBus {
    let handler = NodeRuntimeHandler::with_services(state.clone(), registry, services);
    super::NodeCommandBus::spawn_with_state(Arc::new(handler), events, 32, state)
}
