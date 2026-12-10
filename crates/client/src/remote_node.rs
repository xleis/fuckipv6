//! UI-side adapter for the long-running node process.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use fuckipv6_common::domain::{IdempotencyKey, NodeId};
use serde_json::Value;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::cli::commands::RuntimeOptions;
use crate::file_share::{
    FileDirectoryListing, FileOperationRequest, FileOperationResult, FileShareConfiguration,
    FileSharePreview, FileTransferHandle, FileTransferStatus, ListFileDirectoryRequest,
    StartFileTransferRequest,
};
use crate::local_ipc::{
    self, EndpointRole, FrameKind, IpcErrorCode, IpcRole, LocalCommand, LocalError, LocalEvent,
    LocalRequest, LocalResponse,
};
use crate::node::{
    NodeCommandBus, NodeCommandFuture, NodeCommandHandler, NodeCommandRequest, NodeCommandResult,
    NodeControlHealth, NodeEventBus, NodeEventKind, NodeOperationSnapshot, NodeProblem,
    NodeProblemCode, NodeStateStore, OperationClient, OperationClientError,
};
use crate::owner_security::audit::OwnerSecurityAudit;
use crate::runtime_process;

// Readiness waits for the persisted data plane, not just the IPC socket. Keep
// this outer guard above the supervisor's own startup deadline, otherwise a
// healthy startup is cancelled and its detached control process survives.
const INITIAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(70);
const RECONNECT_MIN: Duration = Duration::from_millis(100);
const RECONNECT_MAX: Duration = Duration::from_secs(2);

/// UI ownership of a connection to the node, never of the node itself.
pub struct RemoteNodeSession {
    runtime: Option<Runtime>,
    operations: RemoteOperationClient,
    file_owner: RemoteFileOwnerClient,
    file_transfer: RemoteFileTransferClient,
    state: NodeStateStore,
    commands: NodeCommandBus,
    events: NodeEventBus,
    cancel: watch::Sender<bool>,
    sync: Option<JoinHandle<()>>,
}

impl RemoteNodeSession {
    pub fn start(options: RuntimeOptions) -> Result<Self> {
        Self::start_with_role(options, IpcRole::WebUi)
    }

    /// Connect an arbitrary local UI adapter using its authenticated IPC role.
    ///
    /// The role is carried through the initial snapshot request, every command,
    /// and the event subscription so the node process can authorize each
    /// transport consistently.
    pub fn start_with_role(options: RuntimeOptions, role: IpcRole) -> Result<Self> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("fuckipv6-remote-node")
            .enable_all()
            .build()
            .context("无法创建 UI IPC 运行时")?;

        let (endpoint, state, commands, events, cancel, sync) =
            runtime.block_on(Self::connect_parts(options, role.clone()))?;
        let runtime_handle = runtime.handle().clone();
        let operations = RemoteOperationClient::new(
            endpoint.clone(),
            role.clone(),
            Some(runtime_handle.clone()),
        );
        let file_owner = RemoteFileOwnerClient::new(
            endpoint.clone(),
            role.clone(),
            Some(runtime_handle.clone()),
        );
        let file_transfer = RemoteFileTransferClient::new(endpoint, role, Some(runtime_handle));

        Ok(Self {
            runtime: Some(runtime),
            operations,
            file_owner,
            file_transfer,
            state,
            commands,
            events,
            cancel,
            sync: Some(sync),
        })
    }

    /// Connect from an existing Tokio runtime, as used by the async CLI/WebUI
    /// entrypoint. This avoids constructing and blocking on a nested runtime.
    pub async fn start_with_role_async(options: RuntimeOptions, role: IpcRole) -> Result<Self> {
        let (endpoint, state, commands, events, cancel, sync) =
            Self::connect_parts(options, role.clone()).await?;
        Ok(Self {
            runtime: None,
            operations: RemoteOperationClient::new(endpoint.clone(), role.clone(), None),
            file_owner: RemoteFileOwnerClient::new(endpoint.clone(), role.clone(), None),
            file_transfer: RemoteFileTransferClient::new(endpoint, role, None),
            state,
            commands,
            events,
            cancel,
            sync: Some(sync),
        })
    }

    async fn connect_parts(
        options: RuntimeOptions,
        role: IpcRole,
    ) -> Result<(
        local_ipc::LocalEndpoint,
        NodeStateStore,
        NodeCommandBus,
        NodeEventBus,
        watch::Sender<bool>,
        JoinHandle<()>,
    )> {
        let control = timeout(
            INITIAL_CONNECT_TIMEOUT,
            runtime_process::ensure_control(&options),
        )
        .await
        .context("连接节点控制面超时")??;

        let connected = async {
            let endpoint = local_ipc::endpoint(EndpointRole::Node)?;
            let snapshot = request_snapshot(&endpoint, role.clone()).await?;
            let state = NodeStateStore::new();
            state.replace_authoritative(snapshot).await;

            let configs = crate::config_manager::ConfigManager::new()?;
            let identity = configs.load_node_identity()?;
            let node_id = NodeId::from_public_key(&identity.public_key_bytes());
            let audit = Arc::new(OwnerSecurityAudit::new(configs.config_dir(), node_id)?);

            let events = NodeEventBus::default();
            let handler = Arc::new(RemoteNodeHandler {
                endpoint: endpoint.clone(),
                role: role.clone(),
            });
            let commands =
                NodeCommandBus::spawn_with_durable_audit(handler, events.clone(), 32, audit);
            let (cancel, cancel_rx) = watch::channel(false);
            let sync = tokio::spawn(sync_node_state(
                endpoint.clone(),
                role,
                state.clone(),
                cancel_rx,
            ));
            Ok::<_, anyhow::Error>((endpoint, state, commands, events, cancel, sync))
        }
        .await;

        match connected {
            Ok(parts) => {
                control.commit();
                Ok(parts)
            }
            Err(error) => {
                if let Err(cleanup_error) = control.rollback().await {
                    return Err(error.context(format!(
                        "首次 IPC 连接失败，且回滚本次启动的 control/node 失败: {cleanup_error:#}"
                    )));
                }
                Err(error)
            }
        }
    }

    pub fn state(&self) -> NodeStateStore {
        self.state.clone()
    }

    pub fn commands(&self) -> NodeCommandBus {
        self.commands.clone()
    }

    /// Event stream associated with `commands()`. UI transports use this to
    /// notify renderers after state or command revisions change.
    pub fn events(&self) -> NodeEventBus {
        self.events.clone()
    }

    /// Adapter for durable, idempotent write operations. The client borrows
    /// the session runtime so callers never need to block the UI executor on
    /// Tokio socket I/O.
    pub fn operations(&self) -> RemoteOperationClient {
        self.operations.clone()
    }

    /// Owner-only File configuration adapter. It is intentionally separate
    /// from the node command bus and never accepts a root through a manifest
    /// action or ordinary node command.
    pub fn file_owner(&self) -> RemoteFileOwnerClient {
        self.file_owner.clone()
    }

    /// Requester-side File transfer controls. Paths stay on the authenticated
    /// local IPC boundary and are never routed through node commands.
    pub fn file_transfer(&self) -> RemoteFileTransferClient {
        self.file_transfer.clone()
    }

    /// Disconnect the UI. The control and node processes deliberately keep
    /// running, including every active network session.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        let _ = self.cancel.send(true);
        let Some(runtime) = self.runtime.take() else {
            if let Some(sync) = self.sync.take() {
                sync.abort();
            }
            return;
        };
        if let Some(sync) = self.sync.take() {
            let _ = runtime.block_on(async { timeout(Duration::from_secs(2), sync).await });
        }
        runtime.shutdown_timeout(Duration::from_secs(2));
    }
}

/// Tokio-aware wrapper around the IPC operation client. Sessions created by
/// the synchronous desktop entrypoint own a dedicated runtime; async sessions use
/// the caller's runtime.
#[derive(Clone)]
pub struct RemoteOperationClient {
    client: OperationClient,
    runtime: Option<Handle>,
}

impl RemoteOperationClient {
    fn new(endpoint: local_ipc::LocalEndpoint, role: IpcRole, runtime: Option<Handle>) -> Self {
        Self {
            client: OperationClient::remote(endpoint, role),
            runtime,
        }
    }

    pub async fn submit(
        &self,
        context: crate::node::NodeCommandContext,
        request: NodeCommandRequest,
        idempotency_key: IdempotencyKey,
    ) -> std::result::Result<NodeOperationSnapshot, OperationClientError> {
        let client = self.client.clone();
        let future = async move { client.submit(context, request, idempotency_key).await };
        match &self.runtime {
            Some(runtime) => runtime.spawn(future).await.map_err(|error| {
                OperationClientError::Unavailable(format!("operation task failed: {error}"))
            })?,
            None => future.await,
        }
    }

    pub async fn lookup(
        &self,
        operation_id: &str,
    ) -> std::result::Result<Option<NodeOperationSnapshot>, OperationClientError> {
        let client = self.client.clone();
        let operation_id = operation_id.to_owned();
        let future = async move { client.lookup(&operation_id).await };
        match &self.runtime {
            Some(runtime) => runtime.spawn(future).await.map_err(|error| {
                OperationClientError::Unavailable(format!("operation task failed: {error}"))
            })?,
            None => future.await,
        }
    }

    pub async fn cancel(
        &self,
        context: crate::node::NodeCommandContext,
        operation_id: &str,
    ) -> std::result::Result<NodeOperationSnapshot, OperationClientError> {
        let client = self.client.clone();
        let operation_id = operation_id.to_owned();
        let future = async move { client.cancel(&context, &operation_id).await };
        match &self.runtime {
            Some(runtime) => runtime.spawn(future).await.map_err(|error| {
                OperationClientError::Unavailable(format!("operation task failed: {error}"))
            })?,
            None => future.await,
        }
    }
}

impl Drop for RemoteNodeSession {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Owner-only adapter for the local File lifecycle. Root references stay on
/// this same-user local IPC boundary and are never forwarded as node commands.
#[derive(Clone)]
pub struct RemoteFileOwnerClient {
    endpoint: local_ipc::LocalEndpoint,
    role: IpcRole,
    runtime: Option<Handle>,
}

impl RemoteFileOwnerClient {
    fn new(endpoint: local_ipc::LocalEndpoint, role: IpcRole, runtime: Option<Handle>) -> Self {
        Self {
            endpoint,
            role,
            runtime,
        }
    }

    pub async fn preview(
        &self,
        root_reference: &str,
        configuration: FileShareConfiguration,
    ) -> Result<FileSharePreview> {
        let endpoint = self.endpoint.clone();
        let role = self.role.clone();
        let root_reference = root_reference.to_owned();
        let future = async move {
            local_ipc::preview_file_share(&endpoint, role, &root_reference, configuration).await
        };
        match &self.runtime {
            Some(runtime) => runtime
                .spawn(future)
                .await
                .context("File owner preview task failed")?,
            None => future.await,
        }
    }

    pub async fn configure(
        &self,
        root_reference: &str,
        configuration: FileShareConfiguration,
    ) -> Result<crate::node::NodeFileCapabilitySnapshot> {
        let endpoint = self.endpoint.clone();
        let role = self.role.clone();
        let root_reference = root_reference.to_owned();
        let future = async move {
            local_ipc::configure_file_share(&endpoint, role, &root_reference, configuration).await
        };
        match &self.runtime {
            Some(runtime) => runtime
                .spawn(future)
                .await
                .context("File owner configure task failed")?,
            None => future.await,
        }
    }

    pub async fn disable(&self) -> Result<crate::node::NodeFileCapabilitySnapshot> {
        let endpoint = self.endpoint.clone();
        let role = self.role.clone();
        let future = async move { local_ipc::disable_file_share(&endpoint, role).await };
        match &self.runtime {
            Some(runtime) => runtime
                .spawn(future)
                .await
                .context("File owner disable task failed")?,
            None => future.await,
        }
    }
}

/// UI/CLI adapter for requester-side File transfers. The peer-visible share
/// path and the requester-local filesystem path are submitted only over the
/// same-user authenticated local IPC transport.
#[derive(Clone)]
pub struct RemoteFileTransferClient {
    endpoint: local_ipc::LocalEndpoint,
    role: IpcRole,
    runtime: Option<Handle>,
}

impl RemoteFileTransferClient {
    fn new(endpoint: local_ipc::LocalEndpoint, role: IpcRole, runtime: Option<Handle>) -> Self {
        Self {
            endpoint,
            role,
            runtime,
        }
    }

    pub async fn start(&self, request: StartFileTransferRequest) -> Result<FileTransferHandle> {
        let endpoint = self.endpoint.clone();
        let role = self.role.clone();
        let future = async move { local_ipc::start_file_transfer(&endpoint, role, request).await };
        match &self.runtime {
            Some(runtime) => runtime
                .spawn(future)
                .await
                .context("File transfer start task failed")?,
            None => future.await,
        }
    }

    pub async fn list_targets(&self) -> Result<Vec<crate::ipc::FilePeerTarget>> {
        let endpoint = self.endpoint.clone();
        let role = self.role.clone();
        let future = async move { local_ipc::list_file_targets(&endpoint, role).await };
        match &self.runtime {
            Some(runtime) => runtime
                .spawn(future)
                .await
                .context("File target discovery task failed")?,
            None => future.await,
        }
    }

    pub async fn list_directory(
        &self,
        request: ListFileDirectoryRequest,
    ) -> Result<FileDirectoryListing> {
        let endpoint = self.endpoint.clone();
        let role = self.role.clone();
        let future = async move { local_ipc::list_file_directory(&endpoint, role, request).await };
        match &self.runtime {
            Some(runtime) => runtime
                .spawn(future)
                .await
                .context("File directory browse task failed")?,
            None => future.await,
        }
    }

    pub async fn file_operation(
        &self,
        request: FileOperationRequest,
    ) -> Result<FileOperationResult> {
        let endpoint = self.endpoint.clone();
        let role = self.role.clone();
        let future = async move { local_ipc::file_operation(&endpoint, role, request).await };
        match &self.runtime {
            Some(runtime) => runtime
                .spawn(future)
                .await
                .context("File operation task failed")?,
            None => future.await,
        }
    }

    pub async fn list_transfers(&self) -> Result<Vec<FileTransferStatus>> {
        let endpoint = self.endpoint.clone();
        let role = self.role.clone();
        let future = async move { local_ipc::list_file_transfers(&endpoint, role).await };
        match &self.runtime {
            Some(runtime) => runtime
                .spawn(future)
                .await
                .context("File transfer status task failed")?,
            None => future.await,
        }
    }

    pub async fn cancel(&self, transfer_id: String, operation_id: String) -> Result<()> {
        self.control(transfer_id, operation_id, FileTransferControl::Cancel)
            .await
    }

    pub async fn pause(&self, transfer_id: String, operation_id: String) -> Result<()> {
        self.control(transfer_id, operation_id, FileTransferControl::Pause)
            .await
    }

    pub async fn resume(&self, transfer_id: String, operation_id: String) -> Result<()> {
        self.control(transfer_id, operation_id, FileTransferControl::Resume)
            .await
    }

    async fn control(
        &self,
        transfer_id: String,
        operation_id: String,
        command: FileTransferControl,
    ) -> Result<()> {
        let endpoint = self.endpoint.clone();
        let role = self.role.clone();
        let future = async move {
            match command {
                FileTransferControl::Cancel => {
                    local_ipc::cancel_file_transfer(&endpoint, role, transfer_id, operation_id)
                        .await
                }
                FileTransferControl::Pause => {
                    local_ipc::pause_file_transfer(&endpoint, role, transfer_id, operation_id).await
                }
                FileTransferControl::Resume => {
                    local_ipc::resume_file_transfer(&endpoint, role, transfer_id, operation_id)
                        .await
                }
            }
        };
        match &self.runtime {
            Some(runtime) => runtime
                .spawn(future)
                .await
                .context("File transfer control task failed")?,
            None => future.await,
        }
    }
}

#[derive(Clone, Copy)]
enum FileTransferControl {
    Cancel,
    Pause,
    Resume,
}

struct RemoteNodeHandler {
    endpoint: local_ipc::LocalEndpoint,
    role: IpcRole,
}

impl NodeCommandHandler for RemoteNodeHandler {
    fn handle(&self, request: NodeCommandRequest) -> NodeCommandFuture {
        let endpoint = self.endpoint.clone();
        let role = self.role.clone();
        Box::pin(async move {
            let request_id = request.request_id;
            match local_ipc::execute(&endpoint, role, request).await {
                Ok(result) => result,
                Err(error) => {
                    NodeCommandResult::rejected(request_id, remote_problem(request_id, error))
                }
            }
        })
    }
}

fn remote_problem(request_id: u64, error: anyhow::Error) -> NodeProblem {
    if error
        .to_string()
        .contains(&format!("request_id={request_id}"))
    {
        return NodeProblem::new(NodeProblemCode::Internal, error.to_string());
    }
    let Some(local) = error.downcast_ref::<LocalError>() else {
        return NodeProblem::new(NodeProblemCode::Unavailable, error.to_string()).retryable(true);
    };
    if let Some(problem) = &local.problem {
        return problem.clone();
    }
    let code = match local.code {
        IpcErrorCode::Unauthorized => NodeProblemCode::PermissionDenied,
        IpcErrorCode::VersionMismatch
        | IpcErrorCode::OversizedFrame
        | IpcErrorCode::MalformedFrame
        | IpcErrorCode::MalformedRequest
        | IpcErrorCode::RequestIdMismatch => NodeProblemCode::InvalidRequest,
        IpcErrorCode::BackendUnavailable | IpcErrorCode::EventGap | IpcErrorCode::Timeout => {
            NodeProblemCode::Unavailable
        }
        IpcErrorCode::NotFound => NodeProblemCode::NotFound,
        IpcErrorCode::Conflict => NodeProblemCode::Conflict,
        IpcErrorCode::Unsupported => NodeProblemCode::Unsupported,
        IpcErrorCode::Internal => NodeProblemCode::Internal,
    };
    NodeProblem::new(code, error.to_string()).retryable(local.retryable)
}

async fn request_snapshot(
    endpoint: &local_ipc::LocalEndpoint,
    role: IpcRole,
) -> Result<crate::node::NodeSnapshot> {
    request_snapshot_with_command(endpoint, role, LocalCommand::Snapshot).await
}

async fn request_snapshot_with_command(
    endpoint: &local_ipc::LocalEndpoint,
    role: IpcRole,
    command: LocalCommand,
) -> Result<crate::node::NodeSnapshot> {
    match local_ipc::request(
        endpoint,
        role,
        &LocalRequest {
            request_id: 1,
            command,
        },
    )
    .await?
    {
        LocalResponse::Snapshot { snapshot, .. } => Ok(*snapshot),
        other => bail!("节点 IPC 返回了意外快照响应: {other:?}"),
    }
}

async fn sync_node_state(
    endpoint: local_ipc::LocalEndpoint,
    role: IpcRole,
    state: NodeStateStore,
    mut cancel: watch::Receiver<bool>,
) {
    let mut backoff = RECONNECT_MIN;
    loop {
        if *cancel.borrow() {
            return;
        }
        match sync_subscription(&endpoint, role.clone(), &state, &mut cancel).await {
            Ok(()) if *cancel.borrow() => return,
            Ok(()) => {
                state
                    .set_control_health(NodeControlHealth::Unavailable)
                    .await;
            }
            Err(error) => {
                // This is a local adapter observation. The authoritative node
                // revision stays untouched, and a later snapshot proves the
                // control connection has recovered.
                state
                    .set_control_health(NodeControlHealth::Unavailable)
                    .await;
                tracing::debug!(%error, "节点事件订阅断开，将从权威快照重同步");
            }
        }

        tokio::select! {
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    return;
                }
            }
            _ = sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(RECONNECT_MAX);
    }
}

async fn sync_subscription(
    endpoint: &local_ipc::LocalEndpoint,
    role: IpcRole,
    state: &NodeStateStore,
    cancel: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut connection = local_ipc::connect(endpoint, role.clone()).await?;
    connection
        .send(
            FrameKind::Request,
            &LocalRequest {
                request_id: 2,
                command: LocalCommand::Subscribe {
                    after_sequence: None,
                },
            },
        )
        .await?;

    let (kind, payload): (FrameKind, Value) = connection.receive().await?;
    let snapshot = match kind {
        FrameKind::Response => {
            match serde_json::from_value::<LocalResponse>(payload)
                .context("无法解析节点订阅响应")?
            {
                LocalResponse::Subscribed {
                    snapshot,
                    event_sequence,
                } => {
                    tracing::trace!(event_sequence, "节点事件订阅已建立");
                    *snapshot
                }
                response => bail!("节点订阅收到意外响应: {response:?}"),
            }
        }
        FrameKind::Error => {
            let error: LocalError =
                serde_json::from_value(payload).context("无法解析节点订阅错误响应")?;
            bail!(error);
        }
        kind => bail!("节点订阅收到意外帧: {kind:?}"),
    };
    let mut revision = snapshot.revision;
    state.replace_authoritative(snapshot).await;
    let mut snapshot_command = LocalCommand::CachedSnapshot;

    loop {
        let next = tokio::select! {
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    return Ok(());
                }
                continue;
            }
            next = connection.receive_next::<Value>() => next?,
        };
        let (kind, value) = next;
        match kind {
            FrameKind::Event => {
                let event: LocalEvent =
                    serde_json::from_value(value).context("无法解析节点事件")?;
                let NodeEventKind::StateChanged { revision: notified } = event.event.kind else {
                    continue;
                };
                if notified <= revision {
                    continue;
                }
                // A refreshed snapshot can itself publish StateChanged. Read
                // the already-published revision without triggering refresh.
                let snapshot = match request_snapshot_with_command(
                    endpoint,
                    role.clone(),
                    snapshot_command.clone(),
                )
                .await
                {
                    Err(error)
                        if snapshot_command == LocalCommand::CachedSnapshot
                            && error.downcast_ref::<LocalError>().is_some_and(|error| {
                                error.code == IpcErrorCode::MalformedRequest
                            }) =>
                    {
                        // Older running daemons do not recognize the new
                        // command. Retain the previous behavior for this connection.
                        snapshot_command = LocalCommand::Snapshot;
                        request_snapshot(endpoint, role.clone()).await?
                    }
                    result => result?,
                };
                revision = snapshot.revision;
                state.replace_authoritative(snapshot).await;
            }
            FrameKind::Error => {
                let error: LocalError =
                    serde_json::from_value(value).context("无法解析节点事件错误")?;
                bail!(error);
            }
            FrameKind::Pong => {}
            other => bail!("节点事件流收到意外帧: {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_remote_errors_map_to_fail_closed_problems() {
        let problem = remote_problem(
            9,
            anyhow::Error::new(
                LocalError::new(IpcErrorCode::BackendUnavailable, "node offline").retryable(true),
            ),
        );
        assert_eq!(problem.code, NodeProblemCode::Unavailable);
        assert!(problem.retryable);

        let problem = remote_problem(
            9,
            anyhow::Error::new(LocalError::new(IpcErrorCode::Unsupported, "unsupported")),
        );
        assert_eq!(problem.code, NodeProblemCode::Unsupported);
        assert!(!problem.retryable);
    }

    #[test]
    fn typed_remote_errors_preserve_the_full_structured_problem() {
        let original = NodeProblem::new(
            NodeProblemCode::ResourceExhausted,
            "firewall capacity exhausted",
        )
        .with_message_key("exit.local.problem.resource_insufficient")
        .retryable(true);
        let problem = remote_problem(9, anyhow::Error::new(LocalError::problem(original.clone())));
        assert_eq!(problem, original);
    }

    #[test]
    fn transport_errors_are_retryable_unavailable() {
        let problem = remote_problem(4, anyhow::anyhow!("connection reset"));
        assert_eq!(problem.code, NodeProblemCode::Unavailable);
        assert!(problem.retryable);
    }
}
