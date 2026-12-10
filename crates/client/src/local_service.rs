//! Long-running authenticated IPC service for the node control boundary.
//!
//! The transport in [`crate::local_ipc`] owns framing, peer authentication and
//! timeouts. This module owns connection lifecycle and delegates every command
//! to the same [`NodeCommandBus`] used by CLI, desktop and WebUI adapters.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use serde_json::Value;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tracing::{debug, warn};

use crate::file_share::FileOwnerService;
use crate::file_share::FileTransferCommand;
use crate::ipc::{
    cancel_file_transfer, list_file_directory, list_file_transfers, pause_file_transfer,
    resume_file_transfer, start_file_transfer, MultiNetworkRegistry,
};
use crate::local_ipc::{
    EndpointRole, FrameKind, IpcErrorCode, LocalCommand, LocalConnection, LocalError, LocalEvent,
    LocalRequest, LocalResponse, LocalServer,
};
use crate::node::{
    NodeCommandBus, NodeCommandBusError, NodeCommandContext, NodeEventBus, NodeStateStore,
    OperationClientError, OperationService,
};

/// Commands may perform persistence and runtime transitions, so they get a
/// larger budget than individual frame I/O operations.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// Lifecycle commands can wait for stop, start and cleanup phases in sequence.
/// Keep the IPC budget above the runtime actor's longest 60 second deadline so
/// the actor can report its own outcome instead of being reported as an IPC
/// timeout while it is still completing cleanup.
pub const LIFECYCLE_COMMAND_TIMEOUT: Duration = Duration::from_secs(90);
/// Owner-selected directory scans can outlive a normal control command.
pub const FILE_OWNER_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CONNECTIONS: usize = 64;
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Serve authenticated node commands and ordered events until `shutdown`.
///
/// Shutdown stops accepting, asks connection tasks to exit, waits briefly for
/// graceful completion, then aborts remaining I/O. The [`LocalServer`] guard is
/// dropped only after all connection tasks release it, so the Unix socket is
/// removed on both normal shutdown and task failure.
pub async fn serve_node(
    server: LocalServer,
    commands: NodeCommandBus,
    state: NodeStateStore,
    events: NodeEventBus,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    serve_node_inner(
        server,
        commands,
        state,
        events,
        None,
        None,
        Arc::new(AtomicBool::new(true)),
        shutdown,
        None,
    )
    .await
}

/// Serve a node whose lifecycle is owned by this process. Unlike the generic
/// [`serve_node`] entrypoint, this variant can honor `StopNode`: it acknowledges
/// the request only after arming the same shutdown channel that tears down the
/// listener and all active subscriptions.
pub(crate) struct OwnedNodeServices {
    pub(crate) file_owner: FileOwnerService,
    pub(crate) registry: MultiNetworkRegistry,
}

pub(crate) async fn serve_owned_node(
    server: LocalServer,
    commands: NodeCommandBus,
    state: NodeStateStore,
    events: NodeEventBus,
    services: OwnedNodeServices,
    ready: Arc<AtomicBool>,
    shutdown: watch::Sender<bool>,
) -> Result<()> {
    let OwnedNodeServices {
        file_owner,
        registry,
    } = services;
    let shutdown_rx = shutdown.subscribe();
    serve_node_inner(
        server,
        commands,
        state,
        events,
        Some(file_owner),
        Some(registry),
        ready,
        shutdown_rx,
        Some(shutdown),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_node_inner(
    server: LocalServer,
    commands: NodeCommandBus,
    state: NodeStateStore,
    events: NodeEventBus,
    file_owner: Option<FileOwnerService>,
    registry: Option<MultiNetworkRegistry>,
    ready: Arc<AtomicBool>,
    mut shutdown: watch::Receiver<bool>,
    stop_controller: Option<watch::Sender<bool>>,
) -> Result<()> {
    if server.role() != EndpointRole::Node {
        bail!("节点命令服务只能绑定 node IPC endpoint");
    }

    let operations = OperationService::persistent_for_endpoint(
        server.endpoint(),
        commands.clone(),
        state.clone(),
        events.clone(),
    )?;

    let server = Arc::new(server);
    let mut connections = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => break,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                log_connection_result(result);
            }
            accepted = server.accept_raw(), if connections.len() < MAX_CONNECTIONS => {
                match accepted {
                    Ok(connection) => {
                        let task_server = Arc::clone(&server);
                        let task_services = ConnectionServices {
                            commands: commands.clone(),
                            state: state.clone(),
                            events: events.clone(),
                            operations: operations.clone(),
                            file_owner: file_owner.clone(),
                            registry: registry.clone(),
                            ready: Arc::clone(&ready),
                        };
                        let task_shutdown = shutdown.clone();
                        let task_stop_controller = stop_controller.clone();
                        connections.spawn(async move {
                            let mut connection = task_server.finish_handshake(connection).await?;
                            debug!(
                                peer_euid = connection.peer().euid,
                                peer_pid = connection.peer().pid,
                                "本地 IPC 已认证"
                            );
                            serve_connection(
                                &mut connection,
                                task_services,
                                task_shutdown,
                                task_stop_controller,
                            )
                            .await
                        });
                    }
                    Err(error) => {
                        warn!(%error, "接受本地 IPC 连接失败");
                        tokio::select! {
                            _ = wait_for_shutdown(&mut shutdown) => break,
                            _ = sleep(ACCEPT_ERROR_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    }

    // Stop accepting before draining peers. Connection tasks keep their own
    // Arc until they observe shutdown, so the endpoint is removed only after
    // all users of the listener have exited.
    drop(server);
    let drain = async {
        while let Some(result) = connections.join_next().await {
            log_connection_result(result);
        }
    };
    if timeout(SHUTDOWN_GRACE, drain).await.is_err() {
        warn!("本地 IPC 关闭超时，正在中止剩余连接");
        connections.abort_all();
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                if !error.is_cancelled() {
                    warn!(%error, "中止本地 IPC 连接任务失败");
                }
            }
        }
    }

    debug!("本地 IPC 服务已关闭");
    Ok(())
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    loop {
        match shutdown.changed().await {
            Ok(()) if *shutdown.borrow() => return,
            Ok(()) => {}
            // Losing the service owner is itself a shutdown condition. Leaving
            // the listener alive without a supervisor would create an orphan.
            Err(_) => return,
        }
    }
}

#[derive(Clone)]
struct ConnectionServices {
    commands: NodeCommandBus,
    state: NodeStateStore,
    events: NodeEventBus,
    operations: OperationService,
    file_owner: Option<FileOwnerService>,
    registry: Option<MultiNetworkRegistry>,
    ready: Arc<AtomicBool>,
}

async fn serve_connection(
    connection: &mut LocalConnection,
    services: ConnectionServices,
    mut shutdown: watch::Receiver<bool>,
    stop_controller: Option<watch::Sender<bool>>,
) -> Result<()> {
    let ConnectionServices {
        commands,
        state,
        events,
        operations,
        file_owner,
        registry,
        ready,
    } = services;
    loop {
        let (kind, payload) = tokio::select! {
            _ = wait_for_shutdown(&mut shutdown) => return Ok(()),
            received = connection.receive::<Value>() => match received {
                Ok(frame) => frame,
                // A client that closes its socket between requests (health
                // probes, one-shot CLI calls, adapters that reconnect per poll)
                // is a normal disconnect. Treating it as a connection error
                // turns every probe into an error line and makes long-running
                // hosts grow the log without bound.
                Err(error) if is_clean_disconnect(&error) => return Ok(()),
                Err(error) => return Err(error),
            },
        };

        let request: LocalRequest = match kind {
            FrameKind::Request => match serde_json::from_value(payload) {
                Ok(request) => request,
                Err(error) => {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::MalformedRequest,
                            format!("无法解析本地 IPC 请求: {error}"),
                        ),
                    )
                    .await?;
                    continue;
                }
            },
            FrameKind::Ping => {
                if ready.load(Ordering::Acquire) {
                    connection.send(FrameKind::Pong, &()).await?;
                } else {
                    send_local_error(
                        connection,
                        LocalError::new(IpcErrorCode::BackendUnavailable, "节点数据面仍在启动")
                            .retryable(true),
                    )
                    .await?;
                }
                continue;
            }
            other => {
                send_local_error(
                    connection,
                    LocalError::new(
                        IpcErrorCode::MalformedRequest,
                        format!("本地 IPC 服务收到意外帧: {other:?}"),
                    ),
                )
                .await?;
                continue;
            }
        };

        match request.command {
            LocalCommand::Snapshot | LocalCommand::CachedSnapshot => {
                // State producers publish projections independently. Snapshot
                // requests only read the current store and never run persistence,
                // service observation, or host-interface enumeration.
                // Capture the boundary before the snapshot. If a state update
                // races this read, its event remains after the returned
                // boundary and the client can safely apply it later.
                let event_sequence = events.latest_sequence();
                let snapshot = state.snapshot().await;
                connection
                    .send_response(&LocalResponse::Snapshot {
                        snapshot: Box::new(snapshot),
                        event_sequence,
                    })
                    .await?;
            }
            LocalCommand::DataplaneMetrics => {
                let Some(registry) = registry.as_ref() else {
                    send_local_error(
                        connection,
                        LocalError::new(IpcErrorCode::Unsupported, "当前节点服务未启用数据面统计"),
                    )
                    .await?;
                    continue;
                };
                let snapshots = crate::ipc::network_dataplane_snapshots(registry).await;
                connection
                    .send_response(&LocalResponse::DataplaneMetrics(snapshots))
                    .await?;
            }
            crate::local_ipc::LocalCommand::Execute(command_request) => {
                if request.request_id != command_request.request_id {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::RequestIdMismatch,
                            format!(
                                "本地 IPC 外层 request_id={} 与节点命令 request_id={} 不一致",
                                request.request_id, command_request.request_id
                            ),
                        ),
                    )
                    .await?;
                    continue;
                }

                let command_timeout = command_timeout(&command_request.command);
                let snapshot = state.snapshot().await;
                let source = format!(
                    "local_ipc:{:?}:pid={:?}",
                    connection
                        .verified_client_role()
                        .cloned()
                        .unwrap_or(crate::local_ipc::IpcRole::Control),
                    connection.peer().pid
                );
                let context = NodeCommandContext::local_owner_for_snapshot(&snapshot, source);
                let result = match timeout(
                    command_timeout,
                    commands.execute(context, command_request),
                )
                .await
                {
                    Ok(Ok(result)) => result,
                    Ok(Err(error)) => {
                        send_local_error(connection, command_bus_error(error)).await?;
                        continue;
                    }
                    Err(_) => {
                        send_local_error(
                            connection,
                            LocalError::new(
                                IpcErrorCode::Timeout,
                                format!("节点命令在 {} 秒内未完成", command_timeout.as_secs()),
                            )
                            .retryable(true),
                        )
                        .await?;
                        continue;
                    }
                };

                if result.request_id != request.request_id {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::RequestIdMismatch,
                            format!(
                                "节点命令响应 request_id={} 与请求 request_id={} 不一致",
                                result.request_id, request.request_id
                            ),
                        ),
                    )
                    .await?;
                    continue;
                }
                connection
                    .send_response(&LocalResponse::NodeCommand(Box::new(result)))
                    .await?;
            }
            crate::local_ipc::LocalCommand::SubmitOperation {
                request: command_request,
                idempotency_key,
                source,
            } => {
                if request.request_id != command_request.request_id {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::RequestIdMismatch,
                            format!(
                                "本地 IPC 外层 request_id={} 与节点命令 request_id={} 不一致",
                                request.request_id, command_request.request_id
                            ),
                        ),
                    )
                    .await?;
                    continue;
                }

                let snapshot = state.snapshot().await;
                let context = NodeCommandContext::local_owner_for_snapshot(&snapshot, source);
                let result = match timeout(
                    COMMAND_TIMEOUT,
                    operations.submit(context, command_request, idempotency_key),
                )
                .await
                {
                    Ok(Ok((operation, _created))) => operation,
                    Ok(Err(error)) => {
                        send_local_error(connection, LocalError::operation(error)).await?;
                        continue;
                    }
                    Err(_) => {
                        send_local_error(
                            connection,
                            LocalError::new(
                                IpcErrorCode::Timeout,
                                format!("节点操作提交在 {} 秒内未完成", COMMAND_TIMEOUT.as_secs()),
                            )
                            .retryable(true),
                        )
                        .await?;
                        continue;
                    }
                };

                connection
                    .send_response(&LocalResponse::Operation(Box::new(result)))
                    .await?;
            }
            crate::local_ipc::LocalCommand::LookupOperation { operation_id } => {
                match operations.lookup(&operation_id) {
                    Some(operation) => {
                        connection
                            .send_response(&LocalResponse::Operation(Box::new(operation)))
                            .await?;
                    }
                    None => {
                        send_local_error(
                            connection,
                            LocalError::new(
                                IpcErrorCode::NotFound,
                                format!("节点操作不存在: {operation_id}"),
                            ),
                        )
                        .await?;
                    }
                }
            }
            crate::local_ipc::LocalCommand::CancelOperation {
                operation_id,
                source,
            } => {
                let snapshot = state.snapshot().await;
                let context = NodeCommandContext::local_owner_for_snapshot(&snapshot, source);
                match operations.cancel(&context, &operation_id) {
                    Ok(operation) => {
                        connection
                            .send_response(&LocalResponse::Operation(Box::new(operation)))
                            .await?;
                    }
                    Err(OperationClientError::NotFound(_)) => {
                        send_local_error(
                            connection,
                            LocalError::new(
                                crate::local_ipc::IpcErrorCode::NotFound,
                                format!("节点操作不存在: {operation_id}"),
                            ),
                        )
                        .await?;
                    }
                    Err(OperationClientError::CancelRejected(problem)) => {
                        send_local_error(connection, LocalError::problem(problem)).await?;
                    }
                    Err(error) => {
                        send_local_error(
                            connection,
                            LocalError::new(
                                crate::local_ipc::IpcErrorCode::BackendUnavailable,
                                error.to_string(),
                            )
                            .retryable(true),
                        )
                        .await?;
                    }
                }
            }
            crate::local_ipc::LocalCommand::PreviewFileShare {
                root_reference,
                configuration,
            } => {
                let Some(file_owner) = file_owner.as_ref() else {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::Unsupported,
                            "当前节点服务未启用 File owner 协调器",
                        ),
                    )
                    .await?;
                    continue;
                };
                match timeout(
                    FILE_OWNER_COMMAND_TIMEOUT,
                    file_owner.preview(root_reference.as_str(), &configuration),
                )
                .await
                {
                    Ok(Ok(preview)) => {
                        connection
                            .send_response(&LocalResponse::FileSharePreview(Box::new(preview)))
                            .await?;
                    }
                    Ok(Err(error)) => {
                        send_local_error(connection, LocalError::file_share(error)).await?;
                    }
                    Err(_) => {
                        send_local_error(
                            connection,
                            LocalError::new(IpcErrorCode::Timeout, "File 共享预览超时")
                                .retryable(true),
                        )
                        .await?;
                    }
                }
            }
            crate::local_ipc::LocalCommand::ConfigureFileShare {
                root_reference,
                configuration,
            } => {
                let Some(file_owner) = file_owner.as_ref() else {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::Unsupported,
                            "当前节点服务未启用 File owner 协调器",
                        ),
                    )
                    .await?;
                    continue;
                };
                match timeout(
                    FILE_OWNER_COMMAND_TIMEOUT,
                    file_owner.enable_or_configure(root_reference.as_str(), configuration),
                )
                .await
                {
                    Ok(Ok(snapshot)) => {
                        connection
                            .send_response(&LocalResponse::FileShareConfigured(Box::new(snapshot)))
                            .await?;
                    }
                    Ok(Err(error)) => {
                        send_local_error(connection, LocalError::file_share(error)).await?;
                    }
                    Err(_) => {
                        send_local_error(
                            connection,
                            LocalError::new(IpcErrorCode::Timeout, "File 共享配置超时")
                                .retryable(true),
                        )
                        .await?;
                    }
                }
            }
            crate::local_ipc::LocalCommand::DisableFileShare => {
                let Some(file_owner) = file_owner.as_ref() else {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::Unsupported,
                            "当前节点服务未启用 File owner 协调器",
                        ),
                    )
                    .await?;
                    continue;
                };
                match timeout(FILE_OWNER_COMMAND_TIMEOUT, file_owner.disable()).await {
                    Ok(Ok(snapshot)) => {
                        connection
                            .send_response(&LocalResponse::FileShareDisabled(Box::new(snapshot)))
                            .await?;
                    }
                    Ok(Err(error)) => {
                        send_local_error(connection, LocalError::file_share(error)).await?;
                    }
                    Err(_) => {
                        send_local_error(
                            connection,
                            LocalError::new(IpcErrorCode::Timeout, "File 共享停用超时")
                                .retryable(true),
                        )
                        .await?;
                    }
                }
            }
            crate::local_ipc::LocalCommand::FileTransfer(command) => {
                let Some(registry) = registry.as_ref() else {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::Unsupported,
                            "当前节点服务未启用 File 传输控制面",
                        ),
                    )
                    .await?;
                    continue;
                };
                let result = match command {
                    FileTransferCommand::Start(request) => {
                        start_file_transfer(registry, Box::new(request))
                            .await
                            .map(LocalResponse::FileTransferStarted)
                    }
                    FileTransferCommand::Cancel {
                        transfer_id,
                        operation_id,
                    } => cancel_file_transfer(registry, transfer_id, operation_id)
                        .await
                        .map(|()| LocalResponse::FileTransferAccepted),
                    FileTransferCommand::Pause {
                        transfer_id,
                        operation_id,
                    } => pause_file_transfer(registry, transfer_id, operation_id)
                        .await
                        .map(|()| LocalResponse::FileTransferAccepted),
                    FileTransferCommand::Resume {
                        transfer_id,
                        operation_id,
                    } => resume_file_transfer(registry, transfer_id, operation_id)
                        .await
                        .map(|()| LocalResponse::FileTransferAccepted),
                };
                match result {
                    Ok(response) => connection.send_response(&response).await?,
                    Err(error) => {
                        send_local_error(connection, LocalError::file_transfer(error)).await?;
                    }
                }
            }
            LocalCommand::ListFileTargets => {
                let Some(registry) = registry.as_ref() else {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::Unsupported,
                            "当前节点服务未启用 File 控制面",
                        ),
                    )
                    .await?;
                    continue;
                };
                let targets = crate::ipc::list_file_targets(registry).await;
                connection
                    .send_response(&LocalResponse::FileTargets(targets))
                    .await?;
            }
            crate::local_ipc::LocalCommand::ListFileDirectory(request) => {
                let Some(registry) = registry.as_ref() else {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::Unsupported,
                            "当前节点服务未启用 File 目录浏览控制面",
                        ),
                    )
                    .await?;
                    continue;
                };
                match list_file_directory(registry, Box::new(request)).await {
                    Ok(listing) => {
                        connection
                            .send_response(&LocalResponse::FileDirectoryListing(Box::new(listing)))
                            .await?;
                    }
                    Err(error) => {
                        send_local_error(connection, LocalError::file_directory(error)).await?;
                    }
                }
            }
            crate::local_ipc::LocalCommand::FileOperation(request) => {
                let Some(registry) = registry.as_ref() else {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::Unsupported,
                            "当前节点服务未启用 File 操作控制面",
                        ),
                    )
                    .await?;
                    continue;
                };
                match crate::ipc::file_operation(registry, Box::new(request)).await {
                    Ok(result) => {
                        connection
                            .send_response(&LocalResponse::FileOperationResult(Box::new(result)))
                            .await?
                    }
                    Err(error) => {
                        send_local_error(connection, LocalError::file_directory(error)).await?
                    }
                }
            }
            crate::local_ipc::LocalCommand::ListFileTransfers => {
                let Some(registry) = registry.as_ref() else {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::Unsupported,
                            "当前节点服务未启用 File 传输控制面",
                        ),
                    )
                    .await?;
                    continue;
                };
                match list_file_transfers(registry).await {
                    Ok(statuses) => {
                        connection
                            .send_response(&LocalResponse::FileTransfers(statuses))
                            .await?;
                    }
                    Err(error) => {
                        send_local_error(connection, LocalError::file_transfer(error)).await?;
                    }
                }
            }
            crate::local_ipc::LocalCommand::Subscribe { after_sequence } => {
                stream_events(
                    connection,
                    state,
                    events,
                    shutdown.clone(),
                    request.request_id,
                    after_sequence,
                )
                .await?;
                return Ok(());
            }
            crate::local_ipc::LocalCommand::StopNode => match &stop_controller {
                Some(controller) => {
                    // The response is written before the service observes the
                    // shutdown channel. This lets the control process distinguish
                    // an acknowledged stop from a transport failure.
                    connection
                        .send_response(&LocalResponse::Accepted {
                            message: "节点正在停止".into(),
                        })
                        .await?;
                    let _ = controller.send(true);
                }
                None => {
                    // Standalone adapters that do not own a process lifetime must
                    // not acknowledge a no-op.
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::Unsupported,
                            "当前服务没有节点进程生命周期控制权",
                        ),
                    )
                    .await?;
                }
            },
        }
    }
}

fn command_timeout(command: &crate::node::NodeCommand) -> Duration {
    use crate::node::{NodeCommandKind, RESTART_TIMEOUT, START_TIMEOUT, STOP_TIMEOUT};

    let lifecycle_timeout = LIFECYCLE_COMMAND_TIMEOUT
        .max(STOP_TIMEOUT.max(START_TIMEOUT).max(RESTART_TIMEOUT) + Duration::from_secs(30));

    match command.kind() {
        NodeCommandKind::StartNetworks
        | NodeCommandKind::StopNetworks
        | NodeCommandKind::RestartNetworks
        | NodeCommandKind::RebuildTun
        | NodeCommandKind::CleanupResiduals
        | NodeCommandKind::CreateNetwork
        | NodeCommandKind::PreviewNetworkProfile
        | NodeCommandKind::UpdateNetworkProfile
        | NodeCommandKind::PublishNetworkDiscovery
        | NodeCommandKind::UpdateNetworkDiscovery
        | NodeCommandKind::UnpublishNetworkDiscovery
        | NodeCommandKind::JoinNetwork
        | NodeCommandKind::SubmitJoinRequest
        | NodeCommandKind::ReviewJoinRequest
        | NodeCommandKind::BatchReviewJoinRequests
        | NodeCommandKind::ChangeMemberLifecycle
        | NodeCommandKind::ChangeMemberLifecycleBatch
        | NodeCommandKind::WithdrawJoinRequest
        | NodeCommandKind::ResubmitJoinRequest
        | NodeCommandKind::CreateInvitation
        | NodeCommandKind::RevokeInvitation
        | NodeCommandKind::RedeemInvitation
        | NodeCommandKind::AcknowledgeMembershipPolicy
        | NodeCommandKind::LeaveNetwork
        | NodeCommandKind::StartNode
        | NodeCommandKind::StopNode
        | NodeCommandKind::RestartNode
        | NodeCommandKind::Shutdown => lifecycle_timeout,
        NodeCommandKind::GetSnapshot
        | NodeCommandKind::GetUiManifest
        | NodeCommandKind::GetDiagnostics
        | NodeCommandKind::RefreshDiscoveryIndex
        | NodeCommandKind::RetryDiscoveryIndex
        | NodeCommandKind::PreviewJoinNetwork
        | NodeCommandKind::ListJoinRequests
        | NodeCommandKind::ListNetworkMembers
        | NodeCommandKind::ListNetworkGroups
        | NodeCommandKind::PreviewNetworkGroups
        | NodeCommandKind::ApplyNetworkGroups
        | NodeCommandKind::PreviewMemberRemoval
        | NodeCommandKind::ListInvitations
        | NodeCommandKind::GetInvitationStatus
        | NodeCommandKind::PreviewInvitation
        | NodeCommandKind::GetBlacklist
        | NodeCommandKind::BanClient
        | NodeCommandKind::UnbanClient
        | NodeCommandKind::GetNetworkAllocation
        | NodeCommandKind::UpdateNetworkAllocation
        | NodeCommandKind::UpdateRouting
        | NodeCommandKind::SetNetworkRole
        | NodeCommandKind::SetLocalExitCapability
        | NodeCommandKind::SetNodeDisplayName
        | NodeCommandKind::RotateNodeIdentity
        | NodeCommandKind::ProbePeer
        | NodeCommandKind::GetConfiguration
        | NodeCommandKind::PreviewConfiguration
        | NodeCommandKind::ApplyConfiguration
        | NodeCommandKind::RollbackConfiguration
        | NodeCommandKind::GetConfigurationHistory
        | NodeCommandKind::GetPolicy
        | NodeCommandKind::PreviewPolicy
        | NodeCommandKind::PreviewPolicyRollback
        | NodeCommandKind::ApplyPolicy
        | NodeCommandKind::RollbackPolicy
        | NodeCommandKind::GetPolicyHistory
        | NodeCommandKind::TestPolicy
        | NodeCommandKind::GetTrafficPolicy
        | NodeCommandKind::PreviewTrafficPolicy
        | NodeCommandKind::PreviewTrafficPolicyRollback
        | NodeCommandKind::ApplyTrafficPolicy
        | NodeCommandKind::RollbackTrafficPolicy
        | NodeCommandKind::GetTrafficPolicyHistory
        | NodeCommandKind::TestTrafficPolicy
        | NodeCommandKind::GetCoordinatorCandidates
        | NodeCommandKind::UpdateCoordinatorCandidates
        | NodeCommandKind::PublishCoordinatorCandidateDeclaration
        | NodeCommandKind::SubmitAdminRecovery
        | NodeCommandKind::GetAdminRecoveryStatus
        | NodeCommandKind::ListAdminRecoveries
        | NodeCommandKind::RevokeAdminRecovery
        | NodeCommandKind::ExecuteAdminRecovery => COMMAND_TIMEOUT,
    }
}

async fn stream_events(
    connection: &mut LocalConnection,
    state: NodeStateStore,
    events: NodeEventBus,
    mut shutdown: watch::Receiver<bool>,
    request_id: u64,
    after_sequence: Option<u64>,
) -> Result<()> {
    // Subscription and boundary capture are atomic with respect to publish.
    // The snapshot is authoritative; events at or before the boundary are
    // intentionally not replayed because they are already represented by it.
    let (mut receiver, event_sequence) = events.subscribe_with_sequence();
    let snapshot = state.snapshot().await;
    if let Some(requested) = after_sequence {
        if requested != event_sequence {
            debug!(
                request_id,
                requested, event_sequence, "本地 IPC 订阅以权威快照重新同步事件边界"
            );
        }
    }
    connection
        .send_response(&LocalResponse::Subscribed {
            snapshot: Box::new(snapshot),
            event_sequence,
        })
        .await?;

    let mut cursor = event_sequence;
    loop {
        let event = tokio::select! {
            _ = wait_for_shutdown(&mut shutdown) => return Ok(()),
            received = receiver.recv() => received,
        };
        match event {
            Ok(event) => {
                if event.sequence <= cursor {
                    continue;
                }
                if cursor.checked_add(1) != Some(event.sequence) {
                    send_local_error(
                        connection,
                        LocalError::new(
                            IpcErrorCode::EventGap,
                            format!(
                                "本地 IPC 事件序号不连续: expected={}, actual={}",
                                cursor.saturating_add(1),
                                event.sequence
                            ),
                        )
                        .retryable(true),
                    )
                    .await?;
                    return Ok(());
                }
                cursor = event.sequence;
                connection.send_event(&LocalEvent { event }).await?;
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                send_local_error(
                    connection,
                    LocalError::new(
                        IpcErrorCode::EventGap,
                        format!("本地 IPC 事件缓冲溢出，丢弃 {skipped} 条事件"),
                    )
                    .retryable(true),
                )
                .await?;
                return Ok(());
            }
            Err(broadcast::error::RecvError::Closed) => {
                send_local_error(
                    connection,
                    LocalError::new(IpcErrorCode::BackendUnavailable, "节点事件总线已关闭")
                        .retryable(true),
                )
                .await?;
                return Ok(());
            }
        }
    }
}

async fn send_local_error(connection: &mut LocalConnection, error: LocalError) -> Result<()> {
    connection.send_error(&error).await
}

fn command_bus_error(error: NodeCommandBusError) -> LocalError {
    match error {
        NodeCommandBusError::Invalid(problem) => {
            LocalError::new(IpcErrorCode::MalformedRequest, problem.message)
        }
        NodeCommandBusError::Closed => {
            LocalError::new(IpcErrorCode::BackendUnavailable, "节点命令总线已关闭").retryable(true)
        }
        NodeCommandBusError::ResponseDropped(request_id) => LocalError::new(
            IpcErrorCode::BackendUnavailable,
            format!("节点命令 {request_id} 的结果通道已关闭"),
        )
        .retryable(true),
    }
}

/// Reports whether an IPC failure is a peer that simply stopped talking.
///
/// EOF, peer reset and broken pipe all mean "the other end is gone"; they carry
/// no service fault and must not be reported as connection errors.
fn is_clean_disconnect(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            )
        })
    })
}

fn log_connection_result(result: std::result::Result<Result<()>, tokio::task::JoinError>) {
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => debug!(%error, "本地 IPC 连接已结束"),
        Err(error) if error.is_cancelled() => {}
        Err(error) => warn!(%error, "本地 IPC 连接任务异常退出"),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn peer_disconnects_are_not_connection_errors() {
        let eof = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
            .context("读取本地 IPC 帧头失败");
        assert!(is_clean_disconnect(&eof));
        let reset = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        assert!(is_clean_disconnect(&reset));
        let broken = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        assert!(is_clean_disconnect(&broken));

        let timeout = anyhow::anyhow!("读取本地 IPC 帧超时");
        assert!(!is_clean_disconnect(&timeout));
        let malformed = anyhow::anyhow!("本地 IPC 帧 magic 不匹配");
        assert!(!is_clean_disconnect(&malformed));
    }
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use anyhow::Context;
    use tokio::sync::{mpsc, watch};

    use crate::file_share::FileOwnerService;
    use crate::local_ipc::{
        cancel_operation, connect, execute, lookup_operation, request, submit_operation,
        IpcErrorCode, IpcRole, LocalEndpoint, LocalError, LocalRequest,
    };
    use crate::node::{
        NodeCommand, NodeCommandFuture, NodeCommandHandler, NodeCommandOutcome, NodeCommandRequest,
        NodeCommandResult, NodeEventKind, NodeLogLevel, NodeProblem, NodeProblemCode,
        OperationClientError, RESTART_TIMEOUT, START_TIMEOUT, STOP_TIMEOUT,
    };
    use fuckipv6_common::domain::{IdempotencyKey, OperationState};

    #[test]
    fn lifecycle_ipc_timeout_exceeds_runtime_actor_deadlines() {
        let runtime_longest = STOP_TIMEOUT.max(START_TIMEOUT).max(RESTART_TIMEOUT);
        assert!(LIFECYCLE_COMMAND_TIMEOUT > runtime_longest);
        for command in [
            NodeCommand::StartNetworks {
                selection: crate::node::NodeNetworkSelection::None,
            },
            NodeCommand::StopNetworks {
                networks: Vec::new(),
                all: true,
            },
            NodeCommand::RestartNetworks {
                networks: Vec::new(),
                all: true,
            },
            NodeCommand::RebuildTun {
                network_name: "home".into(),
            },
            NodeCommand::StartNode,
            NodeCommand::StopNode,
            NodeCommand::RestartNode,
            NodeCommand::Shutdown,
        ] {
            assert_eq!(command_timeout(&command), LIFECYCLE_COMMAND_TIMEOUT);
        }
        assert_eq!(command_timeout(&NodeCommand::GetSnapshot), COMMAND_TIMEOUT);
        assert_eq!(
            command_timeout(&NodeCommand::SetNodeDisplayName(
                crate::node::NodeSetNodeDisplayNameCommand {
                    display_name: Some("edge-gateway".into()),
                },
            )),
            COMMAND_TIMEOUT
        );
    }

    #[derive(Clone)]
    struct EchoHandler;

    impl NodeCommandHandler for EchoHandler {
        fn handle(&self, request: NodeCommandRequest) -> NodeCommandFuture {
            self.run(request, None)
        }

        fn handle_authorized_cancellable(
            &self,
            _context: NodeCommandContext,
            request: NodeCommandRequest,
            cancel: watch::Receiver<bool>,
        ) -> NodeCommandFuture {
            self.run(request, Some(cancel))
        }
    }

    impl EchoHandler {
        fn run(
            &self,
            request: NodeCommandRequest,
            mut cancel: Option<watch::Receiver<bool>>,
        ) -> NodeCommandFuture {
            Box::pin(async move {
                if matches!(request.command, NodeCommand::GetDiagnostics) {
                    if let Some(cancel) = cancel.as_mut() {
                        if !*cancel.borrow() {
                            let _ = cancel.changed().await;
                        }
                        return NodeCommandResult::rejected(
                            request.request_id,
                            NodeProblem::new(
                                NodeProblemCode::Cancelled,
                                "diagnostics cancelled through IPC",
                            ),
                        );
                    }
                }
                if matches!(request.command, NodeCommand::StartNode) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                NodeCommandResult::completed(
                    request.request_id,
                    NodeCommandOutcome::Completed {
                        message: "echo".into(),
                    },
                )
            })
        }
    }

    struct Fixture {
        endpoint: LocalEndpoint,
        directory: PathBuf,
        state: NodeStateStore,
        events: NodeEventBus,
        shutdown: watch::Sender<bool>,
        service: tokio::task::JoinHandle<Result<()>>,
    }

    impl Fixture {
        async fn new(label: &str, event_capacity: usize) -> Result<Self> {
            Self::with_handler(label, event_capacity, Arc::new(EchoHandler)).await
        }

        async fn with_handler<H>(
            label: &str,
            event_capacity: usize,
            handler: Arc<H>,
        ) -> Result<Self>
        where
            H: NodeCommandHandler,
        {
            let events = NodeEventBus::new(event_capacity);
            let state = NodeStateStore::with_events(events.clone());
            Self::with_state_and_handler(label, state, events, handler).await
        }

        async fn with_owned_file_service(label: &str, event_capacity: usize) -> Result<Self> {
            let directory = std::env::temp_dir().join(format!(
                "fuckipv6-local-service-file-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("system clock before Unix epoch")
                    .as_nanos()
            ));
            std::fs::create_dir_all(&directory)?;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;

            let events = NodeEventBus::new(event_capacity);
            let state = NodeStateStore::with_events(events.clone());
            let commands = NodeCommandBus::spawn(Arc::new(EchoHandler), events.clone(), 8);
            let server = LocalServer::bind(
                LocalEndpoint::Path(directory.join("node.sock")),
                EndpointRole::Node,
            )
            .await?;
            let (shutdown, _shutdown_rx) = watch::channel(false);
            let file_owner = FileOwnerService::new(
                &directory,
                fuckipv6_common::domain::NodeId::from_public_key(
                    format!("local-service-file-{label}").as_bytes(),
                ),
                state.clone(),
            )?;
            let service = tokio::spawn(serve_owned_node(
                server,
                commands,
                state.clone(),
                events.clone(),
                OwnedNodeServices {
                    file_owner,
                    registry: MultiNetworkRegistry::new(),
                },
                Arc::new(AtomicBool::new(true)),
                shutdown.clone(),
            ));
            Ok(Self {
                endpoint: LocalEndpoint::Path(directory.join("node.sock")),
                directory,
                state,
                events,
                shutdown,
                service,
            })
        }

        async fn with_state_and_handler<H>(
            label: &str,
            state: NodeStateStore,
            events: NodeEventBus,
            handler: Arc<H>,
        ) -> Result<Self>
        where
            H: NodeCommandHandler,
        {
            let directory = std::env::temp_dir().join(format!(
                "fuckipv6-local-service-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("system clock before Unix epoch")
                    .as_nanos()
            ));
            std::fs::create_dir_all(&directory)?;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;

            let endpoint = LocalEndpoint::Path(directory.join("node.sock"));
            let commands = NodeCommandBus::spawn(handler, events.clone(), 8);
            let server = LocalServer::bind(endpoint.clone(), EndpointRole::Node).await?;
            let (shutdown, shutdown_rx) = watch::channel(false);
            let service = tokio::spawn(serve_node(
                server,
                commands,
                state.clone(),
                events.clone(),
                shutdown_rx,
            ));
            Ok(Self {
                endpoint,
                directory,
                state,
                events,
                shutdown,
                service,
            })
        }

        async fn finish(self) -> Result<()> {
            let socket_path = match &self.endpoint {
                LocalEndpoint::Path(path) => path.clone(),
            };
            self.shutdown
                .send(true)
                .context("service already stopped")?;
            timeout(Duration::from_secs(5), self.service)
                .await
                .context("local service shutdown timed out")???;
            assert!(
                !socket_path.exists(),
                "shutdown must remove the Unix socket"
            );
            std::fs::remove_dir_all(&self.directory)?;
            Ok(())
        }
    }

    fn socket_path(endpoint: &LocalEndpoint) -> &Path {
        match endpoint {
            LocalEndpoint::Path(path) => path,
        }
    }

    #[derive(Clone)]
    struct ClearNetworkOnSnapshotHandler {
        state: NodeStateStore,
    }

    impl NodeCommandHandler for ClearNetworkOnSnapshotHandler {
        fn handle(&self, request: NodeCommandRequest) -> NodeCommandFuture {
            let state = self.state.clone();
            Box::pin(async move {
                if matches!(request.command, NodeCommand::GetSnapshot) {
                    state.update(|snapshot| snapshot.networks.clear()).await;
                }
                NodeCommandResult::completed(
                    request.request_id,
                    NodeCommandOutcome::Completed {
                        message: "snapshot refreshed".into(),
                    },
                )
            })
        }
    }

    #[tokio::test]
    async fn snapshot_request_reads_the_authoritative_state_without_running_a_command() -> Result<()>
    {
        let events = NodeEventBus::new(8);
        let state = NodeStateStore::with_events(events.clone());
        let handler = Arc::new(ClearNetworkOnSnapshotHandler {
            state: state.clone(),
        });
        let fixture =
            Fixture::with_state_and_handler("snapshot-refresh", state, events, handler).await?;
        fixture
            .state
            .update(|snapshot| {
                snapshot.networks.push(crate::node::NodeNetworkSnapshot {
                    name: "home".into(),
                    tun_name: "fk-home".into(),
                    status: crate::node::NodeNetworkStatus::Online,
                    assigned_ipv6: None,
                    assigned_ipv4: None,
                    p2p_listen_addr: None,
                    uptime_secs: 1,
                    roles: vec![crate::node::NodeNetworkRole::Member],
                    peer_count: 0,
                    devices: None,
                    last_disconnected_at_unix_ms: None,
                    traffic: crate::node::NodeTrafficSnapshot::default(),
                });
            })
            .await;
        assert_eq!(fixture.state.snapshot().await.networks.len(), 1);

        let boundary = fixture.events.latest_sequence();
        let cached = request(
            &fixture.endpoint,
            IpcRole::WebUi,
            &LocalRequest {
                request_id: 1,
                command: LocalCommand::CachedSnapshot,
            },
        )
        .await?;
        match cached {
            LocalResponse::Snapshot {
                snapshot,
                event_sequence,
            } => {
                assert_eq!(snapshot.networks.len(), 1);
                assert_eq!(event_sequence, boundary);
                assert_eq!(fixture.events.latest_sequence(), boundary);
            }
            other => panic!("unexpected cached snapshot response: {other:?}"),
        }

        let response = request(
            &fixture.endpoint,
            IpcRole::Cli,
            &LocalRequest {
                request_id: 2,
                command: crate::local_ipc::LocalCommand::Snapshot,
            },
        )
        .await?;
        match response {
            LocalResponse::Snapshot {
                snapshot,
                event_sequence,
            } => {
                assert_eq!(snapshot.networks.len(), 1);
                assert_eq!(event_sequence, boundary);
                assert_eq!(fixture.events.latest_sequence(), boundary);
            }
            other => panic!("unexpected snapshot response: {other:?}"),
        }

        fixture.finish().await
    }

    #[tokio::test]
    async fn ipc_ping_does_not_execute_the_snapshot_handler() -> Result<()> {
        let events = NodeEventBus::new(8);
        let state = NodeStateStore::with_events(events.clone());
        let handler = Arc::new(ClearNetworkOnSnapshotHandler {
            state: state.clone(),
        });
        let fixture =
            Fixture::with_state_and_handler("ping-health", state, events, handler).await?;
        fixture
            .state
            .update(|snapshot| {
                snapshot.networks.push(crate::node::NodeNetworkSnapshot {
                    name: "home".into(),
                    tun_name: "fk-home".into(),
                    status: crate::node::NodeNetworkStatus::Online,
                    assigned_ipv6: None,
                    assigned_ipv4: None,
                    p2p_listen_addr: None,
                    uptime_secs: 1,
                    roles: vec![crate::node::NodeNetworkRole::Member],
                    peer_count: 0,
                    devices: None,
                    last_disconnected_at_unix_ms: None,
                    traffic: crate::node::NodeTrafficSnapshot::default(),
                });
            })
            .await;

        let mut connection = crate::local_ipc::connect(&fixture.endpoint, IpcRole::Control).await?;
        connection.send(FrameKind::Ping, &()).await?;
        let (kind, payload): (FrameKind, serde_json::Value) = connection.receive().await?;
        assert_eq!(kind, FrameKind::Pong);
        assert_eq!(payload, serde_json::Value::Null);
        assert_eq!(fixture.state.snapshot().await.networks.len(), 1);
        drop(connection);

        fixture.finish().await
    }

    #[tokio::test]
    async fn ipc_ping_is_retryable_until_the_data_plane_is_ready() -> Result<()> {
        let directory = std::env::temp_dir().join(format!(
            "fuckipv6-local-service-startup-ready-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock before Unix epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        let endpoint = LocalEndpoint::Path(directory.join("node.sock"));
        let events = NodeEventBus::new(8);
        let state = NodeStateStore::with_events(events.clone());
        let commands = NodeCommandBus::spawn(Arc::new(EchoHandler), events.clone(), 8);
        let server = LocalServer::bind(endpoint.clone(), EndpointRole::Node).await?;
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let file_owner = FileOwnerService::new(
            &directory,
            fuckipv6_common::domain::NodeId::from_public_key(b"local-service-startup-ready-owner"),
            state.clone(),
        )?;
        let ready = Arc::new(AtomicBool::new(false));
        let service = tokio::spawn(serve_owned_node(
            server,
            commands,
            state,
            events,
            OwnedNodeServices {
                file_owner,
                registry: MultiNetworkRegistry::new(),
            },
            ready.clone(),
            shutdown_tx.clone(),
        ));

        let mut connection = crate::local_ipc::connect(&endpoint, IpcRole::Control).await?;
        connection.send(FrameKind::Ping, &()).await?;
        let (kind, payload): (FrameKind, serde_json::Value) = connection.receive().await?;
        assert_eq!(kind, FrameKind::Error);
        let error: LocalError = serde_json::from_value(payload)?;
        assert_eq!(error.code, IpcErrorCode::BackendUnavailable);
        assert!(error.retryable);

        ready.store(true, Ordering::Release);
        connection.send(FrameKind::Ping, &()).await?;
        let (kind, payload): (FrameKind, serde_json::Value) = connection.receive().await?;
        assert_eq!(kind, FrameKind::Pong);
        assert_eq!(payload, serde_json::Value::Null);
        drop(connection);

        shutdown_tx.send(true).context("service already stopped")?;
        timeout(Duration::from_secs(5), service)
            .await
            .context("startup-ready local service shutdown timed out")???;
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[tokio::test]
    async fn serves_snapshot_and_executes_shared_commands() -> Result<()> {
        let fixture = Fixture::new("requests", 8).await?;
        let snapshot = fixture.state.snapshot().await;

        let response = request(
            &fixture.endpoint,
            IpcRole::Cli,
            &LocalRequest {
                request_id: 1,
                command: crate::local_ipc::LocalCommand::Snapshot,
            },
        )
        .await?;
        match response {
            LocalResponse::Snapshot {
                snapshot: received,
                event_sequence,
            } => {
                assert_eq!(received.revision, snapshot.revision);
                assert_eq!(event_sequence, fixture.events.latest_sequence());
            }
            other => panic!("unexpected snapshot response: {other:?}"),
        }

        let result = execute(
            &fixture.endpoint,
            IpcRole::WebUi,
            NodeCommandRequest::new(7, NodeCommand::GetSnapshot),
        )
        .await?;
        assert_eq!(result.request_id, 7);
        assert!(matches!(
            result.outcome,
            NodeCommandOutcome::Completed { ref message } if message == "echo"
        ));

        fixture.finish().await
    }

    #[tokio::test]
    async fn submit_and_lookup_operation_round_trip_through_ipc() -> Result<()> {
        let fixture = Fixture::new("operations", 8).await?;
        let request = NodeCommandRequest::new(8, NodeCommand::StartNode);
        let key = IdempotencyKey::from_public_key(b"ipc-operation-round-trip");

        let submitted = submit_operation(
            &fixture.endpoint,
            IpcRole::Cli,
            request.clone(),
            key.clone(),
            "local_ipc:cli".into(),
        )
        .await?;
        let reused = submit_operation(
            &fixture.endpoint,
            IpcRole::Cli,
            request,
            key,
            "local_ipc:cli".into(),
        )
        .await?;
        assert_eq!(
            reused.operation.operation_id,
            submitted.operation.operation_id
        );

        let terminal = timeout(Duration::from_secs(2), async {
            loop {
                let operation = lookup_operation(
                    &fixture.endpoint,
                    IpcRole::Cli,
                    submitted.operation.operation_id.as_str(),
                )
                .await?;
                if operation.operation.state.is_terminal() {
                    return Ok::<_, anyhow::Error>(operation);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .context("IPC operation did not reach a terminal state")??;

        assert_eq!(terminal.operation.state, OperationState::Succeeded);
        assert!(matches!(
            terminal.result.as_ref().map(|result| &result.outcome),
            Some(NodeCommandOutcome::Completed { message }) if message == "echo"
        ));

        fixture.finish().await
    }

    #[tokio::test]
    async fn diagnostics_cancel_round_trips_and_terminal_rejection_is_typed() -> Result<()> {
        let fixture = Fixture::new("diagnostics-cancel", 8).await?;
        let submitted = submit_operation(
            &fixture.endpoint,
            IpcRole::WebUi,
            NodeCommandRequest::new(9, NodeCommand::GetDiagnostics),
            IdempotencyKey::from_public_key(b"ipc-diagnostics-cancel"),
            "local_ipc:webui".into(),
        )
        .await?;
        let operation_id = submitted.operation.operation_id.as_str().to_owned();
        assert!(submitted.operation.cancellable);

        let requested = cancel_operation(
            &fixture.endpoint,
            IpcRole::WebUi,
            &operation_id,
            "local_ipc:webui".into(),
        )
        .await?;
        assert!(!requested.operation.state.is_terminal());

        let terminal = timeout(Duration::from_secs(2), async {
            loop {
                let operation =
                    lookup_operation(&fixture.endpoint, IpcRole::WebUi, &operation_id).await?;
                if operation.operation.state.is_terminal() {
                    return Ok::<_, anyhow::Error>(operation);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .context("cancelled IPC operation did not reach a terminal state")??;
        assert_eq!(terminal.operation.state, OperationState::Cancelled);
        assert!(matches!(
            terminal.result.as_ref().map(|result| &result.outcome),
            Some(NodeCommandOutcome::Rejected(problem))
                if problem.code == NodeProblemCode::Cancelled
        ));

        let error = cancel_operation(
            &fixture.endpoint,
            IpcRole::WebUi,
            &operation_id,
            "local_ipc:webui".into(),
        )
        .await
        .expect_err("terminal operation cancellation must conflict");
        let local = error
            .downcast_ref::<LocalError>()
            .expect("IPC cancellation conflict must be typed");
        assert_eq!(local.code, IpcErrorCode::Conflict);
        assert_eq!(
            local
                .problem
                .as_ref()
                .map(|problem| problem.message_key.as_str()),
            Some("operation.cancel.already_terminal")
        );

        fixture.finish().await
    }

    #[tokio::test]
    async fn cancellation_errors_preserve_not_found_and_non_cancellable_semantics() -> Result<()> {
        let fixture = Fixture::new("cancel-errors", 8).await?;
        let missing = cancel_operation(
            &fixture.endpoint,
            IpcRole::Cli,
            "missing-operation",
            "local_ipc:cli".into(),
        )
        .await
        .expect_err("unknown operation cancellation must fail");
        assert_eq!(
            missing
                .downcast_ref::<LocalError>()
                .expect("unknown operation error must be typed")
                .code,
            IpcErrorCode::NotFound
        );

        let write = submit_operation(
            &fixture.endpoint,
            IpcRole::Cli,
            NodeCommandRequest::new(10, NodeCommand::StartNode),
            IdempotencyKey::from_public_key(b"ipc-non-cancellable-write"),
            "local_ipc:cli".into(),
        )
        .await?;
        let rejected = cancel_operation(
            &fixture.endpoint,
            IpcRole::Cli,
            write.operation.operation_id.as_str(),
            "local_ipc:cli".into(),
        )
        .await
        .expect_err("non-cancellable operation must reject cancellation");
        let local = rejected
            .downcast_ref::<LocalError>()
            .expect("non-cancellable operation error must be typed");
        assert_eq!(local.code, IpcErrorCode::Conflict);
        assert!(matches!(
            local.problem.as_ref(),
            Some(problem)
                if problem.code == NodeProblemCode::Conflict
                    && problem.message_key == "operation.cancel.not_supported"
        ));
        assert!(!matches!(
            OperationClientError::CancelRejected(
                local.problem.clone().expect("typed cancellation problem")
            ),
            OperationClientError::NotFound(_)
        ));

        wait_for_ipc_terminal(&fixture.endpoint, write.operation.operation_id.as_str()).await?;
        fixture.finish().await
    }

    async fn wait_for_ipc_terminal(
        endpoint: &LocalEndpoint,
        operation_id: &str,
    ) -> Result<crate::node::NodeOperationSnapshot> {
        timeout(Duration::from_secs(2), async {
            loop {
                let operation = lookup_operation(endpoint, IpcRole::Cli, operation_id).await?;
                if operation.operation.state.is_terminal() {
                    return Ok::<_, anyhow::Error>(operation);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .context("IPC operation did not reach a terminal state")?
    }

    #[tokio::test]
    async fn rejects_request_id_mismatch_without_losing_service() -> Result<()> {
        let fixture = Fixture::new("request-id", 8).await?;
        let error = request(
            &fixture.endpoint,
            IpcRole::Cli,
            &LocalRequest {
                request_id: 10,
                command: crate::local_ipc::LocalCommand::Execute(NodeCommandRequest::new(
                    11,
                    NodeCommand::GetSnapshot,
                )),
            },
        )
        .await
        .expect_err("mismatched ids must fail");
        assert!(error.to_string().contains("request_id"));

        let response = request(
            &fixture.endpoint,
            IpcRole::Cli,
            &LocalRequest {
                request_id: 12,
                command: crate::local_ipc::LocalCommand::Snapshot,
            },
        )
        .await?;
        assert!(matches!(response, LocalResponse::Snapshot { .. }));

        fixture.finish().await
    }

    #[tokio::test]
    async fn subscription_streams_only_events_after_the_snapshot_boundary() -> Result<()> {
        let fixture = Fixture::new("events", 8).await?;
        let before_subscription = fixture
            .events
            .publish(NodeEventKind::StateChanged { revision: 0 });
        let mut connection = connect(&fixture.endpoint, IpcRole::WebUi).await?;
        connection
            .send(
                FrameKind::Request,
                &LocalRequest {
                    request_id: 20,
                    command: crate::local_ipc::LocalCommand::Subscribe {
                        after_sequence: Some(0),
                    },
                },
            )
            .await?;
        let (kind, response): (FrameKind, LocalResponse) = connection.receive().await?;
        assert_eq!(kind, FrameKind::Response);
        let boundary = match response {
            LocalResponse::Subscribed { event_sequence, .. } => event_sequence,
            other => panic!("unexpected subscribe response: {other:?}"),
        };
        assert_eq!(boundary, before_subscription.sequence);

        let first = fixture.events.publish(NodeEventKind::LogAppended {
            level: NodeLogLevel::Info,
            message: "first".into(),
        });
        let second = fixture
            .events
            .publish(NodeEventKind::StateChanged { revision: 1 });

        let (kind, event): (FrameKind, LocalEvent) = connection.receive().await?;
        assert_eq!(kind, FrameKind::Event);
        assert_eq!(event.event.sequence, first.sequence);
        assert_eq!(event.event.sequence, boundary + 1);
        let (_, event): (FrameKind, LocalEvent) = connection.receive().await?;
        assert_eq!(event.event.sequence, second.sequence);

        drop(connection);
        fixture.finish().await
    }

    #[tokio::test]
    async fn shutdown_closes_active_subscription_and_removes_socket() -> Result<()> {
        let fixture = Fixture::new("shutdown-subscription", 8).await?;
        let mut connection = connect(&fixture.endpoint, IpcRole::WebUi).await?;
        connection
            .send(
                FrameKind::Request,
                &LocalRequest {
                    request_id: 25,
                    command: crate::local_ipc::LocalCommand::Subscribe {
                        after_sequence: None,
                    },
                },
            )
            .await?;
        let (_, response): (FrameKind, LocalResponse) = connection.receive().await?;
        assert!(matches!(response, LocalResponse::Subscribed { .. }));

        fixture.finish().await?;
        assert!(
            connection.receive::<Value>().await.is_err(),
            "shutdown must close an active subscription"
        );
        Ok(())
    }

    #[tokio::test]
    async fn event_buffer_lag_closes_stream_with_typed_gap_error() -> Result<()> {
        let fixture = Fixture::new("event-gap", 1).await?;
        let mut connection = connect(&fixture.endpoint, IpcRole::WebUi).await?;
        connection
            .send(
                FrameKind::Request,
                &LocalRequest {
                    request_id: 30,
                    command: crate::local_ipc::LocalCommand::Subscribe {
                        after_sequence: None,
                    },
                },
            )
            .await?;
        let (_, response): (FrameKind, LocalResponse) = connection.receive().await?;
        assert!(matches!(response, LocalResponse::Subscribed { .. }));

        for index in 0..128 {
            fixture
                .events
                .publish(NodeEventKind::StateChanged { revision: index });
        }

        let mut saw_gap = false;
        for _ in 0..129 {
            let (kind, payload): (FrameKind, Value) = connection.receive().await?;
            match kind {
                FrameKind::Event => continue,
                FrameKind::Error => {
                    let error: LocalError = serde_json::from_value(payload)?;
                    assert_eq!(error.code, IpcErrorCode::EventGap);
                    assert!(error.retryable);
                    saw_gap = true;
                    break;
                }
                other => panic!("unexpected event stream frame: {other:?}"),
            }
        }
        assert!(saw_gap, "overflowed subscription must report an event gap");

        drop(connection);
        fixture.finish().await
    }

    #[tokio::test]
    async fn file_owner_commands_require_the_owned_node_service() -> Result<()> {
        use crate::file_share::FileShareConfiguration;
        use crate::local_ipc::preview_file_share;
        use fuckipv6_common::domain::NetworkId;

        let fixture = Fixture::new("file-owner-unsupported", 8).await?;
        let root = fixture.directory.join("share-root");
        std::fs::create_dir(&root)?;
        let configuration = FileShareConfiguration::readonly(
            NetworkId::from_public_key(b"file-owner-unsupported-network"),
            "Unsupported owner command",
        );
        let error = preview_file_share(
            &fixture.endpoint,
            IpcRole::Cli,
            root.to_str().expect("utf8 root"),
            configuration,
        )
        .await
        .expect_err("generic node service must not expose owner File commands");
        assert!(error.to_string().contains("File owner"));

        fixture.finish().await
    }

    #[tokio::test]
    async fn owner_file_commands_enable_project_and_disable_over_local_ipc() -> Result<()> {
        use crate::file_share::FileShareConfiguration;
        use crate::local_ipc::{configure_file_share, disable_file_share, preview_file_share};
        use fuckipv6_common::domain::{CapabilityState, NetworkId};

        let fixture = Fixture::with_owned_file_service("file-owner-e2e", 8).await?;
        let root = fixture.directory.join("share-root");
        std::fs::create_dir(&root)?;
        let owner_file = root.join("owner.txt");
        std::fs::write(&owner_file, b"owner-owned content")?;
        let root_reference = root.to_str().expect("utf8 root");
        let configuration = FileShareConfiguration::readonly(
            NetworkId::from_public_key(b"file-owner-e2e-network"),
            "Owner files",
        );

        let preview = preview_file_share(
            &fixture.endpoint,
            IpcRole::Cli,
            root_reference,
            configuration.clone(),
        )
        .await?;
        assert_eq!(preview.display_name, "Owner files");
        assert_eq!(preview.directory_entries, 1);
        assert!(preview.deny_by_default);

        let configured = configure_file_share(
            &fixture.endpoint,
            IpcRole::Cli,
            root_reference,
            configuration,
        )
        .await?;
        assert_eq!(configured.state, CapabilityState::Enabled);
        assert!(configured.access_epoch.is_some());
        assert_eq!(fixture.state.snapshot().await.file_capability, configured);
        let encoded = serde_json::to_string(&fixture.state.snapshot().await)?;
        assert!(!encoded.contains(root_reference));

        let disabled = disable_file_share(&fixture.endpoint, IpcRole::Cli).await?;
        assert_eq!(disabled.state, CapabilityState::Disabled);
        assert!(owner_file.exists(), "disable must preserve owner files");

        fixture.finish().await
    }

    #[tokio::test]
    async fn file_transfer_commands_round_trip_through_authenticated_ipc() -> Result<()> {
        use crate::file_share::{
            FileTransferDirection, FileTransferHandle, StartFileTransferRequest,
            DEFAULT_FILE_TRANSFER_CHUNK_SIZE,
        };
        use crate::ipc::RuntimeCommand;
        use crate::local_ipc::{
            cancel_file_transfer, pause_file_transfer, resume_file_transfer, start_file_transfer,
        };

        let directory = std::env::temp_dir().join(format!(
            "fuckipv6-file-transfer-ipc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock before Unix epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        let endpoint = LocalEndpoint::Path(directory.join("node.sock"));
        let events = NodeEventBus::new(8);
        let state = NodeStateStore::with_events(events.clone());
        let commands = NodeCommandBus::spawn(Arc::new(EchoHandler), events.clone(), 8);
        let server = LocalServer::bind(endpoint.clone(), EndpointRole::Node).await?;
        let (shutdown, _shutdown_rx) = watch::channel(false);
        let file_owner = FileOwnerService::new(
            &directory,
            fuckipv6_common::domain::NodeId::from_public_key(b"file-transfer-ipc-owner"),
            state.clone(),
        )?;
        let registry = MultiNetworkRegistry::new();
        let (control_tx, mut control_rx) = mpsc::unbounded_channel();
        registry.set_control_sender(control_tx);
        let service = tokio::spawn(serve_owned_node(
            server,
            commands,
            state,
            events,
            OwnedNodeServices {
                file_owner,
                registry,
            },
            Arc::new(AtomicBool::new(true)),
            shutdown.clone(),
        ));

        let request = StartFileTransferRequest {
            peer: "peer".into(),
            network_id: None,
            direction: FileTransferDirection::Upload,
            share_id: "share".into(),
            transfer_id: "transfer".into(),
            operation_id: "operation".into(),
            path: "docs/report.bin".into(),
            local_path: "/home/owner/private/report.bin".into(),
            chunk_size: DEFAULT_FILE_TRANSFER_CHUNK_SIZE,
        };
        let start_task = tokio::spawn({
            let endpoint = endpoint.clone();
            let request = request.clone();
            async move { start_file_transfer(&endpoint, IpcRole::Cli, request).await }
        });
        let RuntimeCommand::StartFileTransfer {
            request: forwarded,
            reply,
        } = control_rx.recv().await.expect("start control command")
        else {
            panic!("expected start file transfer control command");
        };
        assert_eq!(forwarded.peer, request.peer);
        assert_eq!(forwarded.local_path, request.local_path);
        assert!(!format!("{forwarded:?}").contains(request.local_path.as_str()));
        let handle = FileTransferHandle {
            transfer_id: "transfer".into(),
            operation_id: "operation".into(),
        };
        reply
            .send(Ok(handle.clone()))
            .expect("reply to start transfer");
        assert_eq!(start_task.await.expect("start transfer task")?, handle);

        for (control, expected_action) in [(0_u8, "cancel"), (1_u8, "pause"), (2_u8, "resume")] {
            let task = tokio::spawn({
                let endpoint = endpoint.clone();
                async move {
                    match control {
                        0 => {
                            cancel_file_transfer(
                                &endpoint,
                                IpcRole::Cli,
                                "transfer".into(),
                                "operation".into(),
                            )
                            .await
                        }
                        1 => {
                            pause_file_transfer(
                                &endpoint,
                                IpcRole::Cli,
                                "transfer".into(),
                                "operation".into(),
                            )
                            .await
                        }
                        _ => {
                            resume_file_transfer(
                                &endpoint,
                                IpcRole::Cli,
                                "transfer".into(),
                                "operation".into(),
                            )
                            .await
                        }
                    }
                }
            });
            let command = control_rx.recv().await.expect("transfer control command");
            let reply = match (expected_action, command) {
                ("cancel", RuntimeCommand::CancelFileTransfer { reply, .. }) => reply,
                ("pause", RuntimeCommand::PauseFileTransfer { reply, .. }) => reply,
                ("resume", RuntimeCommand::ResumeFileTransfer { reply, .. }) => reply,
                (_, _) => panic!("unexpected File transfer command"),
            };
            reply.send(Ok(())).expect("reply to transfer control");
            task.await.expect("transfer control task")?;
        }

        shutdown.send(true).context("service already stopped")?;
        timeout(Duration::from_secs(5), service)
            .await
            .context("local service shutdown timed out")???;
        assert!(!socket_path(&endpoint).exists());
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[tokio::test]
    async fn file_transfer_runtime_failure_is_stable_and_path_free() -> Result<()> {
        use crate::file_share::{
            FileTransferDirection, StartFileTransferRequest, DEFAULT_FILE_TRANSFER_CHUNK_SIZE,
        };
        use crate::local_ipc::start_file_transfer;

        let fixture = Fixture::with_owned_file_service("file-transfer-runtime", 8).await?;
        let secret_path = "/home/owner/private/not-for-logs.bin";
        let error = start_file_transfer(
            &fixture.endpoint,
            IpcRole::Cli,
            StartFileTransferRequest {
                peer: "peer".into(),
                network_id: None,
                direction: FileTransferDirection::Download,
                share_id: "share".into(),
                transfer_id: "transfer".into(),
                operation_id: "operation".into(),
                path: "docs/report.bin".into(),
                local_path: secret_path.into(),
                chunk_size: DEFAULT_FILE_TRANSFER_CHUNK_SIZE,
            },
        )
        .await
        .expect_err("missing runtime control channel must fail");
        let local = error
            .downcast_ref::<LocalError>()
            .expect("runtime failure must preserve LocalError");
        assert_eq!(local.code, IpcErrorCode::BackendUnavailable);
        assert_eq!(
            local
                .file_transfer_error
                .as_ref()
                .map(|detail| detail.code.as_str()),
            Some("file_transfer_runtime_unavailable")
        );
        assert!(local.retryable);
        let encoded = serde_json::to_string(local)?;
        assert!(!encoded.contains(secret_path));
        assert!(!format!("{local:?}").contains(secret_path));

        fixture.finish().await
    }

    #[tokio::test]
    async fn stop_node_is_typed_unsupported_without_process_ownership() -> Result<()> {
        let fixture = Fixture::new("stop-node", 8).await?;
        let error = request(
            &fixture.endpoint,
            IpcRole::Cli,
            &LocalRequest {
                request_id: 40,
                command: crate::local_ipc::LocalCommand::StopNode,
            },
        )
        .await
        .expect_err("StopNode must not acknowledge a no-op");
        assert!(error.to_string().contains("生命周期控制权"));
        assert!(
            socket_path(&fixture.endpoint).exists(),
            "control service must remain live"
        );

        fixture.finish().await
    }

    #[tokio::test]
    async fn owned_stop_node_acknowledges_and_stops_the_service() -> Result<()> {
        let directory = std::env::temp_dir().join(format!(
            "fuckipv6-owned-local-service-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock before Unix epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        let endpoint = LocalEndpoint::Path(directory.join("node.sock"));
        let events = NodeEventBus::new(8);
        let state = NodeStateStore::with_events(events.clone());
        let commands = NodeCommandBus::spawn(Arc::new(EchoHandler), events.clone(), 8);
        let server = LocalServer::bind(endpoint.clone(), EndpointRole::Node).await?;
        let (shutdown_tx, mut stop_rx) = watch::channel(false);
        let file_owner = FileOwnerService::new(
            &directory,
            fuckipv6_common::domain::NodeId::from_public_key(b"owned-file-owner"),
            state.clone(),
        )?;
        let service = tokio::spawn(serve_owned_node(
            server,
            commands,
            state,
            events,
            OwnedNodeServices {
                file_owner,
                registry: MultiNetworkRegistry::new(),
            },
            Arc::new(AtomicBool::new(true)),
            shutdown_tx.clone(),
        ));

        let response = request(
            &endpoint,
            IpcRole::Cli,
            &LocalRequest {
                request_id: 41,
                command: crate::local_ipc::LocalCommand::StopNode,
            },
        )
        .await?;
        assert!(matches!(response, LocalResponse::Accepted { .. }));
        stop_rx.changed().await?;
        assert!(*stop_rx.borrow());
        timeout(Duration::from_secs(15), service)
            .await
            .context("owned local service shutdown timed out")???;
        assert!(!socket_path(&endpoint).exists());
        drop(shutdown_tx);
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }
}
