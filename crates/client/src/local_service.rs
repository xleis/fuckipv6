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
/// Owner-side directory picker reads local directory metadata only.
pub const OWNER_DIRECTORY_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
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
            crate::local_ipc::LocalCommand::ListOwnerDirectories { path } => {
                let requested = path.map(|path| path.as_str().to_owned());
                let task = tokio::task::spawn_blocking(move || {
                    crate::file_share::browse_owner_directories(requested.as_deref())
                });
                match timeout(OWNER_DIRECTORY_COMMAND_TIMEOUT, task).await {
                    Ok(Ok(Ok(listing))) => {
                        connection
                            .send_response(&LocalResponse::OwnerDirectoryListing(Box::new(listing)))
                            .await?;
                    }
                    Ok(Ok(Err(error))) => {
                        send_local_error(connection, LocalError::owner_directory(&error)).await?;
                    }
                    Ok(Err(_)) => {
                        send_local_error(
                            connection,
                            LocalError::new(IpcErrorCode::Internal, "无法读取该目录"),
                        )
                        .await?;
                    }
                    Err(_) => {
                        send_local_error(
                            connection,
                            LocalError::new(IpcErrorCode::Timeout, "目录读取超时").retryable(true),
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
