//! Authoritative node operation lifecycle owned by the node process.
//!
//! Adapters submit commands here, but never own idempotency or operation state.
//! The registry is persisted before any side effect is dispatched. Only typed
//! membership batch receipts are durable; other outcomes can carry one-time
//! material such as invitation tickets.

use std::collections::BTreeMap;
use std::fmt;
#[cfg(unix)]
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use fuckipv6_common::domain::{
    ContentHash, DomainActorRef, DomainObjectRef, IdempotencyKey, IdempotencyRegistry,
    IdempotentSubmission, NodeId, ObjectKind, Operation, OperationError, OperationId,
    OperationKind, OperationRecovery, OperationState,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::local_ipc::{self, IpcRole, LocalEndpoint, LocalError};
use crate::node::{
    NodeCommand, NodeCommandBus, NodeCommandBusError, NodeCommandContext, NodeCommandOutcome,
    NodeCommandRequest, NodeCommandResult, NodeCommandWarning, NodeErrorCategory, NodeEventBus,
    NodeEventKind, NodeMemberLifecycleBatchOutcome, NodeMemberLifecycleBatchResult, NodeProblem,
    NodeProblemCode, NodeSnapshot, NodeStateStore,
};

const STORE_FILE: &str = "operations.json";
const INTERRUPTED_ERROR_CODE: &str = "operation.interrupted";
const INTERRUPTED_MESSAGE_KEY: &str = "error.operation_interrupted";
const CANCEL_NOT_SUPPORTED: &str = "operation.cancel.not_supported";

/// Transport projection of the shared operation state machine.
#[derive(Debug, Clone, PartialEq, JsonSchema, Serialize, Deserialize)]
pub struct NodeOperationSnapshot {
    #[serde(flatten)]
    pub operation: Operation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<NodeCommandResult>,
}

impl NodeOperationSnapshot {
    /// Stable identifier that a user can copy into a support report.
    pub fn diagnostic_id(&self) -> &str {
        self.operation.operation_id.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum OperationSubmitError {
    Invalid(NodeProblem),
    Conflict(OperationId),
    Internal(String),
}

impl fmt::Display for OperationSubmitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(problem) => write!(formatter, "{}", problem.message),
            Self::Conflict(id) => write!(formatter, "幂等键冲突；原操作: {}", id.as_str()),
            Self::Internal(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for OperationSubmitError {}

#[derive(Debug, Clone)]
pub enum OperationClientError {
    Invalid(NodeProblem),
    Conflict(OperationId),
    CancelRejected(NodeProblem),
    NotFound(String),
    Unavailable(String),
    Internal(String),
}

impl fmt::Display for OperationClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(problem) => write!(formatter, "{}", problem.message),
            Self::Conflict(id) => write!(formatter, "幂等键冲突；原操作: {}", id.as_str()),
            Self::CancelRejected(problem) => write!(formatter, "{}", problem.message),
            Self::NotFound(id) => write!(formatter, "operation not found: {id}"),
            Self::Unavailable(message) | Self::Internal(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for OperationClientError {}

impl From<OperationSubmitError> for OperationClientError {
    fn from(error: OperationSubmitError) -> Self {
        match error {
            OperationSubmitError::Invalid(problem) => Self::Invalid(problem),
            OperationSubmitError::Conflict(id) => Self::Conflict(id),
            OperationSubmitError::Internal(message) => Self::Internal(message),
        }
    }
}

#[derive(Clone)]
pub struct OperationService {
    commands: NodeCommandBus,
    state: NodeStateStore,
    events: NodeEventBus,
    registry: Arc<Mutex<OperationRegistry>>,
    cancel_senders: Arc<Mutex<BTreeMap<String, watch::Sender<bool>>>>,
    store_path: Option<PathBuf>,
    tasks: Arc<tokio::sync::Mutex<OperationTasks>>,
}

#[derive(Default)]
struct OperationTasks {
    closed: bool,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct OperationRegistry {
    #[serde(default)]
    idempotency: IdempotencyRegistry,
    #[serde(default)]
    records: BTreeMap<String, Operation>,
    /// Results live only in the authoritative process. One-time material such
    /// as invitation tickets must never be copied into durable state.
    #[serde(skip)]
    results: BTreeMap<String, NodeCommandResult>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    membership_receipts: BTreeMap<String, MembershipBatchReceipt>,
}

#[derive(Clone, Serialize, Deserialize)]
struct MembershipBatchReceipt {
    request_id: u64,
    batch: NodeMemberLifecycleBatchResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    warning: Option<NodeCommandWarning>,
}

impl OperationRegistry {
    fn result(&self, id: &str) -> Option<NodeCommandResult> {
        self.results.get(id).cloned().or_else(|| {
            self.membership_receipts
                .get(id)
                .map(|receipt| NodeCommandResult {
                    request_id: receipt.request_id,
                    outcome: NodeCommandOutcome::MemberLifecycleBatch(Box::new(
                        receipt.batch.clone(),
                    )),
                    warning: receipt.warning,
                })
        })
    }
}

impl OperationService {
    /// Create an in-memory service for isolated tests and adapters whose node
    /// process is explicitly ephemeral.
    pub fn in_memory(
        commands: NodeCommandBus,
        state: NodeStateStore,
        events: NodeEventBus,
    ) -> Self {
        Self {
            commands,
            state,
            events,
            registry: Arc::new(Mutex::new(OperationRegistry::default())),
            cancel_senders: Arc::new(Mutex::new(BTreeMap::new())),
            store_path: None,
            tasks: Default::default(),
        }
    }

    /// Create a durable service under the owner-only local runtime directory.
    /// Corrupt or inconsistent state fails closed before the node accepts work.
    pub fn persistent(
        commands: NodeCommandBus,
        state: NodeStateStore,
        events: NodeEventBus,
    ) -> Result<Self> {
        let path = local_ipc::runtime_directory()
            .context("无法定位 operation 持久化目录")?
            .join(STORE_FILE);
        Self::with_store_path(commands, state, events, path)
    }

    pub(crate) fn persistent_for_endpoint(
        endpoint: &LocalEndpoint,
        commands: NodeCommandBus,
        state: NodeStateStore,
        events: NodeEventBus,
    ) -> Result<Self> {
        match endpoint {
            #[cfg(unix)]
            LocalEndpoint::Path(path) => {
                let directory = path.parent().context("节点 IPC endpoint 缺少父目录")?;
                Self::with_store_path(commands, state, events, directory.join(STORE_FILE))
            }
            #[cfg(windows)]
            LocalEndpoint::Name(_) => Self::persistent(commands, state, events),
        }
    }

    pub(crate) fn with_store_path(
        commands: NodeCommandBus,
        state: NodeStateStore,
        events: NodeEventBus,
        store_path: PathBuf,
    ) -> Result<Self> {
        let mut registry = load_registry(&store_path)?;
        let recovered = recover_interrupted(&mut registry);
        if recovered {
            persist_registry(&store_path, &registry)
                .context("无法持久化恢复后的 operation 状态")?;
        }
        Ok(Self {
            commands,
            state,
            events,
            registry: Arc::new(Mutex::new(registry)),
            cancel_senders: Arc::new(Mutex::new(BTreeMap::new())),
            store_path: Some(store_path),
            tasks: Default::default(),
        })
    }

    pub fn client(&self) -> OperationClient {
        OperationClient::Local(self.clone())
    }

    /// Register and launch an operation command. Registration, idempotency
    /// resolution and durable persistence happen before the task is spawned.
    pub async fn submit(
        &self,
        context: NodeCommandContext,
        request: NodeCommandRequest,
        idempotency_key: IdempotencyKey,
    ) -> Result<(NodeOperationSnapshot, bool), OperationSubmitError> {
        let mut tasks = self.tasks.lock().await;
        if tasks.closed {
            return Err(OperationSubmitError::Invalid(NodeProblem::new(
                NodeProblemCode::Unavailable,
                "Operation service is stopped",
            )));
        }
        request.validate().map_err(OperationSubmitError::Invalid)?;
        if request.request_id == 0 {
            return Err(OperationSubmitError::Invalid(NodeProblem::new(
                NodeProblemCode::InvalidRequest,
                "request_id 必须大于 0",
            )));
        }
        if !request.command.kind().is_operation() {
            return Err(OperationSubmitError::Internal(
                "command cannot be registered as an operation".into(),
            ));
        }

        let request_digest = ContentHash::from_bytes(
            &serde_json::to_vec(&request.command)
                .map_err(|error| OperationSubmitError::Internal(error.to_string()))?,
        );
        let actor = DomainActorRef {
            node_id: context.actor().clone(),
            display: context.source().to_owned(),
        };
        let operation_id = new_operation_id()?;
        let now = unix_time_ms();
        let cancellable = matches!(
            request.command.kind(),
            super::NodeCommandKind::GetDiagnostics
                | super::NodeCommandKind::RefreshDiscoveryIndex
                | super::NodeCommandKind::RetryDiscoveryIndex
        );
        let operation = Operation {
            operation_id: operation_id.clone(),
            kind: operation_kind(&request.command),
            actor: actor.clone(),
            target: operation_target(&request.command, &actor.node_id),
            idempotency_key: idempotency_key.clone(),
            state: OperationState::Queued,
            stage: "queued".into(),
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
            attempt: 0,
            max_attempts: 3,
            error: None,
            cancellable,
            cancel_blocked_reason: (!cancellable).then(|| CANCEL_NOT_SUPPORTED.into()),
        };
        operation
            .validate()
            .map_err(|error| OperationSubmitError::Internal(error.to_string()))?;

        let (snapshot, created, operation_id) = {
            let mut current = self
                .registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut next = current.clone();
            let resolved = next.idempotency.resolve_or_insert(
                &actor.node_id,
                &idempotency_key,
                operation_id.clone(),
                request_digest,
            );
            match resolved {
                IdempotentSubmission::Created { operation_id } => {
                    next.records
                        .insert(operation_id.as_str().to_owned(), operation);
                    self.persist_candidate(&next)
                        .map_err(OperationSubmitError::Internal)?;
                    *current = next;
                    let snapshot = NodeOperationSnapshot {
                        operation: current
                            .records
                            .get(operation_id.as_str())
                            .expect("newly inserted operation")
                            .clone(),
                        result: None,
                    };
                    (snapshot, true, operation_id)
                }
                IdempotentSubmission::Existing { operation_id } => {
                    let snapshot = current
                        .records
                        .get(operation_id.as_str())
                        .map(|operation| NodeOperationSnapshot {
                            operation: operation.clone(),
                            result: current.result(operation_id.as_str()),
                        })
                        .ok_or_else(|| {
                            OperationSubmitError::Internal(
                                "idempotency registry referenced a missing operation".into(),
                            )
                        })?;
                    (snapshot, false, operation_id)
                }
                IdempotentSubmission::Conflict {
                    existing_operation_id,
                } => return Err(OperationSubmitError::Conflict(existing_operation_id)),
            }
        };

        if created {
            self.publish(&snapshot.operation);
            if snapshot.operation.cancellable {
                let (cancel, _) = watch::channel(false);
                self.cancel_senders
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(operation_id.as_str().to_owned(), cancel);
            }
            let service = self.clone();
            let context = context.with_audit_operation_id(operation_id.clone());
            tasks.handles.push(tokio::spawn(async move {
                service.run(operation_id, context, request).await;
            }));
        }
        Ok((snapshot, created))
    }

    pub(crate) async fn shutdown(&self) -> Result<()> {
        let mut tasks = self.tasks.lock().await;
        tasks.closed = true;
        for cancel in self
            .cancel_senders
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
        {
            cancel.send_replace(true);
        }
        let mut failures = Vec::new();
        while let Some(handle) = tasks.handles.last_mut() {
            let result = handle.await;
            tasks.handles.pop();
            if let Err(error) = result {
                failures.push(error.to_string());
            }
        }
        if !failures.is_empty() {
            bail!("Operation tasks failed: {}", failures.join("; "));
        }
        Ok(())
    }

    /// Request cooperative cancellation. The operation remains running until
    /// the command handler has released its actor-owned resources and reports
    /// `Cancelled`; this method never fabricates a terminal state.
    pub fn cancel(
        &self,
        context: &NodeCommandContext,
        operation_id: &str,
    ) -> Result<NodeOperationSnapshot, OperationClientError> {
        let snapshot = {
            let registry = self
                .registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(operation) = registry.records.get(operation_id) else {
                return Err(OperationClientError::NotFound(operation_id.to_owned()));
            };
            if &operation.actor.node_id != context.actor() {
                return Err(OperationClientError::NotFound(operation_id.to_owned()));
            }
            if operation.state.is_terminal() {
                return Err(OperationClientError::CancelRejected(
                    NodeProblem::new(NodeProblemCode::Conflict, "操作已结束，无法取消")
                        .with_message_key("operation.cancel.already_terminal"),
                ));
            }
            if !operation.cancellable {
                return Err(OperationClientError::CancelRejected(
                    NodeProblem::new(NodeProblemCode::Conflict, "此操作不支持取消")
                        .with_message_key(
                            operation
                                .cancel_blocked_reason
                                .clone()
                                .unwrap_or_else(|| CANCEL_NOT_SUPPORTED.into()),
                        ),
                ));
            }
            NodeOperationSnapshot {
                operation: operation.clone(),
                result: registry.result(operation_id),
            }
        };

        let sender = self
            .cancel_senders
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(operation_id)
            .cloned()
            .ok_or_else(|| {
                OperationClientError::Unavailable(
                    "operation cancellation channel unavailable".into(),
                )
            })?;
        sender.send_replace(true);
        self.progress(&snapshot.operation.operation_id, "cancelling");
        self.lookup(operation_id)
            .ok_or_else(|| OperationClientError::NotFound(operation_id.to_owned()))
    }

    pub fn lookup(&self, operation_id: &str) -> Option<NodeOperationSnapshot> {
        let registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry
            .records
            .get(operation_id)
            .map(|operation| NodeOperationSnapshot {
                operation: operation.clone(),
                result: registry.result(operation_id),
            })
    }

    fn persist_candidate(&self, registry: &OperationRegistry) -> Result<(), String> {
        match &self.store_path {
            Some(path) => persist_registry(path, registry).map_err(|error| format!("{error:#}")),
            None => Ok(()),
        }
    }

    async fn run(
        &self,
        operation_id: OperationId,
        context: NodeCommandContext,
        request: NodeCommandRequest,
    ) {
        let request_id = request.request_id;
        if !self.transition(&operation_id, OperationState::Running, "dispatching") {
            return;
        }
        if !self.progress(&operation_id, "executing") {
            return;
        }
        let cancel = self
            .cancel_senders
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(operation_id.as_str())
            .map(watch::Sender::subscribe);
        let command_result = match cancel {
            Some(cancel) => {
                self.commands
                    .execute_cancellable(context, request, cancel)
                    .await
            }
            None => self.commands.execute(context, request).await,
        };
        match command_result {
            Ok(result) => {
                let result = result_for_control_client(result);
                self.finish_result(&operation_id, result);
            }
            Err(error) => {
                let (code, retryable) = match error {
                    NodeCommandBusError::Invalid(problem) => {
                        self.finish_failed(&operation_id, problem, false);
                        return;
                    }
                    NodeCommandBusError::Closed => (NodeProblemCode::Unavailable, true),
                    NodeCommandBusError::ResponseDropped(_) => (NodeProblemCode::Unavailable, true),
                };
                let message = format!("request_id={request_id} 的节点命令执行中断");
                let problem = NodeProblem::new(code, message).retryable(retryable);
                self.finish_failed(&operation_id, problem, false);
            }
        }
    }

    fn transition(&self, id: &OperationId, state: OperationState, stage: &str) -> bool {
        self.mutate_and_publish(id, |operation| {
            operation.transition(state, stage, unix_time_ms())
        })
    }

    fn progress(&self, id: &OperationId, stage: &str) -> bool {
        self.mutate_and_publish(id, |operation| operation.progress(stage, unix_time_ms()))
    }

    fn finish_failed(&self, id: &OperationId, problem: NodeProblem, timed_out: bool) -> bool {
        self.mutate_and_publish(id, |operation| {
            let error = operation_error_for_problem(&problem, &operation.target);
            operation.fail(error, timed_out, unix_time_ms())
        })
    }

    fn mutate_and_publish(
        &self,
        id: &OperationId,
        mutate: impl FnOnce(&mut Operation) -> Result<(), fuckipv6_common::domain::DomainError>,
    ) -> bool {
        self.commit_transition(id, None, mutate)
    }

    fn finish_result(&self, id: &OperationId, result: NodeCommandResult) -> bool {
        let outcome = result.outcome.clone();
        self.commit_transition(id, Some(result), |operation| {
            let now = unix_time_ms();
            match outcome {
                NodeCommandOutcome::Rejected(problem) => {
                    let error = operation_error_for_problem(&problem, &operation.target);
                    if problem.code == NodeProblemCode::Cancelled {
                        operation.finish_cancelled(Some(error), now)
                    } else {
                        operation.fail(error, problem.code == NodeProblemCode::TimedOut, now)
                    }
                }
                NodeCommandOutcome::MemberLifecycleBatch(batch) if !batch.all_changed() => {
                    let error = OperationError {
                        code: "membership.batch.incomplete".into(),
                        message_key: "topology.batch.result.summary".into(),
                        params: batch.summary_params(),
                        object: Some(operation.target.clone()),
                        retryable: false,
                        recovery: None,
                        partial_changes: batch
                            .items
                            .iter()
                            .filter(|item| {
                                matches!(item.outcome, NodeMemberLifecycleBatchOutcome::Changed(_))
                            })
                            .map(|item| DomainObjectRef {
                                kind: ObjectKind::Node,
                                id: item.target_node_id.to_string(),
                            })
                            .collect(),
                    };
                    operation.fail(error, false, now)
                }
                _ => operation.transition(OperationState::Succeeded, "succeeded", now),
            }
        })
    }

    fn commit_transition(
        &self,
        id: &OperationId,
        result: Option<NodeCommandResult>,
        mutate: impl FnOnce(&mut Operation) -> Result<(), fuckipv6_common::domain::DomainError>,
    ) -> bool {
        let changed = {
            let mut current = self
                .registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut next = current.clone();
            let operation = {
                let Some(operation) = next.records.get_mut(id.as_str()) else {
                    return false;
                };
                if mutate(operation).is_err() {
                    return false;
                }
                operation.clone()
            };
            if let Some(result) = result {
                match result.outcome {
                    NodeCommandOutcome::MemberLifecycleBatch(batch) => {
                        next.membership_receipts.insert(
                            id.to_string(),
                            MembershipBatchReceipt {
                                request_id: result.request_id,
                                batch: *batch,
                                warning: result.warning,
                            },
                        );
                    }
                    _ => {
                        next.results.insert(id.to_string(), result);
                    }
                }
            }
            if let Err(error) = self.persist_candidate(&next) {
                tracing::error!(%error, operation_id = id.as_str(), "operation 状态持久化失败");
                return false;
            }
            *current = next;
            operation
        };
        if changed.state.is_terminal() {
            self.cancel_senders
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(id.as_str());
        }
        self.publish(&changed);
        true
    }

    fn publish(&self, operation: &Operation) {
        self.events.publish(NodeEventKind::OperationChanged {
            operation_id: operation.operation_id.as_str().to_owned(),
            state: operation.state,
            stage: operation.stage.clone(),
        });
    }

    /// State is read from the same authoritative store used by the command bus.
    pub async fn snapshot(&self) -> Option<NodeSnapshot> {
        Some(self.state.snapshot().await)
    }
}

/// Adapter-facing operation API. Production adapters use the IPC variant and
/// therefore never become an operation authority themselves.
#[derive(Clone)]
pub enum OperationClient {
    Local(OperationService),
    Ipc {
        endpoint: LocalEndpoint,
        role: IpcRole,
    },
}

impl OperationClient {
    pub fn remote(endpoint: LocalEndpoint, role: IpcRole) -> Self {
        Self::Ipc { endpoint, role }
    }

    pub async fn submit(
        &self,
        context: NodeCommandContext,
        request: NodeCommandRequest,
        idempotency_key: IdempotencyKey,
    ) -> Result<NodeOperationSnapshot, OperationClientError> {
        match self {
            Self::Local(service) => service
                .submit(context, request, idempotency_key)
                .await
                .map(|(snapshot, _)| snapshot)
                .map_err(OperationClientError::from),
            Self::Ipc { endpoint, role } => local_ipc::submit_operation(
                endpoint,
                role.clone(),
                request,
                idempotency_key,
                context.source().to_owned(),
            )
            .await
            .map_err(operation_client_error_from_ipc),
        }
    }

    pub async fn lookup(
        &self,
        operation_id: &str,
    ) -> Result<Option<NodeOperationSnapshot>, OperationClientError> {
        match self {
            Self::Local(service) => Ok(service.lookup(operation_id)),
            Self::Ipc { endpoint, role } => {
                local_ipc::lookup_operation(endpoint, role.clone(), operation_id)
                    .await
                    .map(Some)
                    .or_else(|error| {
                        let local = error.downcast_ref::<LocalError>();
                        if local
                            .is_some_and(|error| error.code == local_ipc::IpcErrorCode::NotFound)
                        {
                            Ok(None)
                        } else {
                            Err(operation_client_error_from_ipc(error))
                        }
                    })
            }
        }
    }

    pub async fn cancel(
        &self,
        context: &NodeCommandContext,
        operation_id: &str,
    ) -> Result<NodeOperationSnapshot, OperationClientError> {
        match self {
            Self::Local(service) => service.cancel(context, operation_id),
            Self::Ipc { endpoint, role } => local_ipc::cancel_operation(
                endpoint,
                role.clone(),
                operation_id,
                context.source().to_owned(),
            )
            .await
            .map_err(operation_client_error_from_ipc),
        }
    }
}

fn operation_client_error_from_ipc(error: anyhow::Error) -> OperationClientError {
    if let Some(local) = error.downcast_ref::<LocalError>() {
        if let Some(problem) = &local.problem {
            return OperationClientError::CancelRejected(problem.clone());
        }
        if let Some(submit_error) = &local.operation_error {
            return submit_error.clone().into();
        }
        return match local.code {
            local_ipc::IpcErrorCode::NotFound => OperationClientError::NotFound(error.to_string()),
            local_ipc::IpcErrorCode::BackendUnavailable
            | local_ipc::IpcErrorCode::Timeout
            | local_ipc::IpcErrorCode::EventGap => {
                OperationClientError::Unavailable(error.to_string())
            }
            _ => OperationClientError::Internal(error.to_string()),
        };
    }
    OperationClientError::Unavailable(error.to_string())
}

pub(crate) fn operation_kind(command: &NodeCommand) -> OperationKind {
    match command {
        NodeCommand::StartNetworks { .. } | NodeCommand::StartNode => OperationKind::NodeStart,
        NodeCommand::StopNetworks { .. } | NodeCommand::StopNode | NodeCommand::Shutdown => {
            OperationKind::NodeStop
        }
        NodeCommand::RestartNetworks { .. } | NodeCommand::RestartNode => {
            OperationKind::NodeRestart
        }
        NodeCommand::GetDiagnostics => OperationKind::Diagnostics,
        NodeCommand::RebuildTun { .. } => OperationKind::TunRebuild,
        NodeCommand::CleanupResiduals { .. } => OperationKind::NodeCleanup,
        NodeCommand::CreateNetwork(_) => OperationKind::NetworkCreate,
        NodeCommand::UpdateNetworkProfile(_) => OperationKind::NetworkProfileUpdate,
        NodeCommand::PublishNetworkDiscovery(_)
        | NodeCommand::UpdateNetworkDiscovery(_)
        | NodeCommand::UnpublishNetworkDiscovery(_)
        | NodeCommand::RefreshDiscoveryIndex { .. }
        | NodeCommand::RetryDiscoveryIndex => OperationKind::DiscoveryIndexUpdate,
        NodeCommand::JoinNetwork(_)
        | NodeCommand::SubmitJoinRequest(_)
        | NodeCommand::ReviewJoinRequest(_)
        | NodeCommand::BatchReviewJoinRequests(_)
        | NodeCommand::ChangeMemberLifecycle(_)
        | NodeCommand::ChangeMemberLifecycleBatch(_)
        | NodeCommand::WithdrawJoinRequest(_)
        | NodeCommand::ResubmitJoinRequest(_)
        | NodeCommand::CreateInvitation(_)
        | NodeCommand::RevokeInvitation(_)
        | NodeCommand::RedeemInvitation(_)
        | NodeCommand::AcknowledgeMembershipPolicy(_) => OperationKind::NetworkApply,
        NodeCommand::LeaveNetwork(_) => OperationKind::NetworkLeave,
        NodeCommand::UpdateRouting(_) => OperationKind::TrafficRulesApply,
        NodeCommand::SetNetworkRole(_) | NodeCommand::UpdateCoordinatorCandidates(_) => {
            OperationKind::NetworkRoleUpdate
        }
        NodeCommand::PublishCoordinatorCandidateDeclaration(_)
        | NodeCommand::SubmitAdminRecovery(_)
        | NodeCommand::RevokeAdminRecovery(_)
        | NodeCommand::ExecuteAdminRecovery(_) => OperationKind::NetworkApply,
        NodeCommand::SetLocalExitCapability(command) if command.enabled => {
            OperationKind::CapabilityEnable
        }
        NodeCommand::SetLocalExitCapability(_) => OperationKind::CapabilityDisable,
        NodeCommand::SetNodeDisplayName(_) | NodeCommand::RotateNodeIdentity(_) => {
            OperationKind::IdentityUpdate
        }
        NodeCommand::BanClient(_) | NodeCommand::UnbanClient(_) => {
            OperationKind::ClientBlacklistUpdate
        }
        NodeCommand::UpdateNetworkAllocation(_) => OperationKind::NetworkAllocationUpdate,
        NodeCommand::ApplyNetworkGroups(_) => OperationKind::PolicyApply,
        NodeCommand::ApplyConfiguration(_) | NodeCommand::ApplyPolicy(_) => {
            OperationKind::PolicyApply
        }
        NodeCommand::RollbackConfiguration(_) | NodeCommand::RollbackPolicy(_) => {
            OperationKind::PolicyRollback
        }
        NodeCommand::TestPolicy(_)
        | NodeCommand::GetPolicy
        | NodeCommand::PreviewPolicy(_)
        | NodeCommand::PreviewPolicyRollback(_)
        | NodeCommand::GetPolicyHistory
        | NodeCommand::GetTrafficPolicy
        | NodeCommand::PreviewTrafficPolicy(_)
        | NodeCommand::PreviewTrafficPolicyRollback(_)
        | NodeCommand::GetTrafficPolicyHistory
        | NodeCommand::TestTrafficPolicy(_) => OperationKind::PolicyTest,
        NodeCommand::ApplyTrafficPolicy(_) => OperationKind::TrafficRulesApply,
        NodeCommand::RollbackTrafficPolicy(_) => OperationKind::PolicyRollback,
        NodeCommand::GetSnapshot
        | NodeCommand::GetUiManifest
        | NodeCommand::GetBlacklist { .. }
        | NodeCommand::GetNetworkAllocation { .. }
        | NodeCommand::ProbePeer(_)
        | NodeCommand::GetConfiguration
        | NodeCommand::PreviewConfiguration(_)
        | NodeCommand::PreviewNetworkProfile(_)
        | NodeCommand::PreviewJoinNetwork(_)
        | NodeCommand::ListJoinRequests(_)
        | NodeCommand::ListNetworkMembers(_)
        | NodeCommand::ListNetworkGroups { .. }
        | NodeCommand::PreviewNetworkGroups(_)
        | NodeCommand::PreviewMemberRemoval(_)
        | NodeCommand::ListInvitations(_)
        | NodeCommand::GetInvitationStatus(_)
        | NodeCommand::PreviewInvitation(_)
        | NodeCommand::GetCoordinatorCandidates(_)
        | NodeCommand::GetAdminRecoveryStatus(_)
        | NodeCommand::ListAdminRecoveries(_)
        | NodeCommand::GetConfigurationHistory => OperationKind::ConfigurationHistory,
    }
}

pub(crate) fn operation_target(command: &NodeCommand, local_node_id: &NodeId) -> DomainObjectRef {
    let node_target = || DomainObjectRef {
        kind: ObjectKind::Node,
        id: local_node_id.as_str().to_owned(),
    };
    let network_target = |id: &str| DomainObjectRef {
        kind: ObjectKind::Network,
        id: id.to_owned(),
    };
    match command {
        NodeCommand::CreateNetwork(command) => network_target(&command.name),
        NodeCommand::PreviewNetworkProfile(command)
        | NodeCommand::UpdateNetworkProfile(command) => network_target(&command.network_name),
        NodeCommand::PublishNetworkDiscovery(command)
        | NodeCommand::UpdateNetworkDiscovery(command)
        | NodeCommand::UnpublishNetworkDiscovery(command) => network_target(&command.network_name),
        NodeCommand::PreviewJoinNetwork(command) => network_target(&command.network_id),
        NodeCommand::ListJoinRequests(command) => network_target(&command.network_id),
        NodeCommand::ListNetworkMembers(command) => network_target(&command.network_id),
        NodeCommand::ListNetworkGroups { network_id } => network_target(network_id.as_str()),
        NodeCommand::PreviewNetworkGroups(command) | NodeCommand::ApplyNetworkGroups(command) => {
            network_target(command.network_id.as_str())
        }
        NodeCommand::PreviewMemberRemoval(command) => network_target(&command.network_id),
        NodeCommand::ChangeMemberLifecycle(command) => network_target(&command.network_id),
        NodeCommand::ChangeMemberLifecycleBatch(command) => {
            network_target(command.network_id.as_str())
        }
        NodeCommand::SubmitJoinRequest(command) => network_target(&command.network_id),
        NodeCommand::ReviewJoinRequest(command) => network_target(&command.network_id),
        NodeCommand::BatchReviewJoinRequests(command) => network_target(&command.network_id),
        NodeCommand::WithdrawJoinRequest(command) => network_target(&command.network_id),
        NodeCommand::ResubmitJoinRequest(command) => network_target(&command.network_id),
        NodeCommand::CreateInvitation(command) => network_target(command.network_id.as_str()),
        NodeCommand::ListInvitations(command) => network_target(command.network_id.as_str()),
        NodeCommand::GetInvitationStatus(command) => network_target(command.network_id.as_str()),
        NodeCommand::RevokeInvitation(command) => network_target(command.network_id.as_str()),
        NodeCommand::PreviewInvitation(command) => network_target(command.network_id.as_str()),
        NodeCommand::RedeemInvitation(command) => {
            network_target(command.request.network_id.as_str())
        }
        NodeCommand::JoinNetwork(command) => command
            .network_name
            .as_deref()
            .or(command.network_id.as_deref())
            .map(network_target)
            .unwrap_or_else(node_target),
        NodeCommand::LeaveNetwork(command) => network_target(&command.network_name),
        NodeCommand::AcknowledgeMembershipPolicy(command) => network_target(&command.network_id),
        NodeCommand::RebuildTun { network_name } => network_target(network_name),
        NodeCommand::UpdateRouting(command) => network_target(&command.network_name),
        NodeCommand::SetNetworkRole(command) => network_target(&command.network_name),
        NodeCommand::GetCoordinatorCandidates(command) => network_target(&command.network_name),
        NodeCommand::UpdateCoordinatorCandidates(command) => network_target(&command.network_name),
        NodeCommand::PublishCoordinatorCandidateDeclaration(command) => {
            network_target(&command.network_name)
        }
        NodeCommand::SubmitAdminRecovery(command) => network_target(&command.network_name),
        NodeCommand::GetAdminRecoveryStatus(command) => network_target(&command.network_name),
        NodeCommand::ListAdminRecoveries(command) => network_target(&command.network_name),
        NodeCommand::RevokeAdminRecovery(command) => network_target(&command.network_name),
        NodeCommand::ExecuteAdminRecovery(command) => network_target(&command.network_name),
        NodeCommand::SetLocalExitCapability(_) => node_target(),
        NodeCommand::BanClient(command) | NodeCommand::UnbanClient(command) => {
            network_target(&command.network_name)
        }
        NodeCommand::UpdateNetworkAllocation(command) => network_target(&command.network_name),
        NodeCommand::TestPolicy(command) => network_target(command.network_id.as_str()),
        NodeCommand::GetBlacklist { network_name }
        | NodeCommand::GetNetworkAllocation { network_name } => network_target(network_name),
        NodeCommand::StartNetworks { .. }
        | NodeCommand::StopNetworks { .. }
        | NodeCommand::RestartNetworks { .. }
        | NodeCommand::GetSnapshot
        | NodeCommand::GetUiManifest
        | NodeCommand::GetDiagnostics
        | NodeCommand::ProbePeer(_)
        | NodeCommand::StartNode
        | NodeCommand::StopNode
        | NodeCommand::RestartNode
        | NodeCommand::CleanupResiduals { .. }
        | NodeCommand::GetConfiguration
        | NodeCommand::PreviewConfiguration(_)
        | NodeCommand::ApplyConfiguration(_)
        | NodeCommand::RollbackConfiguration(_)
        | NodeCommand::GetConfigurationHistory
        | NodeCommand::GetPolicy
        | NodeCommand::PreviewPolicy(_)
        | NodeCommand::PreviewPolicyRollback(_)
        | NodeCommand::ApplyPolicy(_)
        | NodeCommand::RollbackPolicy(_)
        | NodeCommand::GetPolicyHistory
        | NodeCommand::GetTrafficPolicy
        | NodeCommand::PreviewTrafficPolicy(_)
        | NodeCommand::PreviewTrafficPolicyRollback(_)
        | NodeCommand::ApplyTrafficPolicy(_)
        | NodeCommand::RollbackTrafficPolicy(_)
        | NodeCommand::GetTrafficPolicyHistory
        | NodeCommand::TestTrafficPolicy(_)
        | NodeCommand::RefreshDiscoveryIndex { .. }
        | NodeCommand::RetryDiscoveryIndex
        | NodeCommand::SetNodeDisplayName(_)
        | NodeCommand::RotateNodeIdentity(_)
        | NodeCommand::Shutdown => node_target(),
    }
}

pub(crate) fn operation_error_for_problem(
    problem: &NodeProblem,
    target: &DomainObjectRef,
) -> OperationError {
    let hide_object = matches!(
        problem.category,
        NodeErrorCategory::Authentication | NodeErrorCategory::Authorization
    ) || matches!(
        problem.code,
        NodeProblemCode::AuthenticationRequired | NodeProblemCode::PermissionDenied
    );
    let code = match problem.code {
        NodeProblemCode::AuthenticationRequired => "operation.authentication_required",
        NodeProblemCode::InvalidRequest => "operation.invalid_request",
        NodeProblemCode::NotFound => "operation.not_found",
        NodeProblemCode::Conflict => "operation.conflict",
        NodeProblemCode::Unavailable => "operation.unavailable",
        NodeProblemCode::ResourceExhausted => "operation.unavailable",
        NodeProblemCode::PermissionDenied => "operation.permission_denied",
        NodeProblemCode::Cancelled => "operation.cancelled",
        NodeProblemCode::TimedOut => "operation.timed_out",
        NodeProblemCode::Unsupported => "operation.unsupported",
        NodeProblemCode::Internal => "operation.internal",
    };
    let recovery = problem.recovery.as_deref().cloned().or_else(|| {
        problem
            .code
            .recovery()
            .map(|(kind, hint_key)| OperationRecovery {
                kind: kind.into(),
                hint_key: hint_key.into(),
            })
    });
    let mut params = if hide_object {
        BTreeMap::new()
    } else {
        (*problem.params).clone()
    };
    if !hide_object {
        if let Some(detail) = operation_error_detail(&problem.message) {
            params.entry("detail".into()).or_insert(detail);
        }
    }
    OperationError {
        code: code.into(),
        message_key: problem.message_key.clone(),
        params,
        object: if hide_object {
            None
        } else {
            Some(target.clone())
        },
        retryable: problem.retryable,
        recovery,
        partial_changes: Vec::new(),
    }
}

fn operation_error_detail(message: &str) -> Option<String> {
    const MAX_DETAIL_BYTES: usize = 2_048;

    let message = message.trim();
    if message.is_empty() {
        return None;
    }
    if message.len() <= MAX_DETAIL_BYTES {
        return Some(message.to_owned());
    }
    let mut end = MAX_DETAIL_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    Some(message[..end].to_owned())
}

pub(crate) fn result_for_control_client(mut result: NodeCommandResult) -> NodeCommandResult {
    match &mut result.outcome {
        NodeCommandOutcome::Snapshot(snapshot) => {
            snapshot.control_health = crate::node::NodeControlHealth::Available;
        }
        NodeCommandOutcome::Rejected(problem) => {
            *problem = sanitize_problem_for_client(problem.clone());
        }
        NodeCommandOutcome::MemberLifecycleBatch(batch) => {
            for item in &mut batch.items {
                if let NodeMemberLifecycleBatchOutcome::Failed(problem) = &mut item.outcome {
                    **problem = NodeProblem::new(problem.code, "成员治理失败")
                        .with_message_key(problem.message_key.clone())
                        .retryable(problem.retryable);
                }
            }
        }
        _ => {}
    }
    result
}

fn sanitize_problem_for_client(mut problem: NodeProblem) -> NodeProblem {
    if matches!(
        problem.category,
        NodeErrorCategory::Authentication | NodeErrorCategory::Authorization
    ) {
        problem.message = match problem.category {
            NodeErrorCategory::Authentication => "需要重新进行身份认证",
            NodeErrorCategory::Authorization => "无权执行此操作",
            _ => unreachable!("guarded by authentication/authorization check"),
        }
        .into();
        problem.params = Box::default();
        problem.network_name = None;
        problem.details = None;
    }
    problem
}

fn recover_interrupted(registry: &mut OperationRegistry) -> bool {
    let now = unix_time_ms();
    let mut recovered = false;
    for operation in registry.records.values_mut() {
        if operation.state.is_terminal() {
            continue;
        }
        let error = OperationError {
            code: INTERRUPTED_ERROR_CODE.into(),
            message_key: INTERRUPTED_MESSAGE_KEY.into(),
            params: BTreeMap::new(),
            object: Some(operation.target.clone()),
            retryable: true,
            recovery: Some(OperationRecovery {
                kind: "retry".into(),
                hint_key: "recovery.retry".into(),
            }),
            partial_changes: Vec::new(),
        };
        if operation
            .fail(error, true, now.max(operation.updated_at_unix_ms))
            .is_ok()
        {
            recovered = true;
        }
    }
    recovered
}

fn validate_registry(registry: &OperationRegistry) -> Result<()> {
    registry.idempotency.validate()?;
    for (id, operation) in &registry.records {
        if id != operation.operation_id.as_str() {
            bail!("operation registry key does not match operation id");
        }
        operation.validate()?;
    }
    for (id, receipt) in &registry.membership_receipts {
        let operation = registry
            .records
            .get(id)
            .context("membership receipt is missing its operation")?;
        let expected_state = if receipt.batch.all_changed() {
            OperationState::Succeeded
        } else {
            OperationState::Failed
        };
        if receipt.request_id == 0
            || operation.kind != OperationKind::NetworkApply
            || operation.state != expected_state
            || operation.target.kind != ObjectKind::Network
            || operation.target.id != receipt.batch.network_id.as_str()
            || !receipt.batch.valid_items()
        {
            bail!("invalid membership receipt");
        }
    }
    Ok(())
}

fn load_registry(path: &Path) -> Result<OperationRegistry> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(OperationRegistry::default());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("无法读取 operation 状态: {}", path.display()));
        }
    };
    let registry: OperationRegistry = serde_json::from_slice(&bytes)
        .with_context(|| format!("operation 状态损坏，已失败关闭: {}", path.display()))?;
    validate_registry(&registry).context("operation 状态不一致，已失败关闭")?;
    Ok(registry)
}

fn persist_registry(path: &Path, registry: &OperationRegistry) -> Result<()> {
    validate_registry(registry)?;
    let bytes = serde_json::to_vec_pretty(registry).context("无法序列化 operation 状态")?;
    atomic_write_private(path, &bytes)
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("operation 状态文件缺少父目录")?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("operation 状态文件名无效")?;
    let temporary = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        random_suffix()
    ));
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("无法创建 operation 临时文件: {}", temporary.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn new_operation_id() -> Result<OperationId, OperationSubmitError> {
    let mut random = [0_u8; 32];
    getrandom::fill(&mut random).map_err(|error| {
        OperationSubmitError::Internal(format!("operation id randomness unavailable: {error}"))
    })?;
    Ok(OperationId::from_public_key(&random))
}

fn random_suffix() -> String {
    let mut random = [0_u8; 12];
    if getrandom::fill(&mut random).is_ok() {
        return random.iter().map(|byte| format!("{byte:02x}")).collect();
    }
    format!(
        "{:x}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default()
    )
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().try_into().unwrap_or(u64::MAX))
        .unwrap_or(1)
        .max(1)
}
