//! Versioned File application frames carried inside authenticated Secure
//! Sessions.
//!
//! Secure Session authenticates the peer and protects each payload, but it does
//! not distinguish File control/data frames from TUN IP packets. This module
//! supplies that demultiplexing boundary and keeps every decoded payload
//! strictly below the transport limit. Files are split into bounded transfer
//! chunks and then into bounded network fragments; the receiver must reassemble
//! no more than one transfer chunk at a time and must never buffer a complete
//! file in memory.

use fuckipv6_common::codec::{decode, encode};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv6Addr;
use std::sync::Arc;

use fuckipv6_common::domain::{
    referenced_groups, AccessContext, ActivityEntry, AuditEntry, AuditId, AuditOutcome,
    CapabilityKind, ContentHash, FileAccessRequest, FileAction, FileShareId, FileTransferError,
    FileVersion, GroupId, MembershipRole, NetworkId, NetworkMemberDirectory, NetworkRole, NodeId,
    OperationId, ResumeRequest, SharedPath, TransferBinding, TransferDirection, TransferId,
    TransferManifest, TransferSession, TransferState,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{watch, Notify};

use super::{
    root::MAX_DIRECTORY_LIST_LIMIT, FileCapabilityError, FileRuntime, FileRuntimeError,
    FileTransferAdapterError, RuntimeDownloadTransfer, RuntimeUploadTransfer,
    TransferOperationCancellation, TransferProgress, UploadAdmission,
};

const FRAME_MAGIC: &[u8; 8] = b"FKFILE01";
const FRAME_VERSION: u8 = 1;

/// Secure Session uses a `u16` payload length and QUIC caps frames at 64 KiB.
/// Keep enough headroom for both transports and future AEAD overhead.
pub(crate) const MAX_FILE_NETWORK_FRAME_LEN: usize = 60 * 1024;

/// Binary fragment limit. A File domain chunk may be as large as 16 MiB, so the
/// network protocol deliberately chooses a smaller transport chunk and requires
/// bounded reassembly between fragments.
pub(crate) const MAX_FILE_NETWORK_FRAGMENT_BYTES: usize = 48 * 1024;

/// Remote transfer chunks are intentionally smaller than the domain maximum so
/// a manifest with checksums for the maximum 1 GiB file still fits in one frame.
pub(crate) const MAX_FILE_NETWORK_TRANSFER_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// The network frame length bounds the manifest's chunk list. Keep both the
/// chunk count and the maximum file size fixed so local callers cannot force an
/// unbounded manifest allocation by choosing a tiny chunk size for a huge file.
pub(crate) const MAX_FILE_NETWORK_MANIFEST_CHUNKS: usize = 256;
pub(crate) const MAX_FILE_NETWORK_TRANSFER_BYTES: u64 =
    MAX_FILE_NETWORK_TRANSFER_CHUNK_BYTES as u64 * MAX_FILE_NETWORK_MANIFEST_CHUNKS as u64;

const MAX_FILE_NETWORK_ERROR_CODE_LEN: usize = 96;
const MAX_ACTIVE_FILE_NETWORK_SESSIONS: usize = 16;
pub(crate) const MAX_FILE_NETWORK_DIRECTORY_CURSOR_LEN: usize = 32;
const FILE_NETWORK_ACTIVITY_RETENTION_LIMIT: usize = 256;
const FILE_NETWORK_TRANSFER_TTL_MS: u64 = 30 * 60 * 1_000;
const FILE_MEMBER_DIRECTORY_MAX_AGE_MS: u64 = 90_000;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum FileNetworkError {
    #[error("File network frame is too large")]
    FrameTooLarge,
    #[error("File network frame has an unknown prefix")]
    UnknownPrefix,
    #[error("File network frame version is unsupported")]
    UnsupportedVersion,
    #[error("File network frame is malformed")]
    Malformed,
    #[error("File network frame could not be encoded")]
    EncodeFailed,
    #[error("File network manifest is not valid for the remote transport")]
    InvalidManifest,
    #[error("File network fragment is empty or out of bounds")]
    InvalidFragment,
    #[error("File network error code is invalid")]
    InvalidErrorCode,
    #[error("File network directory listing is invalid")]
    InvalidListing,
}

/// One peer-visible operation. The authenticated source node is never carried
/// in a request: the receiver derives it from the Secure Session route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum FileNetworkRequest {
    // Postcard encodes enum variants by index. Keep the original variants in
    // place and append every new operation to preserve existing peer frames.
    OpenUpload {
        share_id: FileShareId,
        transfer_id: TransferId,
        operation_id: OperationId,
        path: SharedPath,
        manifest: TransferManifest,
    },
    OpenDownload {
        share_id: FileShareId,
        transfer_id: TransferId,
        operation_id: OperationId,
        path: SharedPath,
    },
    ReadMetadata {
        share_id: FileShareId,
        path: SharedPath,
    },
    ListDirectory {
        share_id: FileShareId,
        path: SharedPath,
        limit: u32,
        cursor: Option<String>,
    },
    Resume {
        request: ResumeRequest,
    },
    Pause {
        transfer_id: TransferId,
        operation_id: OperationId,
    },
    Cancel {
        transfer_id: TransferId,
        operation_id: OperationId,
    },
    Finish {
        transfer_id: TransferId,
        operation_id: OperationId,
    },
    ReadVersion {
        share_id: FileShareId,
        path: SharedPath,
    },
    CreateDirectory {
        share_id: FileShareId,
        path: SharedPath,
    },
    Rename {
        share_id: FileShareId,
        source: SharedPath,
        destination: SharedPath,
    },
    Delete {
        share_id: FileShareId,
        path: SharedPath,
        is_directory: bool,
        expected_version: FileVersion,
    },
}

/// User-safe response values. Filesystem paths, OS errors, roots and peer
/// identities are represented only by stable codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum FileNetworkResponse {
    // Keep the original response tags stable for postcard encoded frames.
    Opened {
        session: Box<TransferSession>,
    },
    Metadata {
        metadata: FileNetworkMetadata,
    },
    DirectoryEntries {
        entries: Vec<FileNetworkDirectoryEntry>,
        next_cursor: Option<String>,
        truncated: bool,
    },
    Progress {
        progress: FileNetworkProgress,
    },
    ChunkAccepted {
        chunk_index: u32,
        chunk_complete: bool,
        progress: FileNetworkProgress,
    },
    Completed {
        progress: FileNetworkProgress,
    },
    Error {
        code: String,
        retry_after_ms: Option<u64>,
    },
    Version {
        version: FileVersion,
    },
    MutationCompleted,
}

/// Progress projection safe to send over the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileNetworkProgress {
    pub state: TransferState,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub received_chunks: u32,
    pub total_chunks: u32,
}

/// Metadata exposed for one authorized shared path. It deliberately omits the
/// path, local root, content digest and filesystem error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileNetworkMetadata {
    pub is_directory: bool,
    pub size: u64,
    pub modified_at_unix_ms: Option<u64>,
}

/// One user-safe directory projection. The logical [`SharedPath`] is the only
/// path-like value sent to the requester; local roots and OS error data stay
/// behind the capability boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileNetworkDirectoryEntry {
    pub path: SharedPath,
    pub is_directory: bool,
    pub size: u64,
    pub modified_at_unix_ms: Option<u64>,
}

impl From<TransferProgress> for FileNetworkProgress {
    fn from(progress: TransferProgress) -> Self {
        Self {
            state: progress.state,
            transferred_bytes: progress.transferred_bytes,
            total_bytes: progress.total_bytes,
            received_chunks: progress.received_chunks,
            total_chunks: progress.total_chunks,
        }
    }
}

/// Framed File message. A Secure Session datagram contains exactly one frame;
/// trailing bytes are rejected so a mediator cannot smuggle a second command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum FileNetworkFrame {
    Request {
        request_id: [u8; 16],
        request: FileNetworkRequest,
    },
    Response {
        request_id: [u8; 16],
        response: FileNetworkResponse,
    },
    Chunk {
        request_id: [u8; 16],
        transfer_id: TransferId,
        operation_id: OperationId,
        resume_generation: u64,
        chunk_index: u32,
        offset: u64,
        data: Vec<u8>,
    },
}

impl FileNetworkFrame {
    pub(crate) fn request(
        request_id: [u8; 16],
        request: FileNetworkRequest,
    ) -> Result<Self, FileNetworkError> {
        match &request {
            FileNetworkRequest::OpenUpload { manifest, .. } => {
                validate_network_manifest(manifest)?;
            }
            FileNetworkRequest::ListDirectory { limit, cursor, .. } => {
                validate_directory_request(*limit, cursor.as_deref())?;
            }
            _ => {}
        }
        Ok(Self::Request {
            request_id,
            request,
        })
    }

    pub(crate) fn response(
        request_id: [u8; 16],
        response: FileNetworkResponse,
    ) -> Result<Self, FileNetworkError> {
        validate_network_response(&response)?;
        Ok(Self::Response {
            request_id,
            response,
        })
    }

    pub(crate) fn chunk(
        request_id: [u8; 16],
        transfer_id: TransferId,
        operation_id: OperationId,
        resume_generation: u64,
        chunk_index: u32,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Self, FileNetworkError> {
        validate_fragment(offset, &data)?;
        Ok(Self::Chunk {
            request_id,
            transfer_id,
            operation_id,
            resume_generation,
            chunk_index,
            offset,
            data,
        })
    }
}

/// Authenticated File sessions owned by one network runtime. A session is
/// identified by both transfer and operation IDs, and every upload fragment or
/// download response is checked against the authenticated peer before it can
/// cross the owner boundary.
pub(crate) struct FileNetworkDataPlane {
    runtime: FileRuntime,
    uploads: BTreeMap<NetworkSessionKey, ActiveUploadSession>,
    downloads: BTreeMap<NetworkSessionKey, ActiveDownloadSession>,
    download_notify: Arc<Notify>,
    activity: VecDeque<ActivityEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct NetworkSessionKey {
    transfer_id: String,
    operation_id: String,
}

impl NetworkSessionKey {
    fn new(transfer_id: &TransferId, operation_id: &OperationId) -> Self {
        Self {
            transfer_id: transfer_id.as_str().to_owned(),
            operation_id: operation_id.as_str().to_owned(),
        }
    }
}

struct ActiveUploadSession {
    network_id: NetworkId,
    cancel: watch::Sender<bool>,
    transfer: RuntimeUploadTransfer,
    assembly: Option<ChunkAssembly>,
    resume_generation: u64,
}

struct ChunkAssembly {
    chunk_index: u32,
    expected_offset: u64,
    expected_length: u64,
    expected_checksum: ContentHash,
    bytes: Vec<u8>,
}

struct ActiveDownloadSession {
    network_id: NetworkId,
    peer_ip: Ipv6Addr,
    transfer_id: TransferId,
    operation_id: OperationId,
    cancel: watch::Sender<bool>,
    transfer: RuntimeDownloadTransfer,
    pending_chunk: Option<PendingDownloadChunk>,
    resume_offset_in_chunk: Option<usize>,
    resume_generation: u64,
    exhausted: bool,
    retry_at_unix_ms: Option<u64>,
}

struct PendingDownloadChunk {
    chunk_index: u32,
    data: Vec<u8>,
    sent_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileTransferInterruptionKind {
    AuthorizationRevoked,
    Cancelled,
    Interrupted,
}

impl FileTransferInterruptionKind {
    fn action(self) -> &'static str {
        match self {
            Self::AuthorizationRevoked => "file.transfer.authorization_revoked",
            Self::Cancelled => "file.transfer.cancelled",
            Self::Interrupted => "file.transfer.interrupted",
        }
    }

    fn outcome(self) -> AuditOutcome {
        match self {
            Self::AuthorizationRevoked => AuditOutcome::Denied,
            Self::Cancelled => AuditOutcome::Succeeded,
            Self::Interrupted => AuditOutcome::Failed,
        }
    }

    fn summary(self) -> &'static str {
        match self {
            Self::AuthorizationRevoked => "File 传输因授权撤销而终止",
            Self::Cancelled => "File 传输已取消",
            Self::Interrupted => "File 传输异常中断",
        }
    }
}

fn interruption_kind_for_adapter_error(
    error: &FileTransferAdapterError,
) -> FileTransferInterruptionKind {
    match error {
        FileTransferAdapterError::Cancelled => FileTransferInterruptionKind::Cancelled,
        FileTransferAdapterError::Transfer(FileTransferError::PermissionRevoked)
        | FileTransferAdapterError::Capability(
            FileCapabilityError::Disabled
            | FileCapabilityError::AccessDenied(_)
            | FileCapabilityError::Revoked,
        ) => FileTransferInterruptionKind::AuthorizationRevoked,
        _ => FileTransferInterruptionKind::Interrupted,
    }
}

/// One active download that the network pump may continue. It contains no file
/// metadata; the pump must still reauthorize the peer before each fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingFileDownload {
    pub(crate) actor: NodeId,
    pub(crate) member_access_epoch: u64,
    pub(crate) peer_ip: Ipv6Addr,
    pub(crate) transfer_id: TransferId,
    pub(crate) operation_id: OperationId,
    pub(crate) retry_at_unix_ms: Option<u64>,
    pub(crate) expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrustedFileMember {
    pub(crate) member_access_epoch: u64,
    pub(crate) context: AccessContext,
}

/// Resolve File authorization exclusively from the authoritative member
/// directory. The authenticated Secure Session supplies only the actor; role,
/// lifecycle, capabilities and the access epoch are never read from the frame.
pub(crate) fn trusted_file_member(
    expected_network_id: &NetworkId,
    directory: Option<&NetworkMemberDirectory>,
    received_at_unix_ms: Option<u64>,
    authenticated_actor: &NodeId,
    now_unix_ms: u64,
) -> Result<TrustedFileMember, FileNetworkResponse> {
    let directory =
        directory.ok_or_else(|| network_error("file_member_directory_unavailable", None))?;
    let received_at_unix_ms = received_at_unix_ms
        .ok_or_else(|| network_error("file_member_directory_unavailable", None))?;
    if directory.network_id != *expected_network_id
        || directory.network_revision == 0
        || received_at_unix_ms > now_unix_ms
        || now_unix_ms.saturating_sub(received_at_unix_ms) > FILE_MEMBER_DIRECTORY_MAX_AGE_MS
    {
        return Err(network_error("file_member_directory_unavailable", None));
    }
    if !directory
        .capability_declarations
        .contains(&CapabilityKind::File)
    {
        return Err(network_error("file_capability_unavailable", None));
    }
    let member = directory
        .members
        .iter()
        .find(|member| &member.node_id == authenticated_actor)
        .ok_or_else(|| network_error("file_member_unavailable", None))?;
    if !member.lifecycle_state.grants_network_access() {
        return Err(network_error("file_membership_inactive", None));
    }
    if member.access_epoch == 0 {
        return Err(network_error("file_member_epoch_invalid", None));
    }
    // The Coordinator deliberately leaves the owner's row capability-free:
    // the owner identity is explicit in the authoritative roster, while the
    // network-level File declaration is the owner's grant. Do not extend this
    // implicit grant to administrators or ordinary members, and never let an
    // explicit capability projection without File bypass the check.
    let member_has_file = member
        .capabilities
        .as_ref()
        .map_or(member.role == MembershipRole::Owner, |capabilities| {
            capabilities.contains(&CapabilityKind::File)
        });
    if !member_has_file {
        return Err(network_error("file_capability_unavailable", None));
    }
    let role = match member.role {
        MembershipRole::Owner => NetworkRole::Owner,
        MembershipRole::Administrator => NetworkRole::Administrator,
        MembershipRole::Member => NetworkRole::Member,
    };
    Ok(TrustedFileMember {
        member_access_epoch: member.access_epoch,
        context: AccessContext {
            network_id: directory.network_id.clone(),
            actor: authenticated_actor.clone(),
            role,
            groups: Default::default(),
            membership_active: member.lifecycle_state.grants_network_access(),
            recent_reauthentication: false,
            emergency_coordinator: false,
        },
    })
}

fn transfer_action(direction: TransferDirection) -> FileAction {
    match direction {
        TransferDirection::Upload => FileAction::Upload,
        TransferDirection::Download => FileAction::Download,
    }
}

impl FileNetworkDataPlane {
    pub(crate) fn new(runtime: FileRuntime) -> Self {
        Self {
            runtime,
            uploads: BTreeMap::new(),
            downloads: BTreeMap::new(),
            download_notify: Arc::new(Notify::new()),
            activity: VecDeque::new(),
        }
    }

    /// Drain product-safe activity records for the node snapshot. The queue is
    /// bounded so a stalled control plane cannot make File traffic grow memory.
    pub(crate) fn drain_activity(&mut self) -> Vec<ActivityEntry> {
        self.activity.drain(..).collect()
    }

    pub(crate) fn download_notify(&self) -> Arc<Notify> {
        self.download_notify.clone()
    }

    /// Observe owner enable/disable/reconfigure generations so the node event
    /// loop can cancel sessions immediately rather than waiting for the next
    /// peer frame or download-pump turn.
    pub(crate) fn subscribe_capability_epoch(&self) -> watch::Receiver<u64> {
        self.runtime.capability().subscribe_epoch()
    }

    pub(crate) fn session_count(&self) -> usize {
        self.uploads.len() + self.downloads.len()
    }

    pub(crate) fn pending_downloads(&self) -> Vec<PendingFileDownload> {
        self.downloads
            .iter()
            .filter(|(_, session)| {
                !session.exhausted && session.transfer.session().state == TransferState::Active
            })
            .map(|(_, session)| PendingFileDownload {
                actor: session.transfer.session().binding.actor.clone(),
                member_access_epoch: session.transfer.session().binding.access_epoch,
                peer_ip: session.peer_ip,
                transfer_id: session.transfer_id.clone(),
                operation_id: session.operation_id.clone(),
                retry_at_unix_ms: session.retry_at_unix_ms,
                expires_at_unix_ms: session.transfer.session().binding.expires_at_unix_ms,
            })
            .collect()
    }

    pub(crate) fn next_download_retry_at_unix_ms(&self) -> Option<u64> {
        self.downloads
            .values()
            .filter(|session| {
                !session.exhausted && session.transfer.session().state == TransferState::Active
            })
            .filter_map(|session| {
                session.retry_at_unix_ms.map(|retry_at| {
                    retry_at.min(session.transfer.session().binding.expires_at_unix_ms)
                })
            })
            .min()
    }

    pub(crate) fn defer_download_retry(
        &mut self,
        transfer_id: &TransferId,
        operation_id: &OperationId,
        retry_at_unix_ms: u64,
    ) {
        let key = NetworkSessionKey::new(transfer_id, operation_id);
        if let Some(session) = self.downloads.get_mut(&key) {
            session.retry_at_unix_ms = Some(retry_at_unix_ms);
        }
    }

    fn record_interruption(
        &mut self,
        network_id: NetworkId,
        binding: &TransferBinding,
        kind: FileTransferInterruptionKind,
        reason_code: &str,
        cleanup_succeeded: bool,
        now_unix_ms: u64,
    ) {
        let direction = match binding.direction {
            TransferDirection::Upload => "upload",
            TransferDirection::Download => "download",
        };
        let cleanup_code = if cleanup_succeeded {
            "file_transfer_cleanup_completed"
        } else {
            "file_transfer_cleanup_failed"
        };
        let mut details = BTreeMap::new();
        details.insert("transfer_id".into(), binding.transfer_id.to_string());
        details.insert("operation_id".into(), binding.operation_id.to_string());
        details.insert("share_id".into(), binding.share_id.to_string());
        details.insert("direction".into(), direction.into());
        details.insert("reason_code".into(), reason_code.into());
        details.insert("cleanup_code".into(), cleanup_code.into());
        details.insert("object_kind".into(), "file_transfer".into());
        details.insert("object_id".into(), binding.transfer_id.to_string());
        let audit_id = AuditId::from_public_key(
            format!(
                "file-transfer:{}:{}:{}:{}:{}:{}",
                binding.transfer_id,
                binding.operation_id,
                direction,
                kind.action(),
                reason_code,
                now_unix_ms
            )
            .as_bytes(),
        );
        let entry = AuditEntry {
            audit_id,
            operation_id: Some(binding.operation_id.clone()),
            actor: binding.actor.clone(),
            network_id: Some(network_id),
            action: kind.action().into(),
            resource: format!("file_transfer:{}", binding.transfer_id),
            outcome: kind.outcome(),
            occurred_at_unix_ms: now_unix_ms.max(1),
            summary: kind.summary().into(),
            details,
            sensitive_keys: Default::default(),
        };
        let projected = entry.project_activity();
        self.activity.push_back(projected);
        while self.activity.len() > FILE_NETWORK_ACTIVITY_RETENTION_LIMIT {
            self.activity.pop_front();
        }
    }

    pub(crate) fn request_access(
        &self,
        request: &FileNetworkRequest,
    ) -> Option<Vec<FileAccessRequest>> {
        let accesses = match request {
            FileNetworkRequest::OpenUpload { path, .. } => vec![(path, FileAction::Upload)],
            FileNetworkRequest::OpenDownload { path, .. } => vec![(path, FileAction::Download)],
            FileNetworkRequest::ReadMetadata { path, .. } => vec![(path, FileAction::ReadMetadata)],
            // Version reads are only exposed to support a subsequent delete;
            // requiring Delete prevents them from widening metadata access.
            FileNetworkRequest::ReadVersion { path, .. } => vec![(path, FileAction::Delete)],
            FileNetworkRequest::ListDirectory { path, .. } => vec![(path, FileAction::List)],
            FileNetworkRequest::CreateDirectory { path, .. } => {
                vec![(path, FileAction::CreateDirectory)]
            }
            FileNetworkRequest::Rename {
                source,
                destination,
                ..
            } => vec![
                (source, FileAction::Rename),
                (destination, FileAction::Rename),
            ],
            FileNetworkRequest::Delete { path, .. } => vec![(path, FileAction::Delete)],
            FileNetworkRequest::Resume { request } => {
                vec![(&request.path, transfer_action(request.direction))]
            }
            FileNetworkRequest::Finish {
                transfer_id,
                operation_id,
            } => {
                return self
                    .transfer_access(transfer_id, operation_id)
                    .map(|access| vec![access])
            }
            FileNetworkRequest::Pause { .. } | FileNetworkRequest::Cancel { .. } => return None,
        };
        Some(
            accesses
                .into_iter()
                .map(|(path, action)| FileAccessRequest {
                    path: path.clone(),
                    action,
                })
                .collect(),
        )
    }

    pub(crate) fn transfer_access(
        &self,
        transfer_id: &TransferId,
        operation_id: &OperationId,
    ) -> Option<FileAccessRequest> {
        let key = NetworkSessionKey::new(transfer_id, operation_id);
        let binding = self
            .uploads
            .get(&key)
            .map(|session| &session.transfer.session().binding)
            .or_else(|| {
                self.downloads
                    .get(&key)
                    .map(|session| &session.transfer.session().binding)
            })?;
        Some(FileAccessRequest {
            path: binding.path.clone(),
            action: transfer_action(binding.direction),
        })
    }

    pub(crate) fn groups_for_access(
        &self,
        requests: &[FileAccessRequest],
    ) -> (u64, BTreeSet<GroupId>) {
        let epoch = *self.subscribe_capability_epoch().borrow();
        let required = self
            .runtime
            .capability()
            .with_current_share(|share| {
                let mut required = BTreeSet::new();
                for request in requests {
                    let rules = share
                        .network_acl
                        .rules
                        .iter()
                        .chain(&share.local_acl.rules)
                        .filter(|rule| rule.actions.contains(&request.action))
                        .filter(|rule| {
                            request.path.is_same_or_descendant_of(&rule.path_prefix)
                                || (request.action == FileAction::List
                                    && rule.path_prefix.is_same_or_descendant_of(&request.path))
                        });
                    required.extend(referenced_groups(rules.flat_map(|rule| &rule.subjects)));
                }
                required
            })
            .unwrap_or_default();
        (epoch, required)
    }

    pub(crate) fn recheck_group_access(
        &self,
        epoch: u64,
        requests: &[FileAccessRequest],
        context: &AccessContext,
        recheck: bool,
    ) -> Result<(), FileNetworkResponse> {
        if *self.subscribe_capability_epoch().borrow() != epoch {
            return Err(network_error("file_transfer_access_revoked", None));
        }
        if recheck
            && self
                .runtime
                .capability()
                .with_current_share(|share| {
                    requests
                        .iter()
                        .any(|request| share.authorize(request, context, true).is_err())
                })
                .unwrap_or(true)
        {
            return Err(network_error("file_transfer_access_revoked", None));
        }
        Ok(())
    }

    pub(crate) fn at_configuration_epoch<T>(
        &mut self,
        epoch: Option<u64>,
        use_configuration: impl FnOnce(&mut Self) -> T,
    ) -> Option<T> {
        match epoch {
            Some(epoch) => self
                .runtime
                .capability()
                .clone()
                .at_configuration_epoch(epoch, || use_configuration(self)),
            None => Some(use_configuration(self)),
        }
    }

    /// Handle one authenticated request. The request ID is deliberately not
    /// accepted here: it belongs to the frame transport, while this boundary
    /// owns only operation state.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_request(
        &mut self,
        actor: &NodeId,
        context: &AccessContext,
        network_enabled: bool,
        member_access_epoch: u64,
        peer_ip: Ipv6Addr,
        request: FileNetworkRequest,
        now_unix_ms: u64,
    ) -> FileNetworkResponse {
        match request {
            FileNetworkRequest::OpenUpload {
                share_id,
                transfer_id,
                operation_id,
                path,
                manifest,
            } => self.open_upload(
                actor,
                context,
                network_enabled,
                member_access_epoch,
                share_id,
                transfer_id,
                operation_id,
                path,
                manifest,
                now_unix_ms,
            ),
            FileNetworkRequest::OpenDownload {
                share_id,
                transfer_id,
                operation_id,
                path,
            } => self.open_download(
                actor,
                context,
                network_enabled,
                member_access_epoch,
                share_id,
                transfer_id,
                operation_id,
                path,
                now_unix_ms,
                peer_ip,
            ),
            FileNetworkRequest::ReadMetadata { share_id, path } => self.read_metadata(
                actor,
                context,
                network_enabled,
                member_access_epoch,
                share_id,
                path,
            ),
            FileNetworkRequest::ReadVersion { share_id, path } => self.read_version(
                actor,
                context,
                network_enabled,
                member_access_epoch,
                share_id,
                path,
            ),
            FileNetworkRequest::CreateDirectory { share_id, path } => self.create_directory(
                actor,
                context,
                network_enabled,
                member_access_epoch,
                share_id,
                path,
            ),
            FileNetworkRequest::Rename {
                share_id,
                source,
                destination,
            } => self.rename(
                actor,
                context,
                network_enabled,
                member_access_epoch,
                share_id,
                source,
                destination,
            ),
            FileNetworkRequest::Delete {
                share_id,
                path,
                is_directory,
                expected_version,
            } => self.delete(
                actor,
                context,
                network_enabled,
                member_access_epoch,
                share_id,
                path,
                is_directory,
                expected_version,
            ),
            FileNetworkRequest::ListDirectory {
                share_id,
                path,
                limit,
                cursor,
            } => self.list_directory(
                actor,
                context,
                network_enabled,
                member_access_epoch,
                share_id,
                path,
                limit,
                cursor,
            ),
            FileNetworkRequest::Resume { request } => self.resume(
                actor,
                member_access_epoch,
                context,
                network_enabled,
                request,
                now_unix_ms,
            ),
            FileNetworkRequest::Pause {
                transfer_id,
                operation_id,
            } => self.pause(
                actor,
                member_access_epoch,
                &transfer_id,
                &operation_id,
                now_unix_ms,
            ),
            FileNetworkRequest::Cancel {
                transfer_id,
                operation_id,
            } => self.cancel(
                actor,
                member_access_epoch,
                &transfer_id,
                &operation_id,
                now_unix_ms,
            ),
            FileNetworkRequest::Finish {
                transfer_id,
                operation_id,
            } => self.finish(
                actor,
                member_access_epoch,
                &transfer_id,
                &operation_id,
                now_unix_ms,
            ),
        }
    }

    fn read_metadata(
        &self,
        actor: &NodeId,
        context: &AccessContext,
        network_enabled: bool,
        member_access_epoch: u64,
        share_id: FileShareId,
        path: SharedPath,
    ) -> FileNetworkResponse {
        if &context.actor != actor || member_access_epoch == 0 {
            return network_error("file_metadata_peer_mismatch", None);
        }
        match self
            .runtime
            .read_metadata(context, network_enabled, &share_id, path)
        {
            Ok(metadata) => FileNetworkResponse::Metadata {
                metadata: FileNetworkMetadata {
                    is_directory: metadata.is_directory,
                    size: metadata.size,
                    modified_at_unix_ms: metadata.modified_at_unix_ms,
                },
            },
            Err(error) => runtime_error(&error),
        }
    }

    fn read_version(
        &self,
        actor: &NodeId,
        context: &AccessContext,
        network_enabled: bool,
        member_access_epoch: u64,
        share_id: FileShareId,
        path: SharedPath,
    ) -> FileNetworkResponse {
        if &context.actor != actor || member_access_epoch == 0 {
            return network_error("file_metadata_peer_mismatch", None);
        }
        match self
            .runtime
            .read_version(context, network_enabled, &share_id, path)
        {
            Ok(version) => FileNetworkResponse::Version { version },
            Err(error) => runtime_error(&error),
        }
    }

    fn create_directory(
        &self,
        actor: &NodeId,
        context: &AccessContext,
        network_enabled: bool,
        member_access_epoch: u64,
        share_id: FileShareId,
        path: SharedPath,
    ) -> FileNetworkResponse {
        if &context.actor != actor || member_access_epoch == 0 {
            return network_error("file_mutation_peer_mismatch", None);
        }
        match self
            .runtime
            .create_directory(context, network_enabled, &share_id, path)
        {
            Ok(()) => FileNetworkResponse::MutationCompleted,
            Err(error) => runtime_error(&error),
        }
    }

    fn rename(
        &self,
        actor: &NodeId,
        context: &AccessContext,
        network_enabled: bool,
        member_access_epoch: u64,
        share_id: FileShareId,
        source: SharedPath,
        destination: SharedPath,
    ) -> FileNetworkResponse {
        if &context.actor != actor || member_access_epoch == 0 {
            return network_error("file_mutation_peer_mismatch", None);
        }
        match self
            .runtime
            .rename_new(context, network_enabled, &share_id, source, destination)
        {
            Ok(()) => FileNetworkResponse::MutationCompleted,
            Err(error) => runtime_error(&error),
        }
    }

    fn delete(
        &self,
        actor: &NodeId,
        context: &AccessContext,
        network_enabled: bool,
        member_access_epoch: u64,
        share_id: FileShareId,
        path: SharedPath,
        is_directory: bool,
        expected_version: FileVersion,
    ) -> FileNetworkResponse {
        if &context.actor != actor || member_access_epoch == 0 {
            return network_error("file_mutation_peer_mismatch", None);
        }
        match self.runtime.delete_versioned(
            context,
            network_enabled,
            &share_id,
            path,
            is_directory,
            expected_version,
        ) {
            Ok(()) => FileNetworkResponse::MutationCompleted,
            Err(error) => runtime_error(&error),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn list_directory(
        &self,
        actor: &NodeId,
        context: &AccessContext,
        network_enabled: bool,
        member_access_epoch: u64,
        share_id: FileShareId,
        path: SharedPath,
        limit: u32,
        cursor: Option<String>,
    ) -> FileNetworkResponse {
        if &context.actor != actor || member_access_epoch == 0 {
            return network_error("file_listing_peer_mismatch", None);
        }
        match self.runtime.list_directory(
            context,
            network_enabled,
            &share_id,
            path,
            limit,
            cursor.as_deref(),
        ) {
            Ok(listing) => FileNetworkResponse::DirectoryEntries {
                entries: listing
                    .entries
                    .into_iter()
                    .map(|entry| FileNetworkDirectoryEntry {
                        path: entry.path,
                        is_directory: entry.is_directory,
                        size: entry.size,
                        modified_at_unix_ms: entry.modified_at_unix_ms,
                    })
                    .collect(),
                next_cursor: listing.next_cursor,
                truncated: listing.truncated,
            },
            Err(error) => runtime_error(&error),
        }
    }

    /// Feed one structurally valid 48 KiB network fragment into the one
    /// assembly slot bound to this upload. Gaps, overlaps and cross-chunk
    /// fragments fail closed and cancel the transfer.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_chunk(
        &mut self,
        actor: &NodeId,
        member_access_epoch: u64,
        transfer_id: &TransferId,
        operation_id: &OperationId,
        resume_generation: u64,
        chunk_index: u32,
        offset: u64,
        data: &[u8],
        now_unix_ms: u64,
    ) -> Result<(bool, FileNetworkProgress), FileNetworkResponse> {
        let key = NetworkSessionKey::new(transfer_id, operation_id);
        self.ensure_session_authorized(&key, actor, member_access_epoch, now_unix_ms)?;
        enum ChunkFailure {
            Adapter(FileTransferAdapterError),
            Protocol(&'static str),
        }

        let result = (|| {
            let session = self
                .uploads
                .get_mut(&key)
                .ok_or(ChunkFailure::Protocol("file_transfer_session_unavailable"))?;
            if resume_generation < session.resume_generation {
                return Ok((false, session.transfer.progress().into()));
            }
            if resume_generation != session.resume_generation {
                return Err(ChunkFailure::Protocol(
                    "file_transfer_resume_generation_mismatch",
                ));
            }
            session
                .transfer
                .ensure_authorized(now_unix_ms)
                .map_err(ChunkFailure::Adapter)?;
            let manifest = &session.transfer.session().manifest;
            let expected = manifest
                .chunks
                .get(chunk_index as usize)
                .ok_or(ChunkFailure::Protocol("file_transfer_chunk_out_of_range"))?;
            if expected.index != chunk_index {
                return Err(ChunkFailure::Protocol("file_transfer_chunk_out_of_range"));
            }
            let expected_end = expected.offset.saturating_add(expected.length);
            let incoming_end = offset.saturating_add(data.len() as u64);
            if incoming_end > expected_end {
                return Err(ChunkFailure::Protocol("file_transfer_chunk_corrupt"));
            }

            if data.is_empty() {
                return Err(ChunkFailure::Protocol("file_transfer_chunk_corrupt"));
            }
            let assembly = match session.assembly.as_mut() {
                Some(assembly) if assembly.chunk_index == chunk_index => assembly,
                Some(_) => {
                    return Err(ChunkFailure::Protocol("file_transfer_chunk_out_of_order"));
                }
                None => {
                    let received_chunks = session.transfer.session().received_chunk_count();
                    if usize::try_from(chunk_index).ok() != Some(received_chunks)
                        || offset != expected.offset
                    {
                        return Err(ChunkFailure::Protocol("file_transfer_chunk_out_of_order"));
                    }
                    session.assembly.insert(ChunkAssembly {
                        chunk_index,
                        expected_offset: expected.offset,
                        expected_length: expected.length,
                        expected_checksum: expected.checksum.clone(),
                        bytes: Vec::with_capacity(
                            usize::try_from(expected.length).unwrap_or_default(),
                        ),
                    })
                }
            };
            let assembled_length = assembly.bytes.len() as u64;
            if assembled_length == assembly.expected_length {
                // A bandwidth refusal happens after the complete chunk has
                // been assembled but before the adapter consumes its quota.
                // Replaying the exact final fragment is the retry protocol;
                // validate that suffix and reuse the assembly without appending
                // the same bytes a second time.
                let fragment_start = assembly
                    .expected_length
                    .saturating_sub(u64::try_from(data.len()).unwrap_or(u64::MAX));
                let fragment_offset = assembly.expected_offset.saturating_add(fragment_start);
                if offset != fragment_offset || !assembly.bytes.ends_with(data) {
                    return Err(ChunkFailure::Protocol("file_transfer_chunk_corrupt"));
                }
            } else {
                let next_offset = expected.offset.saturating_add(assembled_length);
                if offset != next_offset {
                    return Err(ChunkFailure::Protocol("file_transfer_chunk_out_of_order"));
                }
                assembly.bytes.extend_from_slice(data);
                if assembly.bytes.len() as u64 != assembly.expected_length {
                    return Ok((false, session.transfer.progress().into()));
                }
            }

            let assembly = session.assembly.take().expect("completed chunk assembly");
            let received_offset = assembly.expected_offset;
            let checksum = ContentHash::from_bytes(&assembly.bytes);
            if received_offset != expected.offset || checksum != assembly.expected_checksum {
                return Err(ChunkFailure::Protocol("file_transfer_chunk_corrupt"));
            }
            let written = session
                .transfer
                .write_chunk(chunk_index, &assembly.bytes, now_unix_ms)
                .map(|advanced| (advanced, session.transfer.progress().into()))
                .map_err(ChunkFailure::Adapter);
            if matches!(
                &written,
                Err(ChunkFailure::Adapter(
                    FileTransferAdapterError::RateLimited { .. }
                ))
            ) {
                // Bandwidth admission happens only after every fragment of a
                // chunk has arrived. Keep that exact assembly in place so the
                // requester can retry the final fragment without resending the
                // entire chunk or losing ordering state.
                session.assembly = Some(assembly);
            }
            written
        })();

        match result {
            Ok(result) => Ok(result),
            Err(ChunkFailure::Protocol(code)) => {
                self.cancel_session(
                    &key,
                    FileTransferInterruptionKind::Interrupted,
                    code,
                    now_unix_ms,
                );
                Err(network_error(code, None))
            }
            Err(ChunkFailure::Adapter(error)) => {
                if let FileTransferAdapterError::RateLimited { .. } = error {
                    return Err(adapter_error(&error));
                }
                let kind = interruption_kind_for_adapter_error(&error);
                let code = error.code();
                let response = adapter_error(&error);
                self.cancel_session(&key, kind, code, now_unix_ms);
                Err(response)
            }
        }
    }

    /// Recheck every admitted peer against one freshly refreshed authoritative
    /// member directory. Member removal, lifecycle/capability loss, epoch
    /// advancement, directory staleness and directory loss all revoke the
    /// session immediately instead of waiting for that peer's next frame.
    pub(crate) fn cancel_sessions_without_member_access(
        &mut self,
        expected_network_id: &NetworkId,
        directory: Option<&NetworkMemberDirectory>,
        received_at_unix_ms: Option<u64>,
        now_unix_ms: u64,
    ) -> usize {
        let sessions = self
            .uploads
            .iter()
            .map(|(key, session)| {
                let binding = &session.transfer.session().binding;
                (
                    key.clone(),
                    session.network_id.clone(),
                    binding.actor.clone(),
                    binding.access_epoch,
                )
            })
            .chain(self.downloads.iter().map(|(key, session)| {
                let binding = &session.transfer.session().binding;
                (
                    key.clone(),
                    session.network_id.clone(),
                    binding.actor.clone(),
                    binding.access_epoch,
                )
            }))
            .collect::<Vec<_>>();

        let mut cancelled = 0;
        for (key, network_id, actor, session_access_epoch) in sessions {
            let reason_code = if &network_id != expected_network_id {
                Some("file_member_directory_unavailable".to_owned())
            } else {
                match trusted_file_member(
                    expected_network_id,
                    directory,
                    received_at_unix_ms,
                    &actor,
                    now_unix_ms,
                ) {
                    Ok(member) if member.member_access_epoch == session_access_epoch => None,
                    Ok(_) => Some("file_transfer_access_revoked".to_owned()),
                    Err(FileNetworkResponse::Error { code, .. }) => Some(code),
                    Err(_) => Some("file_member_directory_unavailable".to_owned()),
                }
            };
            if let Some(reason_code) = reason_code {
                self.cancel_session(
                    &key,
                    FileTransferInterruptionKind::AuthorizationRevoked,
                    &reason_code,
                    now_unix_ms,
                );
                cancelled += 1;
            }
        }
        cancelled
    }

    /// Cancel every transfer when the owner disables or replaces the local
    /// capability. This closes the gap between an owner configuration change
    /// and the next peer-controlled frame, so no idle or paused session keeps
    /// a file handle, admission slot or staging file alive.
    pub(crate) fn cancel_all_for_authorization_loss(
        &mut self,
        reason_code: &str,
        now_unix_ms: u64,
    ) -> usize {
        let keys = self
            .uploads
            .keys()
            .chain(self.downloads.keys())
            .cloned()
            .collect::<Vec<_>>();
        for key in &keys {
            self.cancel_session(
                key,
                FileTransferInterruptionKind::AuthorizationRevoked,
                reason_code,
                now_unix_ms,
            );
        }
        keys.len()
    }

    /// Cancel and remove a session after a frame boundary fails directory,
    /// membership, capability or epoch authorization. Cancellation is best
    /// effort because dropping the runtime transfer also releases admission and
    /// owns temporary-upload cleanup.
    pub(crate) fn cancel_for_authorization_loss(
        &mut self,
        transfer_id: &TransferId,
        operation_id: &OperationId,
        reason_code: &str,
        now_unix_ms: u64,
    ) {
        let key = NetworkSessionKey::new(transfer_id, operation_id);
        self.cancel_session(
            &key,
            FileTransferInterruptionKind::AuthorizationRevoked,
            reason_code,
            now_unix_ms,
        );
    }

    fn ensure_session_authorized(
        &mut self,
        key: &NetworkSessionKey,
        actor: &NodeId,
        member_access_epoch: u64,
        now_unix_ms: u64,
    ) -> Result<(), FileNetworkResponse> {
        let binding = self
            .uploads
            .get(key)
            .map(|session| session.transfer.session())
            .or_else(|| {
                self.downloads
                    .get(key)
                    .map(|session| session.transfer.session())
            })
            .ok_or_else(|| network_error("file_transfer_session_unavailable", None))?;
        let session_actor = &binding.binding.actor;
        let session_epoch = binding.binding.access_epoch;
        let expires_at_unix_ms = binding.binding.expires_at_unix_ms;
        let failure = if session_actor != actor {
            Some((
                "file_transfer_peer_mismatch",
                FileTransferInterruptionKind::AuthorizationRevoked,
            ))
        } else if member_access_epoch == 0 || member_access_epoch != session_epoch {
            Some((
                "file_transfer_access_revoked",
                FileTransferInterruptionKind::AuthorizationRevoked,
            ))
        } else if now_unix_ms >= expires_at_unix_ms {
            Some((
                "file_transfer_expired",
                FileTransferInterruptionKind::Interrupted,
            ))
        } else {
            None
        };
        let Some((code, kind)) = failure else {
            return Ok(());
        };
        self.cancel_session(key, kind, code, now_unix_ms);
        Err(network_error(code, None))
    }

    fn cancel_session(
        &mut self,
        key: &NetworkSessionKey,
        kind: FileTransferInterruptionKind,
        reason_code: &str,
        now_unix_ms: u64,
    ) {
        if let Some(session) = self.uploads.remove(key) {
            let network_id = session.network_id;
            let binding = session.transfer.session().binding.clone();
            let cleanup_succeeded = if session.transfer.session().state.is_terminal() {
                true
            } else {
                session.cancel.send_replace(true);
                session.transfer.cancel(now_unix_ms).is_ok()
            };
            self.record_interruption(
                network_id,
                &binding,
                kind,
                reason_code,
                cleanup_succeeded,
                now_unix_ms,
            );
        }
        if let Some(session) = self.downloads.remove(key) {
            let network_id = session.network_id;
            let binding = session.transfer.session().binding.clone();
            let cleanup_succeeded = if session.transfer.session().state.is_terminal() {
                true
            } else {
                session.cancel.send_replace(true);
                session.transfer.cancel(now_unix_ms).is_ok()
            };
            self.record_interruption(
                network_id,
                &binding,
                kind,
                reason_code,
                cleanup_succeeded,
                now_unix_ms,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_upload(
        &mut self,
        actor: &NodeId,
        context: &AccessContext,
        network_enabled: bool,
        access_epoch: u64,
        share_id: FileShareId,
        transfer_id: TransferId,
        operation_id: OperationId,
        path: SharedPath,
        manifest: TransferManifest,
        now_unix_ms: u64,
    ) -> FileNetworkResponse {
        if &context.actor != actor || access_epoch == 0 {
            return network_error("file_transfer_peer_mismatch", None);
        }
        if validate_network_manifest(&manifest).is_err() {
            return network_error("file_transfer_invalid_manifest", None);
        }
        if self.session_count() >= MAX_ACTIVE_FILE_NETWORK_SESSIONS {
            return network_error("file_network_session_limit", None);
        }
        let key = NetworkSessionKey::new(&transfer_id, &operation_id);
        if self.uploads.contains_key(&key) || self.downloads.contains_key(&key) {
            return network_error("file_transfer_operation_active", None);
        }
        let expires_at_unix_ms = now_unix_ms.saturating_add(FILE_NETWORK_TRANSFER_TTL_MS);
        let session = match self.runtime.prepare_upload_session(
            context,
            access_epoch,
            network_enabled,
            &share_id,
            transfer_id,
            operation_id,
            path,
            manifest,
            expires_at_unix_ms,
            now_unix_ms,
        ) {
            Ok(session) => session,
            Err(error) => return runtime_error(&error),
        };
        let (cancel, cancellation) = watch::channel(false);
        let cancellation =
            TransferOperationCancellation::new(session.binding.operation_id.clone(), cancellation);
        let transfer = match self.runtime.begin_upload_cancellable(
            session,
            context,
            network_enabled,
            UploadAdmission::default(),
            cancellation,
            now_unix_ms,
        ) {
            Ok(transfer) => transfer,
            Err(error) => return runtime_error(&error),
        };
        let opened = FileNetworkResponse::Opened {
            session: Box::new(transfer.session().clone()),
        };
        self.uploads.insert(
            key,
            ActiveUploadSession {
                network_id: context.network_id.clone(),
                cancel,
                transfer,
                assembly: None,
                resume_generation: 0,
            },
        );
        opened
    }

    #[allow(clippy::too_many_arguments)]
    fn open_download(
        &mut self,
        actor: &NodeId,
        context: &AccessContext,
        network_enabled: bool,
        access_epoch: u64,
        share_id: FileShareId,
        transfer_id: TransferId,
        operation_id: OperationId,
        path: SharedPath,
        now_unix_ms: u64,
        peer_ip: Ipv6Addr,
    ) -> FileNetworkResponse {
        if &context.actor != actor || access_epoch == 0 {
            return network_error("file_transfer_peer_mismatch", None);
        }
        if self.session_count() >= MAX_ACTIVE_FILE_NETWORK_SESSIONS {
            return network_error("file_network_session_limit", None);
        }
        let key = NetworkSessionKey::new(&transfer_id, &operation_id);
        if self.uploads.contains_key(&key) || self.downloads.contains_key(&key) {
            return network_error("file_transfer_operation_active", None);
        }
        let expires_at_unix_ms = now_unix_ms.saturating_add(FILE_NETWORK_TRANSFER_TTL_MS);
        let session = match self.runtime.prepare_download_session(
            context,
            access_epoch,
            network_enabled,
            &share_id,
            transfer_id.clone(),
            operation_id.clone(),
            path,
            MAX_FILE_NETWORK_TRANSFER_CHUNK_BYTES as u64,
            expires_at_unix_ms,
            now_unix_ms,
        ) {
            Ok(session) => session,
            Err(error) => return runtime_error(&error),
        };
        if validate_network_manifest(&session.manifest).is_err() {
            return network_error("file_transfer_invalid_manifest", None);
        }
        let (cancel, cancellation) = watch::channel(false);
        let cancellation =
            TransferOperationCancellation::new(session.binding.operation_id.clone(), cancellation);
        let transfer = match self.runtime.begin_download_cancellable(
            session,
            context,
            network_enabled,
            cancellation,
            now_unix_ms,
        ) {
            Ok(transfer) => transfer,
            Err(error) => return runtime_error(&error),
        };
        let opened = FileNetworkResponse::Opened {
            session: Box::new(transfer.session().clone()),
        };
        self.downloads.insert(
            key,
            ActiveDownloadSession {
                network_id: context.network_id.clone(),
                peer_ip,
                transfer_id,
                operation_id,
                cancel,
                transfer,
                pending_chunk: None,
                resume_offset_in_chunk: None,
                resume_generation: 0,
                exhausted: false,
                retry_at_unix_ms: None,
            },
        );
        self.download_notify.notify_one();
        opened
    }

    /// Produce at most one bounded download fragment. Authorization is checked
    /// again at this boundary because directory/capability changes can arrive
    /// while the source file remains open.
    pub(crate) fn next_download_frame(
        &mut self,
        actor: &NodeId,
        member_access_epoch: u64,
        transfer_id: &TransferId,
        operation_id: &OperationId,
        now_unix_ms: u64,
    ) -> Result<Option<FileNetworkFrame>, FileNetworkResponse> {
        let key = NetworkSessionKey::new(transfer_id, operation_id);
        self.ensure_session_authorized(&key, actor, member_access_epoch, now_unix_ms)?;
        let session = self
            .downloads
            .get_mut(&key)
            .ok_or_else(|| network_error("file_transfer_direction_mismatch", None))?;
        if session.exhausted {
            return Ok(None);
        }
        // The runtime only calls this method when the retry is due. Clearing
        // before attempting file I/O makes a repeated rate-limit response
        // schedule a fresh deadline rather than causing a busy retry loop.
        session.retry_at_unix_ms = None;

        let authorization_error = self
            .downloads
            .get_mut(&key)
            .expect("download session checked above")
            .transfer
            .ensure_authorized(now_unix_ms)
            .err();
        if let Some(error) = authorization_error {
            let kind = interruption_kind_for_adapter_error(&error);
            let code = error.code();
            let response = adapter_error(&error);
            self.cancel_session(&key, kind, code, now_unix_ms);
            return Err(response);
        }

        let pending_chunk_missing = self
            .downloads
            .get(&key)
            .expect("download session checked above")
            .pending_chunk
            .is_none();
        if pending_chunk_missing {
            let next = self
                .downloads
                .get_mut(&key)
                .expect("download session checked above")
                .transfer
                .read_next(now_unix_ms);
            let next = match next {
                Ok(next) => next,
                Err(error) => {
                    let kind = interruption_kind_for_adapter_error(&error);
                    let code = error.code();
                    let response = adapter_error(&error);
                    let terminal = self
                        .downloads
                        .get(&key)
                        .is_some_and(|session| session.transfer.session().state.is_terminal());
                    if terminal {
                        self.cancel_session(&key, kind, code, now_unix_ms);
                    }
                    return Err(response);
                }
            };
            let Some(data) = next else {
                self.downloads
                    .get_mut(&key)
                    .expect("download session checked above")
                    .exhausted = true;
                return Ok(None);
            };
            let chunk_index = self
                .downloads
                .get(&key)
                .expect("download session checked above")
                .transfer
                .session()
                .received_chunk_count()
                .saturating_sub(1);
            let Some(chunk_index) = u32::try_from(chunk_index).ok() else {
                self.cancel_session(
                    &key,
                    FileTransferInterruptionKind::Interrupted,
                    "file_transfer_chunk_out_of_range",
                    now_unix_ms,
                );
                return Err(network_error("file_transfer_chunk_out_of_range", None));
            };
            let Some(expected_length) = self
                .downloads
                .get(&key)
                .expect("download session checked above")
                .transfer
                .session()
                .manifest
                .chunks
                .get(chunk_index as usize)
                .map(|chunk| chunk.length)
            else {
                self.cancel_session(
                    &key,
                    FileTransferInterruptionKind::Interrupted,
                    "file_transfer_chunk_out_of_range",
                    now_unix_ms,
                );
                return Err(network_error("file_transfer_chunk_out_of_range", None));
            };
            if u64::try_from(data.len()).ok() != Some(expected_length) {
                self.cancel_session(
                    &key,
                    FileTransferInterruptionKind::Interrupted,
                    "file_transfer_chunk_corrupt",
                    now_unix_ms,
                );
                return Err(network_error("file_transfer_chunk_corrupt", None));
            }
            let sent_bytes = self
                .downloads
                .get_mut(&key)
                .expect("download session checked above")
                .resume_offset_in_chunk
                .take()
                .unwrap_or(0);
            self.downloads
                .get_mut(&key)
                .expect("download session checked above")
                .pending_chunk = Some(PendingDownloadChunk {
                chunk_index,
                data,
                sent_bytes,
            });
        }

        let session = self
            .downloads
            .get_mut(&key)
            .expect("download session checked above");
        let Some(pending) = session.pending_chunk.as_mut() else {
            self.cancel_session(
                &key,
                FileTransferInterruptionKind::Interrupted,
                "file_transfer_session_unavailable",
                now_unix_ms,
            );
            return Err(network_error("file_transfer_session_unavailable", None));
        };
        let start = pending.sent_bytes;
        let end = start
            .saturating_add(MAX_FILE_NETWORK_FRAGMENT_BYTES)
            .min(pending.data.len());
        let offset = session
            .transfer
            .session()
            .manifest
            .chunks
            .get(pending.chunk_index as usize)
            .map(|chunk| chunk.offset)
            .unwrap_or_default()
            .saturating_add(start as u64);
        let data = pending.data[start..end].to_vec();
        pending.sent_bytes = end;
        let chunk_index = pending.chunk_index;
        let complete = pending.sent_bytes == pending.data.len();
        let request_id = download_fragment_request_id(&session.operation_id, chunk_index, offset);
        if complete {
            session.pending_chunk = None;
        }
        let frame = FileNetworkFrame::chunk(
            request_id,
            transfer_id.clone(),
            operation_id.clone(),
            session.resume_generation,
            chunk_index,
            offset,
            data,
        );
        match frame {
            Ok(frame) => Ok(Some(frame)),
            Err(_) => {
                self.cancel_session(
                    &key,
                    FileTransferInterruptionKind::Interrupted,
                    "file_transfer_chunk_out_of_range",
                    now_unix_ms,
                );
                Err(network_error("file_transfer_chunk_out_of_range", None))
            }
        }
    }

    fn resume(
        &mut self,
        actor: &NodeId,
        member_access_epoch: u64,
        context: &AccessContext,
        network_enabled: bool,
        request: ResumeRequest,
        now_unix_ms: u64,
    ) -> FileNetworkResponse {
        match request.direction {
            TransferDirection::Upload => self.resume_upload(
                actor,
                member_access_epoch,
                context,
                network_enabled,
                request,
                now_unix_ms,
            ),
            TransferDirection::Download => self.resume_download(
                actor,
                member_access_epoch,
                context,
                network_enabled,
                request,
                now_unix_ms,
            ),
        }
    }

    fn resume_upload(
        &mut self,
        actor: &NodeId,
        member_access_epoch: u64,
        context: &AccessContext,
        network_enabled: bool,
        request: ResumeRequest,
        now_unix_ms: u64,
    ) -> FileNetworkResponse {
        let key = NetworkSessionKey::new(&request.transfer_id, &request.operation_id);
        if let Err(response) =
            self.ensure_session_authorized(&key, actor, member_access_epoch, now_unix_ms)
        {
            return response;
        }
        let Some(session) = self.uploads.get_mut(&key) else {
            return network_error("file_transfer_session_unavailable", None);
        };
        if request.actor != *actor {
            session.cancel.send_replace(true);
            self.uploads.remove(&key);
            return network_error("file_transfer_peer_mismatch", None);
        }
        if session.resume_generation.checked_add(1) != Some(request.resume_generation) {
            return network_error("file_transfer_resume_generation_mismatch", None);
        }
        session.cancel.send_replace(false);
        session.assembly = None;
        match session.transfer.resume_with_request(
            &request,
            member_access_epoch,
            context,
            network_enabled,
            now_unix_ms,
        ) {
            Ok(()) => {
                session.resume_generation = request.resume_generation;
                FileNetworkResponse::Opened {
                    session: Box::new(session.transfer.session().clone()),
                }
            }
            Err(error) => {
                let response = adapter_error(&error);
                if session.transfer.session().state.is_terminal() {
                    self.uploads.remove(&key);
                }
                response
            }
        }
    }

    fn resume_download(
        &mut self,
        actor: &NodeId,
        member_access_epoch: u64,
        context: &AccessContext,
        network_enabled: bool,
        request: ResumeRequest,
        now_unix_ms: u64,
    ) -> FileNetworkResponse {
        let key = NetworkSessionKey::new(&request.transfer_id, &request.operation_id);
        if let Err(response) =
            self.ensure_session_authorized(&key, actor, member_access_epoch, now_unix_ms)
        {
            return response;
        }
        let Some(session) = self.downloads.get_mut(&key) else {
            return network_error("file_transfer_direction_mismatch", None);
        };
        if request.actor != *actor {
            session.cancel.send_replace(true);
            self.downloads.remove(&key);
            return network_error("file_transfer_peer_mismatch", None);
        }
        if session.resume_generation.checked_add(1) != Some(request.resume_generation) {
            return network_error("file_transfer_resume_generation_mismatch", None);
        }
        session.cancel.send_replace(false);
        session.pending_chunk = None;
        session.resume_offset_in_chunk = None;
        session.exhausted = false;
        session.retry_at_unix_ms = None;
        match session.transfer.resume_with_request(
            &request,
            member_access_epoch,
            context,
            network_enabled,
            now_unix_ms,
        ) {
            Ok(()) => {
                session.resume_generation = request.resume_generation;
                session.resume_offset_in_chunk = session
                    .transfer
                    .session()
                    .manifest
                    .chunks
                    .get(request.resume_chunk_index as usize)
                    .and_then(|chunk| request.resume_offset.checked_sub(chunk.offset))
                    .and_then(|offset| usize::try_from(offset).ok());
                self.download_notify.notify_one();
                FileNetworkResponse::Opened {
                    session: Box::new(session.transfer.session().clone()),
                }
            }
            Err(error) => {
                let response = adapter_error(&error);
                if session.transfer.session().state.is_terminal() {
                    self.downloads.remove(&key);
                }
                response
            }
        }
    }

    fn pause(
        &mut self,
        actor: &NodeId,
        member_access_epoch: u64,
        transfer_id: &TransferId,
        operation_id: &OperationId,
        now_unix_ms: u64,
    ) -> FileNetworkResponse {
        let key = NetworkSessionKey::new(transfer_id, operation_id);
        if let Err(response) =
            self.ensure_session_authorized(&key, actor, member_access_epoch, now_unix_ms)
        {
            return response;
        }
        if let Some(session) = self.uploads.get_mut(&key) {
            session.assembly = None;
            return match session.transfer.pause(now_unix_ms) {
                Ok(()) => progress_response(session.transfer.progress()),
                Err(error) => adapter_error(&error),
            };
        }
        let Some(session) = self.downloads.get_mut(&key) else {
            return network_error("file_transfer_session_unavailable", None);
        };
        // `read_next` advances the adapter to the next transfer chunk before
        // the network pump emits fragments. Keep any partially sent chunk so a
        // paused/resumed download continues at the exact next fragment.
        session.retry_at_unix_ms = None;
        match session.transfer.pause(now_unix_ms) {
            Ok(()) => progress_response(session.transfer.progress()),
            Err(error) => adapter_error(&error),
        }
    }

    fn cancel(
        &mut self,
        actor: &NodeId,
        member_access_epoch: u64,
        transfer_id: &TransferId,
        operation_id: &OperationId,
        now_unix_ms: u64,
    ) -> FileNetworkResponse {
        let key = NetworkSessionKey::new(transfer_id, operation_id);
        if let Err(response) =
            self.ensure_session_authorized(&key, actor, member_access_epoch, now_unix_ms)
        {
            return response;
        }
        if let Some(session) = self.uploads.remove(&key) {
            let network_id = session.network_id;
            let binding = session.transfer.session().binding.clone();
            let mut progress = session.transfer.progress();
            session.cancel.send_replace(true);
            let cleanup = session.transfer.cancel(now_unix_ms);
            let cleanup_succeeded = cleanup.is_ok() || progress.state.is_terminal();
            self.record_interruption(
                network_id,
                &binding,
                FileTransferInterruptionKind::Cancelled,
                "file_transfer_cancelled",
                cleanup_succeeded,
                now_unix_ms,
            );
            return match cleanup {
                Ok(()) => {
                    progress.state = TransferState::Cancelled;
                    progress_response(progress)
                }
                Err(error) => adapter_error(&error),
            };
        }
        let Some(session) = self.downloads.remove(&key) else {
            return network_error("file_transfer_session_unavailable", None);
        };
        let network_id = session.network_id;
        let binding = session.transfer.session().binding.clone();
        let mut progress = session.transfer.progress();
        session.cancel.send_replace(true);
        let cleanup = session.transfer.cancel(now_unix_ms);
        let cleanup_succeeded = cleanup.is_ok() || progress.state.is_terminal();
        self.record_interruption(
            network_id,
            &binding,
            FileTransferInterruptionKind::Cancelled,
            "file_transfer_cancelled",
            cleanup_succeeded,
            now_unix_ms,
        );
        match cleanup {
            Ok(()) => {
                progress.state = TransferState::Cancelled;
                progress_response(progress)
            }
            Err(error) => adapter_error(&error),
        }
    }

    fn finish(
        &mut self,
        actor: &NodeId,
        member_access_epoch: u64,
        transfer_id: &TransferId,
        operation_id: &OperationId,
        now_unix_ms: u64,
    ) -> FileNetworkResponse {
        let key = NetworkSessionKey::new(transfer_id, operation_id);
        if let Err(response) =
            self.ensure_session_authorized(&key, actor, member_access_epoch, now_unix_ms)
        {
            return response;
        }
        if let Some(session) = self.uploads.get_mut(&key) {
            if session.assembly.is_some() {
                return network_error("file_transfer_incomplete", None);
            }
            let finished = session.transfer.finish(now_unix_ms);
            return match finished {
                Ok(progress) => {
                    self.uploads.remove(&key);
                    FileNetworkResponse::Completed {
                        progress: progress.into(),
                    }
                }
                Err(error) => {
                    let kind = interruption_kind_for_adapter_error(&error);
                    let code = error.code();
                    let response = adapter_error(&error);
                    let terminal = self
                        .uploads
                        .get(&key)
                        .is_some_and(|session| session.transfer.session().state.is_terminal());
                    if terminal {
                        self.cancel_session(&key, kind, code, now_unix_ms);
                    }
                    response
                }
            };
        }
        let Some(session) = self.downloads.get_mut(&key) else {
            return network_error("file_transfer_session_unavailable", None);
        };
        let finished = session.transfer.finish(now_unix_ms);
        match finished {
            Ok(progress) => {
                self.downloads.remove(&key);
                FileNetworkResponse::Completed {
                    progress: progress.into(),
                }
            }
            Err(error) => {
                let kind = interruption_kind_for_adapter_error(&error);
                let code = error.code();
                let response = adapter_error(&error);
                let terminal = self
                    .downloads
                    .get(&key)
                    .is_some_and(|session| session.transfer.session().state.is_terminal());
                if terminal {
                    self.cancel_session(&key, kind, code, now_unix_ms);
                }
                response
            }
        }
    }
}

pub(crate) fn download_fragment_request_id(
    operation_id: &OperationId,
    chunk_index: u32,
    offset: u64,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fuckipv6-file-download-fragment-v1");
    hasher.update(operation_id.as_str().as_bytes());
    hasher.update(&chunk_index.to_be_bytes());
    hasher.update(&offset.to_be_bytes());
    let digest = hasher.finalize();
    let mut request_id = [0_u8; 16];
    request_id.copy_from_slice(&digest.as_bytes()[..16]);
    request_id
}

fn progress_response(progress: TransferProgress) -> FileNetworkResponse {
    FileNetworkResponse::Progress {
        progress: progress.into(),
    }
}

fn runtime_error(error: &FileRuntimeError) -> FileNetworkResponse {
    let retry_after_ms = match error {
        FileRuntimeError::Transfer(error) => adapter_retry_after_ms(error),
        _ => None,
    };
    network_error(error.code(), retry_after_ms)
}

fn adapter_error(error: &super::FileTransferAdapterError) -> FileNetworkResponse {
    network_error(error.code(), adapter_retry_after_ms(error))
}

fn adapter_retry_after_ms(error: &super::FileTransferAdapterError) -> Option<u64> {
    match error {
        super::FileTransferAdapterError::RateLimited { retry_after_ms } => Some(*retry_after_ms),
        _ => None,
    }
}

fn network_error(code: &str, retry_after_ms: Option<u64>) -> FileNetworkResponse {
    FileNetworkResponse::Error {
        code: code.to_owned(),
        retry_after_ms,
    }
}

pub(crate) fn is_file_network_frame(payload: &[u8]) -> bool {
    payload.starts_with(FRAME_MAGIC)
}

pub(crate) fn encode_file_network_frame(
    frame: &FileNetworkFrame,
) -> Result<Vec<u8>, FileNetworkError> {
    let body = encode(frame).map_err(|_| FileNetworkError::EncodeFailed)?;
    let total = FRAME_MAGIC
        .len()
        .checked_add(1)
        .and_then(|size| size.checked_add(body.len()))
        .ok_or(FileNetworkError::FrameTooLarge)?;
    if total > MAX_FILE_NETWORK_FRAME_LEN {
        return Err(FileNetworkError::FrameTooLarge);
    }
    let mut encoded = Vec::with_capacity(total);
    encoded.extend_from_slice(FRAME_MAGIC);
    encoded.push(FRAME_VERSION);
    encoded.extend_from_slice(&body);
    Ok(encoded)
}

pub(crate) fn decode_file_network_frame(
    payload: &[u8],
) -> Result<FileNetworkFrame, FileNetworkError> {
    if payload.len() > MAX_FILE_NETWORK_FRAME_LEN {
        return Err(FileNetworkError::FrameTooLarge);
    }
    let payload = payload
        .strip_prefix(FRAME_MAGIC)
        .ok_or(FileNetworkError::UnknownPrefix)?;
    let Some((&version, body)) = payload.split_first() else {
        return Err(FileNetworkError::Malformed);
    };
    if version != FRAME_VERSION {
        return Err(FileNetworkError::UnsupportedVersion);
    }
    if body.is_empty() {
        return Err(FileNetworkError::Malformed);
    }
    let frame: FileNetworkFrame = decode(body).map_err(|_| FileNetworkError::Malformed)?;
    validate_frame(&frame)?;
    Ok(frame)
}

pub(crate) fn validate_network_manifest(
    manifest: &TransferManifest,
) -> Result<(), FileNetworkError> {
    manifest
        .validate()
        .map_err(|_| FileNetworkError::InvalidManifest)?;
    if manifest.chunk_size > MAX_FILE_NETWORK_TRANSFER_CHUNK_BYTES as u64
        || manifest.total_bytes > MAX_FILE_NETWORK_TRANSFER_BYTES
        || manifest.chunks.len() > MAX_FILE_NETWORK_MANIFEST_CHUNKS
    {
        return Err(FileNetworkError::InvalidManifest);
    }
    Ok(())
}

pub(crate) fn validate_fragment(offset: u64, data: &[u8]) -> Result<(), FileNetworkError> {
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or(FileNetworkError::InvalidFragment)?;
    if data.is_empty()
        || data.len() > MAX_FILE_NETWORK_FRAGMENT_BYTES
        || end > MAX_FILE_NETWORK_TRANSFER_BYTES
    {
        return Err(FileNetworkError::InvalidFragment);
    }
    Ok(())
}

fn validate_frame(frame: &FileNetworkFrame) -> Result<(), FileNetworkError> {
    match frame {
        FileNetworkFrame::Request { request, .. } => match request {
            FileNetworkRequest::OpenUpload { manifest, .. } => {
                validate_network_manifest(manifest)?;
            }
            FileNetworkRequest::ListDirectory { limit, cursor, .. } => {
                validate_directory_request(*limit, cursor.as_deref())?;
            }
            _ => {}
        },
        FileNetworkFrame::Response { response, .. } => {
            validate_network_response(response)?;
        }
        FileNetworkFrame::Chunk { offset, data, .. } => validate_fragment(*offset, data)?,
    }
    Ok(())
}

fn validate_network_response(response: &FileNetworkResponse) -> Result<(), FileNetworkError> {
    match response {
        FileNetworkResponse::Opened { session } => validate_network_manifest(&session.manifest),
        FileNetworkResponse::Error {
            code,
            retry_after_ms,
        } => {
            if !valid_error_code(code) || retry_after_ms.is_some_and(|delay| delay > 86_400_000) {
                return Err(FileNetworkError::InvalidErrorCode);
            }
            Ok(())
        }
        FileNetworkResponse::DirectoryEntries {
            entries,
            next_cursor,
            truncated,
        } => {
            if entries.len() > MAX_DIRECTORY_LIST_LIMIT as usize
                || next_cursor
                    .as_deref()
                    .is_some_and(|cursor| !valid_directory_cursor(cursor))
                || (*truncated != next_cursor.is_some())
                || entries
                    .iter()
                    .any(|entry| entry.is_directory && entry.size != 0)
            {
                return Err(FileNetworkError::InvalidListing);
            }
            Ok(())
        }
        FileNetworkResponse::Progress { .. }
        | FileNetworkResponse::ChunkAccepted { .. }
        | FileNetworkResponse::Completed { .. }
        | FileNetworkResponse::Metadata { .. }
        | FileNetworkResponse::Version { .. }
        | FileNetworkResponse::MutationCompleted => Ok(()),
    }
}

fn valid_directory_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= MAX_FILE_NETWORK_DIRECTORY_CURSOR_LEN
        && cursor.bytes().all(|byte| byte.is_ascii_digit())
}

fn validate_directory_request(limit: u32, cursor: Option<&str>) -> Result<(), FileNetworkError> {
    if limit == 0
        || limit > MAX_DIRECTORY_LIST_LIMIT
        || cursor.is_some_and(|cursor| !valid_directory_cursor(cursor))
    {
        return Err(FileNetworkError::InvalidListing);
    }
    Ok(())
}

fn valid_error_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= MAX_FILE_NETWORK_ERROR_CODE_LEN
        && code.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}
