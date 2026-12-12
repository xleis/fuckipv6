//! In-process upload and download adapters for the shared File transfer state
//! machine. Network protocols own framing and operation lifecycle; this module
//! owns authorization checkpoints, bounded chunk I/O, staging, and publication.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use fuckipv6_common::domain::{
    AccessContext, ConcurrentNamePolicy, ContentHash, FileAccessDenial, FileAccessDenialCode,
    FileAccessRequest, FileAction, FileChunk, FileDeleteError, FileDeleteRequest, FileId,
    FileQuotaError, FileShareId, FileTransferError, FileVersion, OperationId, ResumeRequest,
    SharedPath, TransferBinding, TransferDirection, TransferId, TransferManifest, TransferSession,
    TransferState,
};
use tokio::sync::watch;

use super::capability::{
    FileCapabilityError, FileCapabilityLease, FileCapabilityPermit, FileShareCapability,
};
use super::error::FileShareError;
use super::quota::{self, QuotaScanLimits};
use super::rate_limit::TransferRateLimiter;
use super::root::{LocalDirectoryListing, LocalFileMetadata, LocalShareRoot};
use super::temp::TemporaryUpload;

/// Authenticated server-side accounting supplied at upload admission. These
/// values must not come from the requesting peer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UploadAdmission {
    pub member_bytes: u64,
    pub concurrent_transfers: u32,
    pub member_concurrent_transfers: u32,
    pub directory_concurrent_transfers: u32,
    pub scan_limits: QuotaScanLimits,
}

/// Network-safe transfer progress. It intentionally contains no local paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    pub state: TransferState,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub received_chunks: u32,
    pub total_chunks: u32,
}

/// Cancellation capability issued by the authenticated operation runtime. The
/// transfer id, operation id and actor binding still come from
/// [`TransferSession::binding`]; this token only narrows cancellation to that
/// exact operation.
#[derive(Debug)]
pub struct TransferOperationCancellation {
    operation_id: OperationId,
    cancel: watch::Receiver<bool>,
}

impl TransferOperationCancellation {
    pub fn new(operation_id: OperationId, cancel: watch::Receiver<bool>) -> Self {
        Self {
            operation_id,
            cancel,
        }
    }

    pub fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }

    pub fn is_cancelled(&self) -> bool {
        *self.cancel.borrow()
    }
}

/// Stable adapter failures. Callers should project `code()` instead of sending
/// the source error or local filesystem text to peers and UI clients.
#[derive(Debug, thiserror::Error)]
pub enum FileTransferAdapterError {
    #[error(transparent)]
    Transfer(#[from] FileTransferError),
    #[error(transparent)]
    Capability(#[from] FileCapabilityError),
    #[error(transparent)]
    Filesystem(#[from] FileShareError),
    #[error("File quota was exceeded: {0:?}")]
    Quota(FileQuotaError),
    #[error("transfer direction does not match the requested operation")]
    WrongDirection,
    #[error("chunks must be supplied in manifest order")]
    ChunkOutOfOrder,
    #[error("the configured concurrent-name policy is not implemented for uploads")]
    ConcurrentNamePolicyUnsupported,
    #[error("version-checked replacement uploads are not implemented")]
    ReplacementUnsupported,
    #[error("the File transfer operation was cancelled")]
    Cancelled,
    #[error("the requested File share is not the enabled share")]
    ShareMismatch,
    #[error("the File bandwidth quota requires a retry after {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },
    #[error("File delete policy rejected the operation: {0:?}")]
    DeletePolicy(FileDeleteError),
}

impl From<FileQuotaError> for FileTransferAdapterError {
    fn from(error: FileQuotaError) -> Self {
        Self::Quota(error)
    }
}

impl FileTransferAdapterError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Transfer(error) => error.code(),
            Self::Capability(error) => capability_error_code(error),
            Self::Filesystem(error) => error.code_str(),
            Self::Quota(error) => error.code(),
            Self::WrongDirection => "file_transfer_wrong_direction",
            Self::ChunkOutOfOrder => "file_transfer_chunk_out_of_order",
            Self::ConcurrentNamePolicyUnsupported => {
                "file_transfer_concurrent_name_policy_unsupported"
            }
            Self::ReplacementUnsupported => "file_transfer_replacement_unsupported",
            Self::Cancelled => "file_transfer_cancelled",
            Self::ShareMismatch => "file_transfer_share_mismatch",
            Self::RateLimited { .. } => "file_transfer_rate_limited",
            Self::DeletePolicy(error) => error.code(),
        }
    }
}

/// Starts local transfer adapters against one File capability.
#[derive(Debug, Clone)]
pub struct FileTransferAdapter {
    capability: FileShareCapability,
    bandwidth: Arc<TransferRateLimiter>,
}

impl FileTransferAdapter {
    pub fn new(capability: FileShareCapability) -> Self {
        Self {
            capability,
            bandwidth: Arc::new(TransferRateLimiter::new()),
        }
    }

    /// Return metadata only after authorizing the exact path against the
    /// current share ACL and checking the capability epoch again after the
    /// filesystem lookup.
    pub fn read_metadata(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        path: SharedPath,
    ) -> Result<LocalFileMetadata, FileTransferAdapterError> {
        let lease = self.capability.authorize(
            &FileAccessRequest {
                path: path.clone(),
                action: FileAction::ReadMetadata,
            },
            context,
            network_enabled,
        )?;
        if &lease.share().id != share_id {
            return Err(FileTransferAdapterError::ShareMismatch);
        }
        lease.permit().ensure_current()?;
        let metadata = lease.root().read_metadata(&path)?;
        lease.permit().ensure_current()?;
        Ok(metadata)
    }

    pub fn read_version(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        path: SharedPath,
    ) -> Result<FileVersion, FileTransferAdapterError> {
        let lease = self.capability.authorize(
            &FileAccessRequest {
                path: path.clone(),
                action: FileAction::Delete,
            },
            context,
            network_enabled,
        )?;
        if &lease.share().id != share_id {
            return Err(FileTransferAdapterError::ShareMismatch);
        }
        lease.permit().ensure_current()?;
        let version = lease.root().object_version(&path)?;
        lease.permit().ensure_current()?;
        Ok(version)
    }

    pub fn create_directory(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        path: SharedPath,
    ) -> Result<(), FileTransferAdapterError> {
        let lease = self.capability.authorize(
            &FileAccessRequest {
                path: path.clone(),
                action: FileAction::CreateDirectory,
            },
            context,
            network_enabled,
        )?;
        if &lease.share().id != share_id {
            return Err(FileTransferAdapterError::ShareMismatch);
        }
        lease.permit().ensure_current()?;
        lease.root().create_directory(&path)?;
        lease.permit().ensure_current()?;
        Ok(())
    }

    pub fn rename_new(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        source: SharedPath,
        destination: SharedPath,
    ) -> Result<(), FileTransferAdapterError> {
        let request = |path: SharedPath| FileAccessRequest {
            path,
            action: FileAction::Rename,
        };
        let source_lease =
            self.capability
                .authorize(&request(source.clone()), context, network_enabled)?;
        let destination_lease =
            self.capability
                .authorize(&request(destination.clone()), context, network_enabled)?;
        if &source_lease.share().id != share_id || &destination_lease.share().id != share_id {
            return Err(FileTransferAdapterError::ShareMismatch);
        }
        source_lease.permit().ensure_current()?;
        destination_lease.permit().ensure_current()?;
        source_lease.root().rename_new(&source, &destination)?;
        source_lease.permit().ensure_current()?;
        destination_lease.permit().ensure_current()?;
        Ok(())
    }

    pub fn delete_versioned(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        path: SharedPath,
        is_directory: bool,
        expected_version: FileVersion,
    ) -> Result<(), FileTransferAdapterError> {
        let lease = self.capability.authorize(
            &FileAccessRequest {
                path: path.clone(),
                action: FileAction::Delete,
            },
            context,
            network_enabled,
        )?;
        if &lease.share().id != share_id {
            return Err(FileTransferAdapterError::ShareMismatch);
        }
        let current_version = lease.root().object_version(&path)?;
        lease
            .share()
            .validate_delete(
                &FileDeleteRequest {
                    path: path.clone(),
                    expected_version: Some(expected_version.clone()),
                    is_directory,
                    recursive: false,
                },
                Some(&current_version),
            )
            .map_err(FileTransferAdapterError::DeletePolicy)?;
        lease.permit().ensure_current()?;
        lease
            .root()
            .delete_versioned(&path, is_directory, &expected_version)?;
        lease.permit().ensure_current()?;
        Ok(())
    }

    /// Enumerate one shared directory under the parent's `List` permission.
    /// Every child is independently authorized before its name or metadata is
    /// included in the response; denied children are indistinguishable from
    /// entries that do not exist. A capability revocation during enumeration
    /// discards the complete page rather than returning stale content.
    pub fn list_directory(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        path: SharedPath,
        limit: u32,
        cursor: Option<&str>,
    ) -> Result<LocalDirectoryListing, FileTransferAdapterError> {
        let lease = self.capability.authorize(
            &FileAccessRequest {
                path: path.clone(),
                action: FileAction::List,
            },
            context,
            network_enabled,
        )?;
        if &lease.share().id != share_id {
            return Err(FileTransferAdapterError::ShareMismatch);
        }
        lease.permit().ensure_current()?;
        let listing = lease.root().list_directory(&path, limit, cursor)?;
        let mut entries = Vec::with_capacity(listing.entries.len());
        for entry in listing.entries {
            let decision = lease.share().authorize(
                &FileAccessRequest {
                    path: entry.path.clone(),
                    action: FileAction::List,
                },
                context,
                network_enabled,
            );
            match decision {
                Ok(()) => entries.push(entry),
                Err(denial)
                    if matches!(
                        denial.code,
                        FileAccessDenialCode::AclDenied | FileAccessDenialCode::AclNoAllow
                    ) => {}
                Err(denial) => {
                    return Err(FileCapabilityError::AccessDenied(denial).into());
                }
            }
        }
        lease.permit().ensure_current()?;
        Ok(LocalDirectoryListing {
            entries,
            next_cursor: listing.next_cursor,
            truncated: listing.truncated,
        })
    }

    /// Build the server-authoritative download manifest and binding for one
    /// authenticated peer. The client selects only the path; actor, share
    /// revision, access epoch and content metadata are derived server-side.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_download_session(
        &self,
        context: &AccessContext,
        member_access_epoch: u64,
        network_enabled: bool,
        share_id: &FileShareId,
        transfer_id: TransferId,
        operation_id: OperationId,
        path: SharedPath,
        chunk_size: u64,
        expires_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<TransferSession, FileTransferAdapterError> {
        let lease = self.capability.authorize(
            &FileAccessRequest {
                path: path.clone(),
                action: FileAction::Download,
            },
            context,
            network_enabled,
        )?;
        if &lease.share().id != share_id {
            return Err(FileTransferAdapterError::ShareMismatch);
        }
        let version = lease.root().file_version(&path, 1)?;
        let manifest = download_manifest(lease.root(), &path, &version, chunk_size)?;
        TransferSession::new(
            TransferBinding {
                transfer_id,
                operation_id,
                share_id: share_id.clone(),
                actor: context.actor.clone(),
                access_epoch: member_access_epoch,
                path,
                direction: TransferDirection::Download,
                file_version: Some(version),
                share_revision: lease.share().revision,
                expires_at_unix_ms,
            },
            manifest,
            now_unix_ms,
        )
        .map_err(Into::into)
    }

    /// Bind an upload request to the authenticated actor and current local
    /// share generation. The peer supplies the manifest, but never its identity,
    /// epoch or share revision.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_upload_session(
        &self,
        context: &AccessContext,
        member_access_epoch: u64,
        network_enabled: bool,
        share_id: &FileShareId,
        transfer_id: TransferId,
        operation_id: OperationId,
        path: SharedPath,
        manifest: TransferManifest,
        expires_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<TransferSession, FileTransferAdapterError> {
        let lease = self.capability.authorize(
            &FileAccessRequest {
                path: path.clone(),
                action: FileAction::Upload,
            },
            context,
            network_enabled,
        )?;
        if &lease.share().id != share_id {
            return Err(FileTransferAdapterError::ShareMismatch);
        }
        TransferSession::new(
            TransferBinding {
                transfer_id,
                operation_id,
                share_id: share_id.clone(),
                actor: context.actor.clone(),
                access_epoch: member_access_epoch,
                path,
                direction: TransferDirection::Upload,
                file_version: None,
                share_revision: lease.share().revision,
                expires_at_unix_ms,
            },
            manifest,
            now_unix_ms,
        )
        .map_err(Into::into)
    }

    pub fn begin_upload(
        &self,
        session: TransferSession,
        context: &AccessContext,
        network_enabled: bool,
        admission: UploadAdmission,
        now_unix_ms: u64,
    ) -> Result<UploadTransfer, FileTransferAdapterError> {
        self.begin_upload_inner(
            session,
            context,
            network_enabled,
            admission,
            None,
            now_unix_ms,
        )
    }

    pub fn begin_upload_cancellable(
        &self,
        session: TransferSession,
        context: &AccessContext,
        network_enabled: bool,
        admission: UploadAdmission,
        cancellation: TransferOperationCancellation,
        now_unix_ms: u64,
    ) -> Result<UploadTransfer, FileTransferAdapterError> {
        self.begin_upload_inner(
            session,
            context,
            network_enabled,
            admission,
            Some(cancellation),
            now_unix_ms,
        )
    }

    fn begin_upload_inner(
        &self,
        mut session: TransferSession,
        context: &AccessContext,
        network_enabled: bool,
        admission: UploadAdmission,
        cancellation: Option<TransferOperationCancellation>,
        now_unix_ms: u64,
    ) -> Result<UploadTransfer, FileTransferAdapterError> {
        if session.binding.direction != TransferDirection::Upload {
            return Err(FileTransferAdapterError::WrongDirection);
        }
        if session.binding.file_version.is_some() {
            return Err(FileTransferAdapterError::ReplacementUnsupported);
        }
        validate_cancellation_binding(&session, cancellation.as_ref())?;
        let lease = self.authorize(&session, FileAction::Upload, context, network_enabled)?;
        validate_binding(&session, &lease, context)?;
        ensure_upload_destination(lease.root(), lease.share(), &session.binding.path)?;

        let usage = lease.root().directory_usage(admission.scan_limits)?;
        let available_space = lease.root().available_space()?;
        lease.permit().ensure_current()?;
        quota::check_upload(
            &lease.share().quota,
            quota::UploadQuotaCheck {
                usage: &usage,
                upload_bytes: session.manifest.total_bytes,
                replaced_bytes: 0,
                member_bytes: admission.member_bytes,
                concurrent_transfers: admission.concurrent_transfers,
                member_concurrent_transfers: admission.member_concurrent_transfers,
                directory_concurrent_transfers: admission.directory_concurrent_transfers,
                available_space,
            },
        )?;

        let request = resume_request(&session, 0, 0);
        let member_access_epoch = session.binding.access_epoch;
        session.resume(
            &request,
            None,
            lease.share().revision,
            true,
            member_access_epoch,
            now_unix_ms,
        )?;
        if cancellation
            .as_ref()
            .is_some_and(TransferOperationCancellation::is_cancelled)
        {
            let _ = session.cancel(now_unix_ms);
            return Err(FileTransferAdapterError::Cancelled);
        }
        let upload = TemporaryUpload::create(lease.root())?;
        if let Err(error) = lease.permit().ensure_current() {
            let _ = session.cancel(now_unix_ms);
            return Err(error.into());
        }
        if cancellation_requested(cancellation.as_ref()) {
            let _ = session.cancel(now_unix_ms);
            return Err(FileTransferAdapterError::Cancelled);
        }

        Ok(UploadTransfer {
            capability: self.capability.clone(),
            session,
            upload: Some(upload),
            permit: lease.permit().clone(),
            hasher: blake3::Hasher::new(),
            next_chunk: 0,
            transferred_bytes: 0,
            bandwidth: self.bandwidth.clone(),
            bandwidth_kbps: lease.share().quota.max_bandwidth_kbps,
            cancellation,
        })
    }

    pub fn begin_download(
        &self,
        session: TransferSession,
        context: &AccessContext,
        network_enabled: bool,
        now_unix_ms: u64,
    ) -> Result<DownloadTransfer, FileTransferAdapterError> {
        self.begin_download_inner(session, context, network_enabled, None, now_unix_ms)
    }

    pub fn begin_download_cancellable(
        &self,
        session: TransferSession,
        context: &AccessContext,
        network_enabled: bool,
        cancellation: TransferOperationCancellation,
        now_unix_ms: u64,
    ) -> Result<DownloadTransfer, FileTransferAdapterError> {
        self.begin_download_inner(
            session,
            context,
            network_enabled,
            Some(cancellation),
            now_unix_ms,
        )
    }

    fn begin_download_inner(
        &self,
        mut session: TransferSession,
        context: &AccessContext,
        network_enabled: bool,
        cancellation: Option<TransferOperationCancellation>,
        now_unix_ms: u64,
    ) -> Result<DownloadTransfer, FileTransferAdapterError> {
        if session.binding.direction != TransferDirection::Download {
            return Err(FileTransferAdapterError::WrongDirection);
        }
        validate_cancellation_binding(&session, cancellation.as_ref())?;
        let lease = self.authorize(&session, FileAction::Download, context, network_enabled)?;
        validate_binding(&session, &lease, context)?;
        let expected_version = session
            .binding
            .file_version
            .clone()
            .ok_or(FileTransferError::VersionChanged)?;
        let current_version = lease
            .root()
            .file_version(&session.binding.path, expected_version.revision)?;
        lease.permit().ensure_current()?;
        if current_version != expected_version {
            let _ = session.fail(now_unix_ms);
            return Err(FileTransferError::VersionChanged.into());
        }
        let file = lease.root().open_read(&session.binding.path)?;
        ensure_file_size(
            &file,
            session.manifest.total_bytes,
            now_unix_ms,
            &mut session,
        )?;

        let request = resume_request(&session, 0, 0);
        let member_access_epoch = session.binding.access_epoch;
        session.resume(
            &request,
            Some(&current_version),
            lease.share().revision,
            true,
            member_access_epoch,
            now_unix_ms,
        )?;
        if cancellation
            .as_ref()
            .is_some_and(TransferOperationCancellation::is_cancelled)
        {
            let _ = session.cancel(now_unix_ms);
            return Err(FileTransferAdapterError::Cancelled);
        }
        if let Err(error) = lease.permit().ensure_current() {
            let _ = session.cancel(now_unix_ms);
            return Err(error.into());
        }
        if cancellation_requested(cancellation.as_ref()) {
            let _ = session.cancel(now_unix_ms);
            return Err(FileTransferAdapterError::Cancelled);
        }

        Ok(DownloadTransfer {
            capability: self.capability.clone(),
            session,
            file: Some(file),
            permit: lease.permit().clone(),
            hasher: blake3::Hasher::new(),
            next_chunk: 0,
            transferred_bytes: 0,
            bandwidth: self.bandwidth.clone(),
            bandwidth_kbps: lease.share().quota.max_bandwidth_kbps,
            cancellation,
        })
    }

    fn authorize(
        &self,
        session: &TransferSession,
        action: FileAction,
        context: &AccessContext,
        network_enabled: bool,
    ) -> Result<FileCapabilityLease, FileTransferAdapterError> {
        Ok(self.capability.authorize(
            &FileAccessRequest {
                path: session.binding.path.clone(),
                action,
            },
            context,
            network_enabled,
        )?)
    }
}

fn download_manifest(
    root: &LocalShareRoot,
    path: &SharedPath,
    version: &FileVersion,
    chunk_size: u64,
) -> Result<TransferManifest, FileTransferAdapterError> {
    if chunk_size == 0 {
        return Err(FileTransferError::InvalidManifest.into());
    }
    let mut file = root.open_read(path)?;
    let mut chunks = Vec::new();
    let mut offset = 0_u64;
    while offset < version.size {
        let length = (version.size - offset).min(chunk_size);
        let mut bytes =
            vec![0_u8; usize::try_from(length).map_err(|_| FileTransferError::InvalidManifest)?];
        file.read_exact(&mut bytes).map_err(|error| {
            FileShareError::io(
                super::error::FileShareErrorCode::Io,
                "shared file could not be read for transfer manifest",
                error,
            )
        })?;
        chunks.push(FileChunk {
            index: u32::try_from(chunks.len()).map_err(|_| FileTransferError::InvalidManifest)?,
            offset,
            length,
            checksum: ContentHash::from_bytes(&bytes),
        });
        offset = offset.saturating_add(length);
    }
    let manifest = TransferManifest {
        file_id: FileId::from_public_key(
            format!(
                "{}:{}:{}",
                path.as_str(),
                version.content_hash.as_str(),
                version.revision
            )
            .as_bytes(),
        ),
        total_bytes: version.size,
        chunk_size,
        content_hash: version.content_hash.clone(),
        chunks,
    };
    manifest
        .validate()
        .map_err(|_| FileTransferError::InvalidManifest)?;
    Ok(manifest)
}

/// A staged upload. Dropping it removes the hidden temporary file; only a
/// successful `finish` makes the object visible in the share namespace.
#[derive(Debug)]
pub struct UploadTransfer {
    capability: FileShareCapability,
    session: TransferSession,
    upload: Option<TemporaryUpload>,
    permit: FileCapabilityPermit,
    hasher: blake3::Hasher,
    next_chunk: u32,
    transferred_bytes: u64,
    bandwidth: Arc<TransferRateLimiter>,
    bandwidth_kbps: u32,
    cancellation: Option<TransferOperationCancellation>,
}

impl UploadTransfer {
    pub fn session(&self) -> &TransferSession {
        &self.session
    }

    pub fn progress(&self) -> TransferProgress {
        progress(&self.session, self.transferred_bytes)
    }

    /// Accept one manifest chunk. Replaying the exact same chunk is idempotent
    /// and does not advance progress or hash it twice.
    pub fn write_chunk(
        &mut self,
        index: u32,
        bytes: &[u8],
        now_unix_ms: u64,
    ) -> Result<bool, FileTransferAdapterError> {
        self.ensure_running(now_unix_ms)?;
        if self.session.has_received_chunk(index) {
            match self.session.record_chunk(index, bytes, now_unix_ms) {
                Ok(()) => {
                    self.check_operation_cancellation(now_unix_ms)?;
                    return Ok(false);
                }
                Err(error) => {
                    let _ = self.session.fail(now_unix_ms);
                    self.upload.take();
                    return Err(error.into());
                }
            }
        }
        if index != self.next_chunk {
            let _ = self.session.fail(now_unix_ms);
            self.upload.take();
            return Err(FileTransferAdapterError::ChunkOutOfOrder);
        }
        self.bandwidth
            .try_consume(
                u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                self.bandwidth_kbps,
                now_unix_ms,
            )
            .map_err(|retry_after_ms| FileTransferAdapterError::RateLimited { retry_after_ms })?;

        if let Err(error) = self.session.record_chunk(index, bytes, now_unix_ms) {
            let _ = self.session.fail(now_unix_ms);
            self.upload.take();
            return Err(error.into());
        }
        if let Err(error) = self
            .upload
            .as_mut()
            .expect("active upload has staging")
            .write_all(bytes)
        {
            let _ = self.session.fail(now_unix_ms);
            self.upload.take();
            return Err(FileShareError::io(
                super::error::FileShareErrorCode::Io,
                "upload chunk could not be staged",
                error,
            )
            .into());
        }
        self.hasher.update(bytes);
        self.transferred_bytes = self
            .transferred_bytes
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        self.next_chunk = self.next_chunk.saturating_add(1);
        self.check_authorization_boundary(now_unix_ms)?;
        Ok(true)
    }

    pub fn pause(&mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        self.ensure_running(now_unix_ms)?;
        self.session.pause(now_unix_ms)?;
        Ok(())
    }

    /// Recheck local capability state, cancellation and the transfer TTL at a
    /// network fragment boundary without consuming another manifest chunk.
    pub fn ensure_authorized(&mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        self.check_authorization_boundary(now_unix_ms)
    }

    /// Reauthorize a paused upload using the binding generated by this node.
    pub fn resume(
        &mut self,
        context: &AccessContext,
        network_enabled: bool,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        let (chunk_index, resume_offset) =
            resume_cursor(&self.session.manifest, self.next_chunk, 0)?;
        let request = resume_request(&self.session, chunk_index, resume_offset);
        let member_access_epoch = self.session.binding.access_epoch;
        self.resume_with_request(
            &request,
            member_access_epoch,
            context,
            network_enabled,
            now_unix_ms,
        )
    }

    /// Reauthorize a paused upload with the peer-supplied resume binding. Any
    /// member epoch, capability epoch, share revision or file version change
    /// invalidates the original transfer and fails it closed.
    pub fn resume_with_request(
        &mut self,
        request: &ResumeRequest,
        member_access_epoch: u64,
        context: &AccessContext,
        network_enabled: bool,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        self.check_operation_cancellation(now_unix_ms)?;
        if self.session.state != TransferState::Paused {
            return Err(FileTransferError::InvalidState.into());
        }
        let result = (|| {
            validate_resume_cursor(
                &self.session.manifest,
                request.resume_chunk_index,
                request.resume_offset,
            )?;
            let expected_chunk = u32::try_from(self.session.received_chunk_count())
                .map_err(|_| FileTransferError::ChunkOutOfRange)?;
            let expected_offset = self
                .session
                .manifest
                .chunks
                .get(expected_chunk as usize)
                .map_or(self.session.manifest.total_bytes, |chunk| chunk.offset);
            if request.resume_chunk_index != expected_chunk
                || request.resume_offset != expected_offset
            {
                return Err(FileTransferError::ChunkOutOfRange.into());
            }
            // Re-check the permit issued when the transfer began before
            // mapping the current share binding. A disable/reconfigure must be
            // reported as a revoked transfer permission instead of a generic
            // binding mismatch.
            if self.permit.ensure_current().is_err() {
                return Err(FileTransferError::PermissionRevoked.into());
            }
            let lease = self.capability.authorize(
                &FileAccessRequest {
                    path: self.session.binding.path.clone(),
                    action: FileAction::Upload,
                },
                context,
                network_enabled,
            )?;
            validate_binding(&self.session, &lease, context)?;
            ensure_upload_destination(lease.root(), lease.share(), &self.session.binding.path)?;
            self.session.resume(
                request,
                None,
                lease.share().revision,
                true,
                member_access_epoch,
                now_unix_ms,
            )?;
            lease.permit().ensure_current()?;
            self.permit = lease.permit().clone();
            Ok(())
        })();
        if let Err(error) = &result {
            self.abandon_after_error(now_unix_ms, error);
        }
        result
    }

    /// Verify the staged bytes, atomically publish without replacing a racing
    /// target, and only then mark the transfer complete. Repeated calls after a
    /// successful completion are idempotent.
    pub fn finish(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<TransferProgress, FileTransferAdapterError> {
        if self.session.state != TransferState::Completed {
            self.check_operation_cancellation(now_unix_ms)?;
        }
        if self.session.state == TransferState::Completed {
            return Ok(self.progress());
        }
        if self.session.state != TransferState::Active {
            return Err(FileTransferError::InvalidState.into());
        }
        self.ensure_running(now_unix_ms)?;
        if usize::try_from(self.next_chunk).ok() != Some(self.session.manifest.chunks.len()) {
            return Err(FileTransferError::Incomplete.into());
        }

        let digest = ContentHash::from_digest_bytes(*self.hasher.clone().finalize().as_bytes());
        if let Err(error) = self
            .session
            .verify_digest(self.transferred_bytes, &digest, now_unix_ms)
        {
            let _ = self.session.fail(now_unix_ms);
            self.upload.take();
            return Err(error.into());
        }
        self.check_authorization_boundary(now_unix_ms)?;

        let upload = self.upload.take().ok_or(FileTransferError::InvalidState)?;
        if let Err(error) = upload.persist_new(&self.session.binding.path) {
            let _ = self.session.fail(now_unix_ms);
            return Err(error.into());
        }
        self.session.complete_verified(now_unix_ms)?;
        Ok(self.progress())
    }

    pub fn cancel(mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        self.session.cancel(now_unix_ms)?;
        self.upload.take();
        Ok(())
    }

    fn ensure_running(&mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        self.check_operation_cancellation(now_unix_ms)?;
        if now_unix_ms >= self.session.binding.expires_at_unix_ms {
            let _ = self.session.expire(now_unix_ms);
            self.upload.take();
            return Err(FileTransferError::Expired.into());
        }
        if let Err(error) = self.permit.ensure_current() {
            let _ = self.session.cancel(now_unix_ms);
            self.upload.take();
            return Err(error.into());
        }
        Ok(())
    }

    fn check_authorization_boundary(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        self.check_operation_cancellation(now_unix_ms)?;
        if now_unix_ms >= self.session.binding.expires_at_unix_ms {
            let _ = self.session.expire(now_unix_ms);
            self.upload.take();
            return Err(FileTransferError::Expired.into());
        }
        if let Err(error) = self.permit.ensure_current() {
            let _ = self.session.cancel(now_unix_ms);
            self.upload.take();
            return Err(error.into());
        }
        Ok(())
    }

    fn check_operation_cancellation(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        if cancellation_requested(self.cancellation.as_ref()) {
            let _ = self.session.cancel(now_unix_ms);
            self.upload.take();
            return Err(FileTransferAdapterError::Cancelled);
        }
        Ok(())
    }

    fn abandon_after_error(&mut self, now_unix_ms: u64, error: &FileTransferAdapterError) {
        if !self.session.state.is_terminal() {
            if authorization_was_revoked(error) {
                let _ = self.session.cancel(now_unix_ms);
            } else {
                let _ = self.session.fail(now_unix_ms);
            }
        }
        self.upload.take();
    }
}

/// A verified, seekable download source. The file handle is anchored while the
/// transfer is active and reopened with a fresh authorization on resume.
#[derive(Debug)]
pub struct DownloadTransfer {
    capability: FileShareCapability,
    session: TransferSession,
    file: Option<File>,
    permit: FileCapabilityPermit,
    hasher: blake3::Hasher,
    next_chunk: u32,
    transferred_bytes: u64,
    bandwidth: Arc<TransferRateLimiter>,
    bandwidth_kbps: u32,
    cancellation: Option<TransferOperationCancellation>,
}

impl DownloadTransfer {
    pub fn session(&self) -> &TransferSession {
        &self.session
    }

    pub fn progress(&self) -> TransferProgress {
        progress(&self.session, self.transferred_bytes)
    }

    /// Read and checksum the next manifest chunk. `Ok(None)` means all chunks
    /// were delivered and `finish` may verify the assembled content.
    pub fn read_next(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<Option<Vec<u8>>, FileTransferAdapterError> {
        self.ensure_running(now_unix_ms)?;
        let index = usize::try_from(self.next_chunk).unwrap_or(usize::MAX);
        let Some(chunk) = self.session.manifest.chunks.get(index).cloned() else {
            self.check_operation_cancellation(now_unix_ms)?;
            return Ok(None);
        };
        let length =
            usize::try_from(chunk.length).map_err(|_| FileTransferError::InvalidManifest)?;
        self.bandwidth
            .try_consume(chunk.length, self.bandwidth_kbps, now_unix_ms)
            .map_err(|retry_after_ms| FileTransferAdapterError::RateLimited { retry_after_ms })?;
        let file = self.file.as_mut().ok_or(FileTransferError::InvalidState)?;
        if let Err(error) = file.seek(SeekFrom::Start(chunk.offset)) {
            let _ = self.session.fail(now_unix_ms);
            self.file.take();
            return Err(FileShareError::io(
                super::error::FileShareErrorCode::Io,
                "download source could not be positioned",
                error,
            )
            .into());
        }
        let mut bytes = vec![0_u8; length];
        if let Err(error) = file.read_exact(&mut bytes) {
            let _ = self.session.fail(now_unix_ms);
            self.file.take();
            return Err(FileShareError::io(
                super::error::FileShareErrorCode::Io,
                "download source could not be read",
                error,
            )
            .into());
        }
        if let Err(error) = self.session.record_chunk(chunk.index, &bytes, now_unix_ms) {
            let _ = self.session.fail(now_unix_ms);
            self.file.take();
            return Err(error.into());
        }
        self.hasher.update(&bytes);
        self.transferred_bytes = self
            .transferred_bytes
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        self.next_chunk = self.next_chunk.saturating_add(1);
        self.check_authorization_boundary(now_unix_ms)?;
        Ok(Some(bytes))
    }

    pub fn pause(&mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        self.ensure_running(now_unix_ms)?;
        self.session.pause(now_unix_ms)?;
        self.file.take();
        Ok(())
    }

    /// Recheck local capability state, cancellation and the transfer TTL at a
    /// network fragment boundary without consuming another manifest chunk.
    pub fn ensure_authorized(&mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        self.check_authorization_boundary(now_unix_ms)
    }

    pub fn resume(
        &mut self,
        context: &AccessContext,
        network_enabled: bool,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        let (chunk_index, resume_offset) =
            resume_cursor(&self.session.manifest, self.next_chunk, 0)?;
        let request = resume_request(&self.session, chunk_index, resume_offset);
        let member_access_epoch = self.session.binding.access_epoch;
        self.resume_with_request(
            &request,
            member_access_epoch,
            context,
            network_enabled,
            now_unix_ms,
        )
    }

    /// Reauthorize a paused download with the peer-supplied resume binding.
    pub fn resume_with_request(
        &mut self,
        request: &ResumeRequest,
        member_access_epoch: u64,
        context: &AccessContext,
        network_enabled: bool,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        self.check_operation_cancellation(now_unix_ms)?;
        if self.session.state != TransferState::Paused {
            return Err(FileTransferError::InvalidState.into());
        }
        let result = (|| {
            validate_resume_cursor(
                &self.session.manifest,
                request.resume_chunk_index,
                request.resume_offset,
            )?;
            // Preserve revocation classification for a resume that races with
            // a local capability epoch change.
            if self.permit.ensure_current().is_err() {
                return Err(FileTransferError::PermissionRevoked.into());
            }
            let lease = self.capability.authorize(
                &FileAccessRequest {
                    path: self.session.binding.path.clone(),
                    action: FileAction::Download,
                },
                context,
                network_enabled,
            )?;
            validate_binding(&self.session, &lease, context)?;
            let expected_version = self
                .session
                .binding
                .file_version
                .clone()
                .ok_or(FileTransferError::VersionChanged)?;
            let current_version = lease
                .root()
                .file_version(&self.session.binding.path, expected_version.revision)?;
            if current_version != expected_version {
                return Err(FileTransferError::VersionChanged.into());
            }
            let file = lease.root().open_read(&self.session.binding.path)?;
            self.session.resume(
                request,
                Some(&current_version),
                lease.share().revision,
                true,
                member_access_epoch,
                now_unix_ms,
            )?;
            lease.permit().ensure_current()?;
            self.permit = lease.permit().clone();
            self.file = Some(file);
            self.rewind_to_resume_cursor(
                request.resume_chunk_index,
                request.resume_offset,
                now_unix_ms,
            )?;
            Ok(())
        })();
        if let Err(error) = &result {
            self.abandon_after_error(now_unix_ms, error);
        }
        result
    }

    /// Verify the hash of the bytes delivered from this source and complete the
    /// download session. Repeated calls after completion are idempotent.
    pub fn finish(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<TransferProgress, FileTransferAdapterError> {
        if self.session.state != TransferState::Completed {
            self.check_operation_cancellation(now_unix_ms)?;
        }
        if self.session.state == TransferState::Completed {
            return Ok(self.progress());
        }
        if self.session.state != TransferState::Active {
            return Err(FileTransferError::InvalidState.into());
        }
        self.ensure_running(now_unix_ms)?;
        if usize::try_from(self.next_chunk).ok() != Some(self.session.manifest.chunks.len()) {
            return Err(FileTransferError::Incomplete.into());
        }
        let digest = ContentHash::from_digest_bytes(*self.hasher.clone().finalize().as_bytes());
        self.check_operation_cancellation(now_unix_ms)?;
        if let Err(error) =
            self.session
                .verify_and_complete_digest(self.transferred_bytes, &digest, now_unix_ms)
        {
            let _ = self.session.fail(now_unix_ms);
            self.file.take();
            return Err(error.into());
        }
        self.file.take();
        Ok(self.progress())
    }

    pub fn cancel(mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        self.session.cancel(now_unix_ms)?;
        self.file.take();
        Ok(())
    }

    fn ensure_running(&mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        self.check_operation_cancellation(now_unix_ms)?;
        if now_unix_ms >= self.session.binding.expires_at_unix_ms {
            let _ = self.session.expire(now_unix_ms);
            self.file.take();
            return Err(FileTransferError::Expired.into());
        }
        if let Err(error) = self.permit.ensure_current() {
            let _ = self.session.cancel(now_unix_ms);
            self.file.take();
            return Err(error.into());
        }
        Ok(())
    }

    fn check_authorization_boundary(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        self.check_operation_cancellation(now_unix_ms)?;
        if now_unix_ms >= self.session.binding.expires_at_unix_ms {
            let _ = self.session.expire(now_unix_ms);
            self.file.take();
            return Err(FileTransferError::Expired.into());
        }
        if let Err(error) = self.permit.ensure_current() {
            let _ = self.session.cancel(now_unix_ms);
            self.file.take();
            return Err(error.into());
        }
        Ok(())
    }

    fn check_operation_cancellation(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        if cancellation_requested(self.cancellation.as_ref()) {
            let _ = self.session.cancel(now_unix_ms);
            self.file.take();
            return Err(FileTransferAdapterError::Cancelled);
        }
        Ok(())
    }

    fn abandon_after_error(&mut self, now_unix_ms: u64, error: &FileTransferAdapterError) {
        if !self.session.state.is_terminal() {
            if authorization_was_revoked(error) {
                let _ = self.session.cancel(now_unix_ms);
            } else {
                let _ = self.session.fail(now_unix_ms);
            }
        }
        self.file.take();
    }

    fn rewind_to_resume_cursor(
        &mut self,
        chunk_index: u32,
        resume_offset: u64,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        validate_resume_cursor(&self.session.manifest, chunk_index, resume_offset)?;
        self.session
            .rewind_received_chunks_from(chunk_index, now_unix_ms)?;

        let file = self.file.as_mut().ok_or(FileTransferError::InvalidState)?;
        let mut hasher = blake3::Hasher::new();
        let mut transferred_bytes = 0_u64;
        for chunk in self
            .session
            .manifest
            .chunks
            .iter()
            .take(chunk_index as usize)
        {
            let length =
                usize::try_from(chunk.length).map_err(|_| FileTransferError::InvalidManifest)?;
            let mut bytes = vec![0_u8; length];
            file.seek(SeekFrom::Start(chunk.offset))
                .and_then(|_| file.read_exact(&mut bytes))
                .map_err(|error| {
                    FileShareError::io(
                        super::error::FileShareErrorCode::Io,
                        "download source could not be replayed for resume",
                        error,
                    )
                })?;
            if ContentHash::from_bytes(&bytes) != chunk.checksum {
                return Err(FileTransferError::ChunkCorrupt.into());
            }
            hasher.update(&bytes);
            transferred_bytes = transferred_bytes.saturating_add(chunk.length);
        }
        self.hasher = hasher;
        self.next_chunk = chunk_index;
        self.transferred_bytes = transferred_bytes;
        Ok(())
    }
}

fn authorization_was_revoked(error: &FileTransferAdapterError) -> bool {
    matches!(
        error,
        FileTransferAdapterError::Transfer(FileTransferError::PermissionRevoked)
            | FileTransferAdapterError::Capability(
                FileCapabilityError::Disabled
                    | FileCapabilityError::AccessDenied(_)
                    | FileCapabilityError::Revoked
            )
    )
}

fn cancellation_requested(cancellation: Option<&TransferOperationCancellation>) -> bool {
    cancellation.is_some_and(TransferOperationCancellation::is_cancelled)
}

fn validate_cancellation_binding(
    session: &TransferSession,
    cancellation: Option<&TransferOperationCancellation>,
) -> Result<(), FileTransferAdapterError> {
    if cancellation
        .is_some_and(|cancellation| cancellation.operation_id != session.binding.operation_id)
    {
        return Err(FileTransferError::BindingMismatch.into());
    }
    Ok(())
}

fn validate_binding(
    session: &TransferSession,
    lease: &FileCapabilityLease,
    context: &AccessContext,
) -> Result<(), FileTransferAdapterError> {
    if session.binding.actor != context.actor || session.binding.share_id != lease.share().id {
        return Err(FileTransferError::BindingMismatch.into());
    }
    if session.binding.share_revision != lease.share().revision {
        return Err(FileTransferError::BindingMismatch.into());
    }
    Ok(())
}

fn ensure_upload_destination(
    root: &LocalShareRoot,
    share: &fuckipv6_common::domain::FileShare,
    path: &SharedPath,
) -> Result<(), FileTransferAdapterError> {
    if share.concurrent_name_policy != ConcurrentNamePolicy::Reject {
        return Err(FileTransferAdapterError::ConcurrentNamePolicyUnsupported);
    }
    if path.is_root() {
        return Err(FileShareError::new(
            super::error::FileShareErrorCode::PathRejected,
            "uploads require a non-root shared path",
        )
        .into());
    }
    if let Some(parent) = path.parent() {
        root.open_directory(&parent)?;
    }
    root.ensure_target_absent(path)?;
    Ok(())
}

fn ensure_file_size(
    file: &File,
    expected: u64,
    now_unix_ms: u64,
    session: &mut TransferSession,
) -> Result<(), FileTransferAdapterError> {
    let size = file
        .metadata()
        .map_err(|error| {
            FileShareError::io(
                super::error::FileShareErrorCode::Io,
                "download source metadata is unavailable",
                error,
            )
        })?
        .len();
    if size != expected {
        let _ = session.fail(now_unix_ms);
        return Err(FileTransferError::VersionChanged.into());
    }
    Ok(())
}

fn resume_request(
    session: &TransferSession,
    resume_chunk_index: u32,
    resume_offset: u64,
) -> ResumeRequest {
    ResumeRequest {
        transfer_id: session.binding.transfer_id.clone(),
        operation_id: session.binding.operation_id.clone(),
        share_id: session.binding.share_id.clone(),
        actor: session.binding.actor.clone(),
        access_epoch: session.binding.access_epoch,
        path: session.binding.path.clone(),
        direction: session.binding.direction,
        content_hash: session.manifest.content_hash.clone(),
        share_revision: session.binding.share_revision,
        resume_chunk_index,
        resume_offset,
        resume_generation: 0,
    }
}

fn resume_cursor(
    manifest: &TransferManifest,
    chunk_index: u32,
    offset_in_chunk: u64,
) -> Result<(u32, u64), FileTransferError> {
    if let Some(chunk) = manifest.chunks.get(chunk_index as usize) {
        if offset_in_chunk > chunk.length {
            return Err(FileTransferError::ChunkOutOfRange);
        }
        return Ok((chunk_index, chunk.offset.saturating_add(offset_in_chunk)));
    }
    if chunk_index as usize == manifest.chunks.len() && offset_in_chunk == 0 {
        return Ok((chunk_index, manifest.total_bytes));
    }
    Err(FileTransferError::ChunkOutOfRange)
}

fn validate_resume_cursor(
    manifest: &TransferManifest,
    chunk_index: u32,
    resume_offset: u64,
) -> Result<(), FileTransferError> {
    if let Some(chunk) = manifest.chunks.get(chunk_index as usize) {
        let chunk_end = chunk
            .offset
            .checked_add(chunk.length)
            .ok_or(FileTransferError::InvalidManifest)?;
        if resume_offset < chunk.offset || resume_offset >= chunk_end {
            return Err(FileTransferError::ChunkOutOfRange);
        }
        return Ok(());
    }
    if chunk_index as usize == manifest.chunks.len() && resume_offset == manifest.total_bytes {
        return Ok(());
    }
    Err(FileTransferError::ChunkOutOfRange)
}

fn progress(session: &TransferSession, transferred_bytes: u64) -> TransferProgress {
    TransferProgress {
        state: session.state,
        transferred_bytes,
        total_bytes: session.manifest.total_bytes,
        received_chunks: u32::try_from(session.received_chunk_count()).unwrap_or(u32::MAX),
        total_chunks: u32::try_from(session.manifest.chunks.len()).unwrap_or(u32::MAX),
    }
}

fn capability_error_code(error: &FileCapabilityError) -> &'static str {
    match error {
        FileCapabilityError::Disabled => "file_capability_disabled",
        FileCapabilityError::Unavailable => "file_capability_unavailable",
        FileCapabilityError::OwnerRequired => "file_owner_required",
        FileCapabilityError::InvalidShare(_) => "file_share_invalid",
        FileCapabilityError::Filesystem(error) => error.code_str(),
        FileCapabilityError::AccessDenied(denial) => access_denial_code(denial),
        FileCapabilityError::Quota(error) => error.code(),
        FileCapabilityError::Revoked => "file_capability_revoked",
        FileCapabilityError::AuditUnavailable => "file_audit_unavailable",
    }
}

fn access_denial_code(denial: &FileAccessDenial) -> &'static str {
    match denial.code {
        FileAccessDenialCode::NetworkDisabled => "file_network_disabled",
        FileAccessDenialCode::MembershipInactive => "file_membership_inactive",
        FileAccessDenialCode::CrossNetworkDenied => "file_cross_network_denied",
        FileAccessDenialCode::ReadOnlyShare => "file_read_only_share",
        FileAccessDenialCode::AclDenied => "file_acl_denied",
        FileAccessDenialCode::AclNoAllow => "file_acl_no_allow",
    }
}
