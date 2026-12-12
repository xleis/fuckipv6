//! Operation-aware lifecycle for in-process File transfers.
//!
//! The filesystem adapter owns authorization checkpoints and chunk I/O. This
//! runtime adds the process-level admission boundary: one active transfer per
//! transfer/operation identity, a bounded active-transfer table, and handles
//! that release admission on completion, failure, cancellation or drop.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use fuckipv6_common::domain::{
    AccessContext, FileQuotaError, FileShareId, FileVersion, NodeId, OperationId, SharedPath,
    TransferId, TransferManifest, TransferSession,
};

use super::capability::{FileCapabilityError, FileCapabilitySnapshot, FileShareCapability};
use super::root::{LocalDirectoryListing, LocalFileMetadata};
use super::transfer::{
    DownloadTransfer, FileTransferAdapter, FileTransferAdapterError, TransferOperationCancellation,
    TransferProgress, UploadAdmission, UploadTransfer,
};

/// User-safe runtime projection. It contains no local root or peer details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRuntimeSnapshot {
    pub capability: FileCapabilitySnapshot,
    pub active_transfers: u32,
}

/// Stable runtime failures in addition to the adapter's projected errors.
#[derive(Debug, thiserror::Error)]
pub enum FileRuntimeError {
    #[error(transparent)]
    Transfer(#[from] FileTransferAdapterError),
    #[error("the transfer or operation already has an active transfer")]
    AlreadyActive,
    #[error("File runtime state is unavailable")]
    Unavailable,
}

impl FileRuntimeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Transfer(error) => error.code(),
            Self::AlreadyActive => "file_transfer_operation_active",
            Self::Unavailable => "file_runtime_unavailable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConcurrencyCounts {
    total: u32,
    member: u32,
    directory: u32,
}

#[derive(Debug, Clone)]
struct ActiveTransfer {
    operation_id: OperationId,
    actor: NodeId,
    directory: SharedPath,
}

/// Coordinates all File transfers admitted by one node process.
#[derive(Clone)]
pub struct FileRuntime {
    capability: FileShareCapability,
    adapter: FileTransferAdapter,
    active: Arc<Mutex<BTreeMap<String, ActiveTransfer>>>,
}

impl std::fmt::Debug for FileRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileRuntime")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl FileRuntime {
    pub fn new(capability: FileShareCapability) -> Self {
        Self {
            adapter: FileTransferAdapter::new(capability.clone()),
            capability,
            active: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn snapshot(&self) -> FileRuntimeSnapshot {
        FileRuntimeSnapshot {
            capability: self.capability.snapshot(),
            active_transfers: self.active_count(),
        }
    }

    pub fn capability(&self) -> &FileShareCapability {
        &self.capability
    }

    /// Authorize and project one path's metadata without creating a transfer
    /// admission or retaining a file handle after the call returns.
    pub fn read_metadata(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        path: SharedPath,
    ) -> Result<LocalFileMetadata, FileRuntimeError> {
        self.adapter
            .read_metadata(context, network_enabled, share_id, path)
            .map_err(Into::into)
    }

    pub fn read_version(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        path: SharedPath,
    ) -> Result<FileVersion, FileRuntimeError> {
        self.adapter
            .read_version(context, network_enabled, share_id, path)
            .map_err(Into::into)
    }

    pub fn create_directory(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        path: SharedPath,
    ) -> Result<(), FileRuntimeError> {
        self.adapter
            .create_directory(context, network_enabled, share_id, path)
            .map_err(Into::into)
    }

    pub fn rename_new(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        source: SharedPath,
        destination: SharedPath,
    ) -> Result<(), FileRuntimeError> {
        self.adapter
            .rename_new(context, network_enabled, share_id, source, destination)
            .map_err(Into::into)
    }

    pub fn delete_versioned(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        path: SharedPath,
        is_directory: bool,
        expected_version: FileVersion,
    ) -> Result<(), FileRuntimeError> {
        self.adapter
            .delete_versioned(
                context,
                network_enabled,
                share_id,
                path,
                is_directory,
                expected_version,
            )
            .map_err(Into::into)
    }

    /// Authorize and enumerate one directory without admitting a transfer.
    /// The adapter checks the parent and every visible child independently.
    pub fn list_directory(
        &self,
        context: &AccessContext,
        network_enabled: bool,
        share_id: &FileShareId,
        path: SharedPath,
        limit: u32,
        cursor: Option<&str>,
    ) -> Result<LocalDirectoryListing, FileRuntimeError> {
        self.adapter
            .list_directory(context, network_enabled, share_id, path, limit, cursor)
            .map_err(Into::into)
    }

    /// Prepare an upload binding whose actor, share revision and access epoch
    /// come from authenticated local state rather than the peer request.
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
    ) -> Result<TransferSession, FileRuntimeError> {
        self.adapter
            .prepare_upload_session(
                context,
                member_access_epoch,
                network_enabled,
                share_id,
                transfer_id,
                operation_id,
                path,
                manifest,
                expires_at_unix_ms,
                now_unix_ms,
            )
            .map_err(Into::into)
    }

    /// Build a download session from the current server-side file version. A
    /// client can select a path but cannot supply the manifest it receives.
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
    ) -> Result<TransferSession, FileRuntimeError> {
        self.adapter
            .prepare_download_session(
                context,
                member_access_epoch,
                network_enabled,
                share_id,
                transfer_id,
                operation_id,
                path,
                chunk_size,
                expires_at_unix_ms,
                now_unix_ms,
            )
            .map_err(Into::into)
    }

    /// Enable the owner-selected root. Any transfer admitted against the prior
    /// capability epoch stays bound to its own revoked permit; it no longer
    /// consumes admission for the replacement configuration.
    pub fn enable(
        &self,
        share: &fuckipv6_common::domain::FileShare,
        actor: &fuckipv6_common::domain::NodeId,
        root_reference: &str,
        now_unix_ms: u64,
    ) -> Result<FileRuntimeSnapshot, FileCapabilityError> {
        self.capability
            .enable(share, actor, root_reference, now_unix_ms)?;
        self.clear_active();
        Ok(self.snapshot())
    }

    /// Disable the capability and clear admission for its now-revoked epoch.
    /// Existing handles still observe the capability epoch at their next
    /// authorization boundary and cannot resume after a re-enable.
    pub fn disable(
        &self,
        actor: &fuckipv6_common::domain::NodeId,
        now_unix_ms: u64,
    ) -> Result<FileRuntimeSnapshot, FileCapabilityError> {
        self.capability.disable(actor, now_unix_ms)?;
        self.clear_active();
        Ok(self.snapshot())
    }

    /// Begin an upload whose cancellation is bound to the authenticated
    /// operation that created the transfer session.
    pub fn begin_upload_cancellable(
        &self,
        session: TransferSession,
        context: &AccessContext,
        network_enabled: bool,
        admission: UploadAdmission,
        cancellation: TransferOperationCancellation,
        now_unix_ms: u64,
    ) -> Result<RuntimeUploadTransfer, FileRuntimeError> {
        let admission_counts = self.reserve(&session)?;
        let admission = UploadAdmission {
            concurrent_transfers: admission_counts.total,
            member_concurrent_transfers: admission_counts.member,
            directory_concurrent_transfers: admission_counts.directory,
            ..admission
        };
        let transfer_id = session.binding.transfer_id.as_str().to_owned();

        match self.adapter.begin_upload_cancellable(
            session,
            context,
            network_enabled,
            admission,
            cancellation,
            now_unix_ms,
        ) {
            Ok(inner) => Ok(RuntimeUploadTransfer {
                runtime: self.clone(),
                transfer_id,
                inner: Some(inner),
            }),
            Err(error) => {
                self.release(&transfer_id);
                Err(error.into())
            }
        }
    }

    /// Begin a download whose cancellation is bound to the authenticated
    /// operation that created the transfer session.
    pub fn begin_download_cancellable(
        &self,
        session: TransferSession,
        context: &AccessContext,
        network_enabled: bool,
        cancellation: TransferOperationCancellation,
        now_unix_ms: u64,
    ) -> Result<RuntimeDownloadTransfer, FileRuntimeError> {
        self.reserve(&session)?;
        let transfer_id = session.binding.transfer_id.as_str().to_owned();

        match self.adapter.begin_download_cancellable(
            session,
            context,
            network_enabled,
            cancellation,
            now_unix_ms,
        ) {
            Ok(inner) => Ok(RuntimeDownloadTransfer {
                runtime: self.clone(),
                transfer_id,
                inner: Some(inner),
            }),
            Err(error) => {
                self.release(&transfer_id);
                Err(error.into())
            }
        }
    }

    pub fn active_transfer_count(&self) -> u32 {
        self.active_count()
    }

    fn reserve(&self, session: &TransferSession) -> Result<ConcurrencyCounts, FileRuntimeError> {
        let share = self
            .capability
            .current_share()
            .ok_or(FileTransferAdapterError::Capability(
                FileCapabilityError::Disabled,
            ))?;
        let mut active = self
            .active
            .lock()
            .map_err(|_| FileRuntimeError::Unavailable)?;
        let transfer_id = session.binding.transfer_id.as_str();
        if active.contains_key(transfer_id)
            || active
                .values()
                .any(|entry| entry.operation_id == session.binding.operation_id)
        {
            return Err(FileRuntimeError::AlreadyActive);
        }
        let directory = session
            .binding
            .path
            .parent()
            .unwrap_or_else(SharedPath::root);
        let member_count = active
            .values()
            .filter(|entry| entry.actor == session.binding.actor)
            .count();
        let directory_count = active
            .values()
            .filter(|entry| entry.directory == directory)
            .count();
        if active.len()
            >= usize::try_from(share.quota.max_concurrent_transfers).unwrap_or(usize::MAX)
        {
            return Err(FileTransferAdapterError::Quota(FileQuotaError::ConcurrencyLimit).into());
        }
        if member_count
            >= usize::try_from(share.quota.max_concurrent_transfers_per_member)
                .unwrap_or(usize::MAX)
        {
            return Err(
                FileTransferAdapterError::Quota(FileQuotaError::MemberConcurrencyLimit).into(),
            );
        }
        if directory_count
            >= usize::try_from(share.quota.max_concurrent_transfers_per_directory)
                .unwrap_or(usize::MAX)
        {
            return Err(
                FileTransferAdapterError::Quota(FileQuotaError::DirectoryConcurrencyLimit).into(),
            );
        }
        let counts = ConcurrencyCounts {
            total: u32::try_from(active.len()).map_err(|_| FileRuntimeError::Unavailable)?,
            member: u32::try_from(member_count).map_err(|_| FileRuntimeError::Unavailable)?,
            directory: u32::try_from(directory_count).map_err(|_| FileRuntimeError::Unavailable)?,
        };
        active.insert(
            transfer_id.to_owned(),
            ActiveTransfer {
                operation_id: session.binding.operation_id.clone(),
                actor: session.binding.actor.clone(),
                directory,
            },
        );
        Ok(counts)
    }

    fn release(&self, transfer_id: &str) {
        if let Ok(mut active) = self.active.lock() {
            active.remove(transfer_id);
        }
    }

    fn clear_active(&self) {
        if let Ok(mut active) = self.active.lock() {
            active.clear();
        }
    }

    fn active_count(&self) -> u32 {
        self.active
            .lock()
            .map(|active| u32::try_from(active.len()).unwrap_or(u32::MAX))
            .unwrap_or(u32::MAX)
    }
}

/// One admitted upload. Dropping the handle always releases its admission slot;
/// the adapter separately removes any unpublished temporary file.
#[derive(Debug)]
pub struct RuntimeUploadTransfer {
    runtime: FileRuntime,
    transfer_id: String,
    inner: Option<UploadTransfer>,
}

impl RuntimeUploadTransfer {
    pub fn session(&self) -> &TransferSession {
        self.inner
            .as_ref()
            .expect("upload transfer is present")
            .session()
    }

    pub fn progress(&self) -> TransferProgress {
        self.inner
            .as_ref()
            .expect("upload transfer is present")
            .progress()
    }

    pub fn write_chunk(
        &mut self,
        index: u32,
        bytes: &[u8],
        now_unix_ms: u64,
    ) -> Result<bool, FileTransferAdapterError> {
        let result = self
            .inner
            .as_mut()
            .expect("upload transfer is present")
            .write_chunk(index, bytes, now_unix_ms);
        self.release_if_terminal();
        result
    }

    pub fn pause(&mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        self.inner
            .as_mut()
            .expect("upload transfer is present")
            .pause(now_unix_ms)
    }

    pub fn ensure_authorized(&mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        let result = self
            .inner
            .as_mut()
            .expect("upload transfer is present")
            .ensure_authorized(now_unix_ms);
        self.release_if_terminal();
        result
    }

    pub fn resume(
        &mut self,
        context: &AccessContext,
        network_enabled: bool,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        let result = self
            .inner
            .as_mut()
            .expect("upload transfer is present")
            .resume(context, network_enabled, now_unix_ms);
        self.release_if_terminal();
        result
    }

    pub fn resume_with_request(
        &mut self,
        request: &fuckipv6_common::domain::ResumeRequest,
        member_access_epoch: u64,
        context: &AccessContext,
        network_enabled: bool,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        let result = self
            .inner
            .as_mut()
            .expect("upload transfer is present")
            .resume_with_request(
                request,
                member_access_epoch,
                context,
                network_enabled,
                now_unix_ms,
            );
        self.release_if_terminal();
        result
    }

    pub fn finish(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<TransferProgress, FileTransferAdapterError> {
        let result = self
            .inner
            .as_mut()
            .expect("upload transfer is present")
            .finish(now_unix_ms);
        self.release_if_terminal();
        result
    }

    pub fn cancel(mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        let result = self
            .inner
            .take()
            .expect("upload transfer is present")
            .cancel(now_unix_ms);
        self.release();
        result
    }

    fn release_if_terminal(&mut self) {
        if self.session().state.is_terminal() {
            self.release();
        }
    }

    fn release(&mut self) {
        self.runtime.release(&self.transfer_id);
    }
}

impl Drop for RuntimeUploadTransfer {
    fn drop(&mut self) {
        self.release();
    }
}

/// One admitted download. The source file handle remains owned by the adapter
/// and is closed on completion, failure, cancellation or drop.
#[derive(Debug)]
pub struct RuntimeDownloadTransfer {
    runtime: FileRuntime,
    transfer_id: String,
    inner: Option<DownloadTransfer>,
}

impl RuntimeDownloadTransfer {
    pub fn session(&self) -> &TransferSession {
        self.inner
            .as_ref()
            .expect("download transfer is present")
            .session()
    }

    pub fn progress(&self) -> TransferProgress {
        self.inner
            .as_ref()
            .expect("download transfer is present")
            .progress()
    }

    pub fn read_next(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<Option<Vec<u8>>, FileTransferAdapterError> {
        let result = self
            .inner
            .as_mut()
            .expect("download transfer is present")
            .read_next(now_unix_ms);
        self.release_if_terminal();
        result
    }

    pub fn pause(&mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        self.inner
            .as_mut()
            .expect("download transfer is present")
            .pause(now_unix_ms)
    }

    pub fn ensure_authorized(&mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        let result = self
            .inner
            .as_mut()
            .expect("download transfer is present")
            .ensure_authorized(now_unix_ms);
        self.release_if_terminal();
        result
    }

    pub fn resume(
        &mut self,
        context: &AccessContext,
        network_enabled: bool,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        let result = self
            .inner
            .as_mut()
            .expect("download transfer is present")
            .resume(context, network_enabled, now_unix_ms);
        self.release_if_terminal();
        result
    }

    pub fn resume_with_request(
        &mut self,
        request: &fuckipv6_common::domain::ResumeRequest,
        member_access_epoch: u64,
        context: &AccessContext,
        network_enabled: bool,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferAdapterError> {
        let result = self
            .inner
            .as_mut()
            .expect("download transfer is present")
            .resume_with_request(
                request,
                member_access_epoch,
                context,
                network_enabled,
                now_unix_ms,
            );
        self.release_if_terminal();
        result
    }

    pub fn finish(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<TransferProgress, FileTransferAdapterError> {
        let result = self
            .inner
            .as_mut()
            .expect("download transfer is present")
            .finish(now_unix_ms);
        self.release_if_terminal();
        result
    }

    pub fn cancel(mut self, now_unix_ms: u64) -> Result<(), FileTransferAdapterError> {
        let result = self
            .inner
            .take()
            .expect("download transfer is present")
            .cancel(now_unix_ms);
        self.release();
        result
    }

    fn release_if_terminal(&mut self) {
        if self.session().state.is_terminal() {
            self.release();
        }
    }

    fn release(&mut self) {
        self.runtime.release(&self.transfer_id);
    }
}

impl Drop for RuntimeDownloadTransfer {
    fn drop(&mut self) {
        self.release();
    }
}
