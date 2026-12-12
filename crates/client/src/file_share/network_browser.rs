//! Requester-side directory browsing.
//!
//! Browsing is deliberately non-persistent and separate from transfer state:
//! each request is a one-shot, bounded RPC bound to an authenticated peer,
//! logical share path and requester-local completion channel. A timeout,
//! authorization loss, malformed response or mismatched peer fails the request
//! closed and never creates resumable transfer state.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use fuckipv6_common::domain::{FileShareId, FileVersion, SharedPath};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{oneshot, Notify};

use super::network::{
    FileNetworkDirectoryEntry, FileNetworkFrame, FileNetworkRequest, FileNetworkResponse,
    MAX_FILE_NETWORK_DIRECTORY_CURSOR_LEN,
};
use super::root::MAX_DIRECTORY_LIST_LIMIT;
use super::OriginPeer;

pub const DEFAULT_FILE_DIRECTORY_LIST_LIMIT: u32 = 100;
pub(crate) const FILE_DIRECTORY_BROWSE_TTL_MS: u64 = 15_000;
pub(crate) const MAX_PENDING_FILE_DIRECTORY_BROWSERS: usize = 16;

fn default_directory_limit() -> u32 {
    DEFAULT_FILE_DIRECTORY_LIST_LIMIT
}

/// Local-only request for one requester-side directory page.
///
/// `path` is a logical path inside the remote share. It is never interpreted as
/// an owner-local filesystem path by the requester or any UI adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListFileDirectoryRequest {
    pub peer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    pub share_id: String,
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_directory_limit")]
    pub limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileOperationRequest {
    pub peer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    pub share_id: String,
    pub operation: FileOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileOperation {
    ReadVersion {
        path: String,
    },
    CreateDirectory {
        path: String,
    },
    Rename {
        source: String,
        destination: String,
    },
    Delete {
        path: String,
        is_directory: bool,
        expected_version: FileVersion,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileOperationResult {
    Version { version: FileVersion },
    Completed,
}

/// User-safe directory entry returned by the authenticated owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDirectoryEntry {
    pub path: SharedPath,
    pub is_directory: bool,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at_unix_ms: Option<u64>,
}

/// One bounded directory page. `next_cursor` is opaque to callers and valid
/// only for the same directory generation and authorization context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDirectoryListing {
    pub entries: Vec<FileDirectoryEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum FileDirectoryBrowserError {
    #[error("File directory browser capacity is exhausted")]
    Capacity,
    #[error("File directory request is invalid")]
    InvalidRequest,
    #[error("File directory request is unknown")]
    UnknownRequest,
    #[error("File directory response came from the wrong peer")]
    PeerMismatch,
}

impl FileDirectoryBrowserError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Capacity => "file_browse_limit",
            Self::InvalidRequest => "file_browse_invalid_request",
            Self::UnknownRequest => "file_browse_request_unknown",
            Self::PeerMismatch => "file_browse_peer_mismatch",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BrowserRequestHandle {
    pub(crate) request_id: [u8; 16],
}

#[derive(Debug)]
pub(crate) struct BrowserOutbound {
    pub(crate) peer: OriginPeer,
    pub(crate) actor_access_epoch: u64,
    pub(crate) frame: FileNetworkFrame,
}

struct PendingDirectoryRequest {
    peer: OriginPeer,
    path: SharedPath,
    limit: u32,
    deadline_unix_ms: u64,
    reply: oneshot::Sender<Result<FileDirectoryListing, String>>,
}

/// One bounded table of non-persistent directory requests.
pub(crate) struct FileNetworkBrowser {
    pending: BTreeMap<[u8; 16], PendingDirectoryRequest>,
    pending_operations: BTreeMap<[u8; 16], PendingFileOperation>,
    outbound: VecDeque<BrowserOutbound>,
    notify: Arc<Notify>,
}

struct PendingFileOperation {
    peer: OriginPeer,
    expected_version: bool,
    deadline_unix_ms: u64,
    reply: oneshot::Sender<Result<FileOperationResult, String>>,
}

impl Default for FileNetworkBrowser {
    fn default() -> Self {
        Self::new()
    }
}

impl FileNetworkBrowser {
    pub(crate) fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            pending_operations: BTreeMap::new(),
            outbound: VecDeque::new(),
            notify: Arc::new(Notify::new()),
        }
    }

    pub(crate) fn outbound_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    pub(crate) fn owns_request(&self, request_id: &[u8; 16]) -> bool {
        self.pending.contains_key(request_id) || self.pending_operations.contains_key(request_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_list(
        &mut self,
        peer: OriginPeer,
        actor_access_epoch: u64,
        share_id: FileShareId,
        path: SharedPath,
        limit: u32,
        cursor: Option<String>,
        now_unix_ms: u64,
        reply: &mut Option<oneshot::Sender<Result<FileDirectoryListing, String>>>,
    ) -> Result<BrowserRequestHandle, FileDirectoryBrowserError> {
        if actor_access_epoch == 0
            || limit == 0
            || limit > MAX_DIRECTORY_LIST_LIMIT
            || self.pending.len() + self.pending_operations.len()
                >= MAX_PENDING_FILE_DIRECTORY_BROWSERS
        {
            return Err(
                if self.pending.len() + self.pending_operations.len()
                    >= MAX_PENDING_FILE_DIRECTORY_BROWSERS
                {
                    FileDirectoryBrowserError::Capacity
                } else {
                    FileDirectoryBrowserError::InvalidRequest
                },
            );
        }

        let request_id = self.random_request_id()?;
        let request = FileNetworkRequest::ListDirectory {
            share_id,
            path: path.clone(),
            limit,
            cursor,
        };
        let frame = FileNetworkFrame::request(request_id, request)
            .map_err(|_| FileDirectoryBrowserError::InvalidRequest)?;
        let deadline_unix_ms = now_unix_ms.saturating_add(FILE_DIRECTORY_BROWSE_TTL_MS);
        let Some(reply) = reply.take() else {
            return Err(FileDirectoryBrowserError::InvalidRequest);
        };
        self.pending.insert(
            request_id,
            PendingDirectoryRequest {
                peer: peer.clone(),
                path,
                limit,
                deadline_unix_ms,
                reply,
            },
        );
        self.outbound.push_back(BrowserOutbound {
            peer,
            actor_access_epoch,
            frame,
        });
        self.notify.notify_one();
        Ok(BrowserRequestHandle { request_id })
    }

    pub(crate) fn pop_outbound(&mut self) -> Option<BrowserOutbound> {
        self.outbound.pop_front()
    }

    pub(crate) fn start_operation(
        &mut self,
        peer: OriginPeer,
        actor_access_epoch: u64,
        share_id: FileShareId,
        operation: FileOperation,
        now_unix_ms: u64,
        reply: &mut Option<oneshot::Sender<Result<FileOperationResult, String>>>,
    ) -> Result<BrowserRequestHandle, FileDirectoryBrowserError> {
        if actor_access_epoch == 0
            || self.pending_operations.len() + self.pending.len()
                >= MAX_PENDING_FILE_DIRECTORY_BROWSERS
        {
            return Err(
                if self.pending_operations.len() + self.pending.len()
                    >= MAX_PENDING_FILE_DIRECTORY_BROWSERS
                {
                    FileDirectoryBrowserError::Capacity
                } else {
                    FileDirectoryBrowserError::InvalidRequest
                },
            );
        }
        let (request, expected_version) = match operation {
            FileOperation::ReadVersion { path } => {
                let path = SharedPath::parse(path)
                    .map_err(|_| FileDirectoryBrowserError::InvalidRequest)?;
                (FileNetworkRequest::ReadVersion { share_id, path }, true)
            }
            FileOperation::CreateDirectory { path } => {
                let path = SharedPath::parse(path)
                    .map_err(|_| FileDirectoryBrowserError::InvalidRequest)?;
                (
                    FileNetworkRequest::CreateDirectory { share_id, path },
                    false,
                )
            }
            FileOperation::Rename {
                source,
                destination,
            } => {
                let source = SharedPath::parse(source)
                    .map_err(|_| FileDirectoryBrowserError::InvalidRequest)?;
                let destination = SharedPath::parse(destination)
                    .map_err(|_| FileDirectoryBrowserError::InvalidRequest)?;
                (
                    FileNetworkRequest::Rename {
                        share_id,
                        source,
                        destination,
                    },
                    false,
                )
            }
            FileOperation::Delete {
                path,
                is_directory,
                expected_version,
            } => {
                let path = SharedPath::parse(path)
                    .map_err(|_| FileDirectoryBrowserError::InvalidRequest)?;
                (
                    FileNetworkRequest::Delete {
                        share_id,
                        path,
                        is_directory,
                        expected_version,
                    },
                    false,
                )
            }
        };
        let request_id = self.random_request_id()?;
        let frame = FileNetworkFrame::request(request_id, request)
            .map_err(|_| FileDirectoryBrowserError::InvalidRequest)?;
        let Some(reply) = reply.take() else {
            return Err(FileDirectoryBrowserError::InvalidRequest);
        };
        self.pending_operations.insert(
            request_id,
            PendingFileOperation {
                peer: peer.clone(),
                expected_version,
                deadline_unix_ms: now_unix_ms.saturating_add(FILE_DIRECTORY_BROWSE_TTL_MS),
                reply,
            },
        );
        self.outbound.push_back(BrowserOutbound {
            peer,
            actor_access_epoch,
            frame,
        });
        self.notify.notify_one();
        Ok(BrowserRequestHandle { request_id })
    }

    pub(crate) fn fail_request(&mut self, request_id: &[u8; 16], code: &str) {
        if let Some(pending) = self.pending.remove(request_id) {
            let _ = pending.reply.send(Err(code.to_owned()));
            self.remove_queued_outbound(request_id);
            return;
        }
        if let Some(pending) = self.pending_operations.remove(request_id) {
            let _ = pending.reply.send(Err(code.to_owned()));
            self.remove_queued_outbound(request_id);
        }
    }

    pub(crate) fn handle_response(
        &mut self,
        peer: &OriginPeer,
        request_id: [u8; 16],
        response: FileNetworkResponse,
        now_unix_ms: u64,
    ) -> Result<(), FileDirectoryBrowserError> {
        // Do not rely on the expiry tick to race the response path: a response
        // observed at or after the absolute deadline fails closed immediately.
        self.expire(now_unix_ms);
        let Some(pending) = self.pending.get(&request_id) else {
            return self.handle_operation_response(peer, request_id, response, now_unix_ms);
        };
        if pending.peer != *peer {
            return Err(FileDirectoryBrowserError::PeerMismatch);
        }
        let Some(pending) = self.pending.remove(&request_id) else {
            return Err(FileDirectoryBrowserError::UnknownRequest);
        };
        self.remove_queued_outbound(&request_id);
        let result = directory_response(&pending, response);
        let _ = pending.reply.send(result);
        Ok(())
    }

    /// Expire one request at its absolute deadline. Late responses are rejected
    /// as unknown and cannot complete a newer request because IDs are random.
    pub(crate) fn expire(&mut self, now_unix_ms: u64) -> usize {
        let mut expired = self
            .pending
            .iter()
            .filter_map(|(request_id, pending)| {
                (now_unix_ms >= pending.deadline_unix_ms).then_some(*request_id)
            })
            .collect::<Vec<_>>();
        expired.extend(
            self.pending_operations
                .iter()
                .filter_map(|(request_id, pending)| {
                    (now_unix_ms >= pending.deadline_unix_ms).then_some(*request_id)
                }),
        );
        for request_id in &expired {
            self.fail_request(request_id, "file_browse_timeout");
        }
        expired.len()
    }

    fn handle_operation_response(
        &mut self,
        peer: &OriginPeer,
        request_id: [u8; 16],
        response: FileNetworkResponse,
        now_unix_ms: u64,
    ) -> Result<(), FileDirectoryBrowserError> {
        self.expire(now_unix_ms);
        let Some(pending) = self.pending_operations.get(&request_id) else {
            return Err(FileDirectoryBrowserError::UnknownRequest);
        };
        if pending.peer != *peer {
            return Err(FileDirectoryBrowserError::PeerMismatch);
        }
        let pending = self
            .pending_operations
            .remove(&request_id)
            .ok_or(FileDirectoryBrowserError::UnknownRequest)?;
        self.remove_queued_outbound(&request_id);
        let result = match response {
            FileNetworkResponse::Error { code, .. } => Err(code),
            FileNetworkResponse::Version { version } if pending.expected_version => {
                Ok(FileOperationResult::Version { version })
            }
            FileNetworkResponse::MutationCompleted if !pending.expected_version => {
                Ok(FileOperationResult::Completed)
            }
            _ => Err("file_operation_invalid_response".to_owned()),
        };
        let _ = pending.reply.send(result);
        Ok(())
    }

    fn remove_queued_outbound(&mut self, request_id: &[u8; 16]) {
        self.outbound.retain(|outbound| {
            !matches!(
                &outbound.frame,
                FileNetworkFrame::Request {
                    request_id: queued_id,
                    ..
                } if queued_id == request_id
            )
        });
    }

    fn random_request_id(&self) -> Result<[u8; 16], FileDirectoryBrowserError> {
        for _ in 0..8 {
            let mut request_id = [0u8; 16];
            getrandom::fill(&mut request_id)
                .map_err(|_| FileDirectoryBrowserError::InvalidRequest)?;
            if request_id != [0; 16]
                && !self.pending.contains_key(&request_id)
                && !self.pending_operations.contains_key(&request_id)
            {
                return Ok(request_id);
            }
        }
        Err(FileDirectoryBrowserError::InvalidRequest)
    }
}

fn directory_response(
    pending: &PendingDirectoryRequest,
    response: FileNetworkResponse,
) -> Result<FileDirectoryListing, String> {
    match response {
        FileNetworkResponse::Error { code, .. } => Err(code),
        FileNetworkResponse::DirectoryEntries {
            entries,
            next_cursor,
            truncated,
        } => {
            if entries.len() > pending.limit as usize
                || truncated != next_cursor.is_some()
                || next_cursor.as_deref().is_some_and(|cursor| {
                    cursor.is_empty()
                        || cursor.len() > MAX_FILE_NETWORK_DIRECTORY_CURSOR_LEN
                        || !cursor.bytes().all(|byte| byte.is_ascii_digit())
                })
            {
                return Err("file_browse_invalid_response".to_owned());
            }
            let mut previous: Option<&SharedPath> = None;
            for entry in &entries {
                if entry.path.parent().as_ref() != Some(&pending.path)
                    || entry.path == pending.path
                    || entry.is_directory && entry.size != 0
                    || previous.is_some_and(|previous| previous >= &entry.path)
                {
                    return Err("file_browse_invalid_response".to_owned());
                }
                previous = Some(&entry.path);
            }
            Ok(FileDirectoryListing {
                entries: entries.into_iter().map(directory_entry).collect(),
                next_cursor,
                truncated,
            })
        }
        _ => Err("file_browse_invalid_response".to_owned()),
    }
}

fn directory_entry(entry: FileNetworkDirectoryEntry) -> FileDirectoryEntry {
    FileDirectoryEntry {
        path: entry.path,
        is_directory: entry.is_directory,
        size: entry.size,
        modified_at_unix_ms: entry.modified_at_unix_ms,
    }
}
