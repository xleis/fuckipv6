//! File-share authorization, path, quota, and resumable-transfer contracts.
//!
//! This module performs no filesystem I/O. Platform adapters must still reject
//! symlink races atomically, write uploads to a temporary object, and rename it
//! into place only after the domain contract reports completion.
//!
//! Version one intentionally excludes synchronization, live mirroring, and
//! mounting a remote share as a local filesystem.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use unicode_casefold::UnicodeCaseFold;
use unicode_normalization::UnicodeNormalization;

use super::ids::{ContentHash, FileId, FileShareId, NetworkId, NodeId, OperationId, TransferId};
use super::permissions::{AccessContext, SubjectSelector};
use super::{DomainError, DomainResult};

pub const FILE_SHARE_SCHEMA_VERSION: u16 = 1;
pub const MAX_PORTABLE_PATH_BYTES: usize = 4_096;
pub const MAX_PORTABLE_COMPONENT_BYTES: usize = 255;
pub const MAX_TRANSFER_CHUNK_BYTES: u64 = 16 * 1024 * 1024;

/// A local-only reference to a directory selected by the node owner.
///
/// This type intentionally does not implement serialization. The real root
/// belongs in encrypted node-local configuration and must never enter network
/// events, audit records, generated schemas, or logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareRoot {
    local_reference: String,
}

impl ShareRoot {
    pub fn new(local_reference: impl Into<String>) -> DomainResult<Self> {
        let local_reference = local_reference.into();
        let bytes = local_reference.as_bytes();
        let absolute = local_reference.starts_with('/')
            || (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && matches!(bytes[2], b'/' | b'\\'));
        if !absolute
            || local_reference.contains('\0')
            || local_reference.len() > MAX_PORTABLE_PATH_BYTES
        {
            return Err(DomainError::invalid_value(
                "share root must be an absolute local path without NUL bytes",
            ));
        }
        Ok(Self { local_reference })
    }

    pub fn local_reference(&self) -> &str {
        &self.local_reference
    }
}

/// A portable path relative to a share root.
///
/// The empty string denotes the root. Paths use `/` on every platform.
/// Backslashes, drive/UNC prefixes, control or invisible formatting characters,
/// alternate data streams, empty components, `.`/`..`, trailing dots/spaces, and
/// reserved DOS device names are rejected rather than normalized. This keeps
/// every adapter on the same authorization decision.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema, Serialize, Deserialize,
)]
#[serde(try_from = "String")]
pub struct SharedPath(String);

impl SharedPath {
    pub fn root() -> Self {
        Self(String::new())
    }

    pub fn parse(value: impl Into<String>) -> DomainResult<Self> {
        let value = value.into();
        if value.len() > MAX_PORTABLE_PATH_BYTES {
            return Err(DomainError::invalid_value(
                "shared path must not exceed 4096 bytes",
            ));
        }
        if value.is_empty() {
            return Ok(Self::root());
        }
        if value.starts_with('/') || value.starts_with('\\') || value.contains('\\') {
            return Err(DomainError::invalid_value(
                "shared path must be relative and use '/' separators",
            ));
        }
        for component in value.split('/') {
            validate_component(component)?;
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|component| !component.is_empty())
    }

    /// Component-aware containment check using portable path identity. It never
    /// compares raw prefixes, so `docs` does not contain `docs-private`.
    ///
    /// Components are compared after canonical Unicode normalization and full
    /// case folding. This intentionally makes ACL prefixes conservative on
    /// case-sensitive filesystems: a deny for `private` also covers a Windows
    /// case variant such as `PRIVATE`, and canonically equivalent Unicode
    /// spellings resolve to the same authorization decision.
    pub fn is_same_or_descendant_of(&self, ancestor: &Self) -> bool {
        if ancestor.is_root() {
            return true;
        }
        let mut path_components = self.components();
        let mut ancestor_components = ancestor.components();
        loop {
            match (path_components.next(), ancestor_components.next()) {
                (Some(path), Some(ancestor)) => {
                    if portable_component_key(path) != portable_component_key(ancestor) {
                        return false;
                    }
                }
                (_, None) => return true,
                (None, Some(_)) => return false,
            }
        }
    }

    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        Some(Self(
            self.0
                .rsplit_once('/')
                .map_or_else(String::new, |(parent, _)| parent.to_owned()),
        ))
    }
}

impl TryFrom<String> for SharedPath {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<SharedPath> for String {
    fn from(value: SharedPath) -> Self {
        value.0
    }
}

fn validate_component(component: &str) -> DomainResult<()> {
    if component.is_empty() || component == "." || component == ".." {
        return Err(DomainError::invalid_value(
            "shared path must not contain empty, '.' or '..' components",
        ));
    }
    if component.len() > MAX_PORTABLE_COMPONENT_BYTES {
        return Err(DomainError::invalid_value(
            "shared path components must not exceed 255 bytes",
        ));
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(DomainError::invalid_value(
            "shared path components must not end with a dot or space",
        ));
    }
    if component.chars().any(|character| {
        character.is_control()
            || is_unsafe_format_character(character)
            || matches!(character, ':' | '/' | '\\')
    }) {
        return Err(DomainError::invalid_value(
            "shared path contains a platform-ambiguous, control, or invisible formatting character",
        ));
    }
    let stem = component.split('.').next().unwrap_or(component);
    let stem = stem.trim_end_matches([' ', '.']).to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        });
    if reserved {
        return Err(DomainError::invalid_value(
            "shared path uses a reserved platform device name",
        ));
    }
    Ok(())
}

/// Canonical, case-insensitive identity for one portable path component. The
/// original spelling remains intact for display, serialization and transfer
/// binding; only authorization comparisons use this key.
fn portable_component_key(component: &str) -> String {
    component.nfc().case_fold().nfc().collect()
}

fn is_unsafe_format_character(character: char) -> bool {
    matches!(
        character,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{070f}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FileShareMode {
    ReadOnly,
    ReadWrite,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FileAction {
    List,
    ReadMetadata,
    Download,
    Upload,
    CreateDirectory,
    Rename,
    Delete,
}

impl FileAction {
    pub const fn mutates(self) -> bool {
        matches!(
            self,
            Self::Upload | Self::CreateDirectory | Self::Rename | Self::Delete
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAclEffect {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileAclRule {
    pub id: String,
    pub subjects: BTreeSet<SubjectSelector>,
    pub path_prefix: SharedPath,
    pub actions: BTreeSet<FileAction>,
    pub effect: FileAclEffect,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileAcl {
    pub rules: Vec<FileAclRule>,
}

impl FileAcl {
    pub fn validate(&self, field: &str) -> DomainResult<()> {
        let mut ids = BTreeSet::new();
        for rule in &self.rules {
            if rule.id.trim().is_empty() || rule.id.len() > 128 || !ids.insert(rule.id.as_str()) {
                return Err(DomainError::invalid_value(format!(
                    "{field} contains an empty, oversized, or duplicate rule id"
                )));
            }
            if rule.subjects.is_empty() || rule.actions.is_empty() {
                return Err(DomainError::invalid_value(format!(
                    "{field} rules require at least one subject and action"
                )));
            }
        }
        Ok(())
    }

    fn layer_decision(
        &self,
        context: &AccessContext,
        path: &SharedPath,
        action: FileAction,
    ) -> FileLayerDecision {
        let mut allowed = false;
        for rule in &self.rules {
            let path_matches = path.is_same_or_descendant_of(&rule.path_prefix);
            let subject_matches = rule
                .subjects
                .iter()
                .any(|subject| subject_matches(subject, context));
            if path_matches && subject_matches && rule.actions.contains(&action) {
                match rule.effect {
                    FileAclEffect::Deny => return FileLayerDecision::Denied,
                    FileAclEffect::Allow => allowed = true,
                }
            }
        }
        if allowed {
            FileLayerDecision::Allowed
        } else {
            FileLayerDecision::NoAllow
        }
    }
}

fn subject_matches(subject: &SubjectSelector, context: &AccessContext) -> bool {
    match subject {
        SubjectSelector::AnyMember => context.membership_active,
        SubjectSelector::Role(role) => context.role == *role,
        SubjectSelector::Node(node_id) => context.actor == *node_id,
        SubjectSelector::Group(group_id) => context.groups.contains(group_id),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileLayerDecision {
    Allowed,
    Denied,
    NoAllow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAccessDenialCode {
    NetworkDisabled,
    MembershipInactive,
    CrossNetworkDenied,
    ReadOnlyShare,
    AclDenied,
    AclNoAllow,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileAccessDenial {
    pub code: FileAccessDenialCode,
    pub layer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileAccessRequest {
    pub path: SharedPath,
    pub action: FileAction,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileQuota {
    pub total_bytes: u64,
    pub per_member_bytes: u64,
    pub max_file_bytes: u64,
    pub max_entries: u64,
    pub reserve_bytes: u64,
    /// Process-wide transfer admission limit for this File share.
    pub max_concurrent_transfers: u32,
    /// Per-authenticated-member transfer admission limit.
    #[serde(default = "default_per_member_concurrency")]
    pub max_concurrent_transfers_per_member: u32,
    /// Per-target-directory transfer admission limit.
    #[serde(default = "default_per_directory_concurrency")]
    pub max_concurrent_transfers_per_directory: u32,
    /// Zero means unlimited. Enforcement is a shared token bucket whose burst
    /// is bounded by the maximum supported transfer chunk.
    pub max_bandwidth_kbps: u32,
}

impl Default for FileQuota {
    fn default() -> Self {
        Self {
            total_bytes: 10 * 1024 * 1024 * 1024,
            per_member_bytes: 2 * 1024 * 1024 * 1024,
            max_file_bytes: 1024 * 1024 * 1024,
            max_entries: 100_000,
            reserve_bytes: 256 * 1024 * 1024,
            max_concurrent_transfers: 4,
            max_concurrent_transfers_per_member: 2,
            max_concurrent_transfers_per_directory: 2,
            max_bandwidth_kbps: 0,
        }
    }
}

const fn default_per_member_concurrency() -> u32 {
    1
}

const fn default_per_directory_concurrency() -> u32 {
    1
}

impl FileQuota {
    pub fn validate(&self) -> DomainResult<()> {
        if self.total_bytes == 0
            || self.per_member_bytes > self.total_bytes
            || self.max_file_bytes > self.per_member_bytes
            || self.reserve_bytes >= self.total_bytes
            || self.max_entries == 0
            || self.max_concurrent_transfers == 0
            || self.max_concurrent_transfers_per_member == 0
            || self.max_concurrent_transfers_per_member > self.max_concurrent_transfers
            || self.max_concurrent_transfers_per_directory == 0
            || self.max_concurrent_transfers_per_directory > self.max_concurrent_transfers
        {
            return Err(DomainError::invalid_value("file quota is invalid"));
        }
        Ok(())
    }

    /// Check a prospective upload. `replaced_bytes` is non-zero only for a
    /// version-checked replacement.
    pub fn check_upload(
        &self,
        upload_bytes: u64,
        replaced_bytes: u64,
        usage: &FileQuotaUsage,
        concurrent_transfers: u32,
        member_concurrent_transfers: u32,
        directory_concurrent_transfers: u32,
    ) -> Result<(), FileQuotaError> {
        if upload_bytes > self.max_file_bytes {
            return Err(FileQuotaError::FileTooLarge);
        }
        if concurrent_transfers >= self.max_concurrent_transfers {
            return Err(FileQuotaError::ConcurrencyLimit);
        }
        if member_concurrent_transfers >= self.max_concurrent_transfers_per_member {
            return Err(FileQuotaError::MemberConcurrencyLimit);
        }
        if directory_concurrent_transfers >= self.max_concurrent_transfers_per_directory {
            return Err(FileQuotaError::DirectoryConcurrencyLimit);
        }
        if replaced_bytes == 0 && usage.entries >= self.max_entries {
            return Err(FileQuotaError::EntryLimit);
        }
        let growth = upload_bytes.saturating_sub(replaced_bytes);
        let member = usage
            .member_bytes
            .checked_add(growth)
            .ok_or(FileQuotaError::MemberQuotaExceeded)?;
        let total = usage
            .total_bytes
            .checked_add(growth)
            .ok_or(FileQuotaError::TotalQuotaExceeded)?;
        if member > self.per_member_bytes {
            return Err(FileQuotaError::MemberQuotaExceeded);
        }
        if total
            .checked_add(self.reserve_bytes)
            .is_none_or(|used| used > self.total_bytes)
        {
            return Err(FileQuotaError::TotalQuotaExceeded);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileQuotaUsage {
    pub total_bytes: u64,
    pub member_bytes: u64,
    pub entries: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileQuotaError {
    FileTooLarge,
    TotalQuotaExceeded,
    MemberQuotaExceeded,
    EntryLimit,
    ConcurrencyLimit,
    MemberConcurrencyLimit,
    DirectoryConcurrencyLimit,
    DiskSpaceReserved,
}

impl FileQuotaError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::FileTooLarge => "file_too_large",
            Self::TotalQuotaExceeded => "file_total_quota_exceeded",
            Self::MemberQuotaExceeded => "file_member_quota_exceeded",
            Self::EntryLimit => "file_entry_limit",
            Self::ConcurrencyLimit => "file_concurrency_limit",
            Self::MemberConcurrencyLimit => "file_member_concurrency_limit",
            Self::DirectoryConcurrencyLimit => "file_directory_concurrency_limit",
            Self::DiskSpaceReserved => "file_disk_space_reserved",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymlinkPolicy {
    /// Version-one default. Any symbolic link or reparse point is rejected.
    Reject,
    /// An adapter may follow a link only after proving both the pre-open and
    /// opened real paths stay below the selected root.
    AllowWithinRoot,
}

/// Proof that a platform adapter canonicalized a path immediately before and
/// after opening the object. A failed check must close the handle and deny.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileOpenValidation {
    pub policy: SymlinkPolicy,
    pub canonical_relative_path: SharedPath,
    pub before_open_inside_root: bool,
    pub after_open_inside_root: bool,
    pub symlink_followed: bool,
    pub validated_at_unix_ms: u64,
}

impl FileOpenValidation {
    pub fn permits_access(&self) -> bool {
        self.before_open_inside_root
            && self.after_open_inside_root
            && (!self.symlink_followed || self.policy == SymlinkPolicy::AllowWithinRoot)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConcurrentNamePolicy {
    /// Fail if the target name already exists.
    Reject,
    /// Apply only if the name and prior version remain unchanged.
    IfUnchanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileDeletePolicy {
    pub require_version_match: bool,
    pub allow_recursive_directory: bool,
}

impl Default for FileDeletePolicy {
    fn default() -> Self {
        Self {
            require_version_match: true,
            allow_recursive_directory: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileVersion {
    pub content_hash: ContentHash,
    pub size: u64,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileShare {
    pub schema_version: u16,
    pub id: FileShareId,
    pub network_id: NetworkId,
    pub owner: NodeId,
    pub display_name: String,
    pub mode: FileShareMode,
    pub revision: u64,
    pub network_acl: FileAcl,
    pub local_acl: FileAcl,
    pub quota: FileQuota,
    pub symlink_policy: SymlinkPolicy,
    pub concurrent_name_policy: ConcurrentNamePolicy,
    pub delete_policy: FileDeletePolicy,
    pub audit_enabled: bool,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

impl FileShare {
    pub fn validate(&self) -> DomainResult<()> {
        if self.schema_version != FILE_SHARE_SCHEMA_VERSION
            || self.display_name.trim().is_empty()
            || self.display_name.chars().count() > 128
            || self.revision == 0
            || !self.audit_enabled
            || self.updated_at_unix_ms < self.created_at_unix_ms
        {
            return Err(DomainError::invalid_value("file share is invalid"));
        }
        self.network_acl.validate("network_acl")?;
        self.local_acl.validate("local_acl")?;
        self.quota.validate()
    }

    /// Network and local ACLs are intersected, and either layer can veto. Network
    /// ownership or administrator role is not a file-content bypass.
    pub fn authorize(
        &self,
        request: &FileAccessRequest,
        context: &AccessContext,
        network_enabled: bool,
    ) -> Result<(), FileAccessDenial> {
        if !network_enabled {
            return Err(file_denial(
                FileAccessDenialCode::NetworkDisabled,
                "network",
            ));
        }
        if context.network_id != self.network_id {
            return Err(file_denial(
                FileAccessDenialCode::CrossNetworkDenied,
                "network",
            ));
        }
        if !context.membership_active {
            return Err(file_denial(
                FileAccessDenialCode::MembershipInactive,
                "membership",
            ));
        }
        if request.action.mutates() && self.mode == FileShareMode::ReadOnly {
            return Err(file_denial(FileAccessDenialCode::ReadOnlyShare, "share"));
        }
        for (layer, acl) in [
            ("network_acl", &self.network_acl),
            ("local_acl", &self.local_acl),
        ] {
            match acl.layer_decision(context, &request.path, request.action) {
                FileLayerDecision::Allowed => {}
                FileLayerDecision::Denied => {
                    return Err(file_denial(FileAccessDenialCode::AclDenied, layer));
                }
                FileLayerDecision::NoAllow => {
                    return Err(file_denial(FileAccessDenialCode::AclNoAllow, layer));
                }
            }
        }
        Ok(())
    }

    pub fn validate_delete(
        &self,
        request: &FileDeleteRequest,
        current_version: Option<&FileVersion>,
    ) -> Result<(), FileDeleteError> {
        if request.path.is_root() {
            return Err(FileDeleteError::RootCannotBeDeleted);
        }
        if self.delete_policy.require_version_match {
            let expected = request
                .expected_version
                .as_ref()
                .ok_or(FileDeleteError::VersionRequired)?;
            if current_version != Some(expected) {
                return Err(FileDeleteError::VersionMismatch);
            }
        } else if request.expected_version.is_some()
            && current_version != request.expected_version.as_ref()
        {
            return Err(FileDeleteError::VersionMismatch);
        }
        if request.is_directory
            && request.recursive
            && !self.delete_policy.allow_recursive_directory
        {
            return Err(FileDeleteError::RecursiveDeleteDisabled);
        }
        Ok(())
    }
}

fn file_denial(code: FileAccessDenialCode, layer: &str) -> FileAccessDenial {
    FileAccessDenial {
        code,
        layer: layer.to_owned(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileDeleteRequest {
    pub path: SharedPath,
    pub expected_version: Option<FileVersion>,
    pub is_directory: bool,
    pub recursive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileDeleteError {
    RootCannotBeDeleted,
    VersionRequired,
    VersionMismatch,
    RecursiveDeleteDisabled,
}

impl FileDeleteError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::RootCannotBeDeleted => "file_root_cannot_be_deleted",
            Self::VersionRequired => "file_delete_version_required",
            Self::VersionMismatch => "file_delete_version_mismatch",
            Self::RecursiveDeleteDisabled => "file_recursive_delete_disabled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Queued,
    Active,
    Paused,
    Verifying,
    Completed,
    Failed,
    Cancelled,
    Expired,
}

impl TransferState {
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::Expired
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct FileChunk {
    pub index: u32,
    pub offset: u64,
    pub length: u64,
    pub checksum: ContentHash,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TransferManifest {
    pub file_id: FileId,
    pub total_bytes: u64,
    pub chunk_size: u64,
    pub content_hash: ContentHash,
    pub chunks: Vec<FileChunk>,
}

impl TransferManifest {
    pub fn validate(&self) -> DomainResult<()> {
        if self.chunk_size == 0 || self.chunk_size > MAX_TRANSFER_CHUNK_BYTES {
            return Err(DomainError::invalid_value(
                "file transfer chunk size is outside the supported range",
            ));
        }
        let expected_count = if self.total_bytes == 0 {
            0
        } else {
            usize::try_from(self.total_bytes.div_ceil(self.chunk_size))
                .map_err(|_| DomainError::invalid_value("file transfer is too large"))?
        };
        if self.chunks.len() != expected_count {
            return Err(DomainError::invalid_value(
                "file transfer chunks do not cover the declared size",
            ));
        }
        let mut covered = 0_u64;
        for (expected_index, chunk) in self.chunks.iter().enumerate() {
            let index = u32::try_from(expected_index)
                .map_err(|_| DomainError::invalid_value("too many file transfer chunks"))?;
            let expected_offset = u64::from(index) * self.chunk_size;
            let expected_length = self
                .total_bytes
                .saturating_sub(expected_offset)
                .min(self.chunk_size);
            if chunk.index != index
                || chunk.offset != expected_offset
                || chunk.length != expected_length
                || chunk.length == 0
            {
                return Err(DomainError::invalid_value(
                    "file transfer chunks must be sequential, contiguous, and non-empty",
                ));
            }
            covered = covered.saturating_add(chunk.length);
        }
        if covered != self.total_bytes {
            return Err(DomainError::invalid_value(
                "file transfer chunk lengths do not sum to the declared size",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TransferBinding {
    pub transfer_id: TransferId,
    pub operation_id: OperationId,
    pub share_id: FileShareId,
    pub actor: NodeId,
    /// Membership access generation observed when the transfer was created.
    /// Suspension, exit, removal and safe undo advance the generation so an
    /// incomplete transfer can never resume against stale authorization.
    pub access_epoch: u64,
    pub path: SharedPath,
    pub direction: TransferDirection,
    /// Existing file version for download, or the version being replaced by an
    /// upload. New uploads use `None`.
    pub file_version: Option<FileVersion>,
    pub share_revision: u64,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct ResumeRequest {
    pub transfer_id: TransferId,
    pub operation_id: OperationId,
    pub share_id: FileShareId,
    pub actor: NodeId,
    pub access_epoch: u64,
    pub path: SharedPath,
    pub direction: TransferDirection,
    pub content_hash: ContentHash,
    pub share_revision: u64,
    /// The first manifest chunk the requester still needs. It may equal the
    /// manifest chunk count when the requester has every chunk but has not yet
    /// completed publication.
    pub resume_chunk_index: u32,
    /// Absolute byte offset inside `resume_chunk_index` at which the sender
    /// must resume. A completed transfer uses the manifest's total byte count.
    pub resume_offset: u64,
    /// Monotonic data-plane generation selected by the requester. Fragments
    /// from an older generation may still be in flight after a pause and must
    /// never be mixed with the resumed byte stream.
    pub resume_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileTransferError {
    InvalidManifest,
    Expired,
    PermissionRevoked,
    VersionChanged,
    BindingMismatch,
    InvalidState,
    ChunkOutOfRange,
    ChunkCorrupt,
    Incomplete,
    IntegrityMismatch,
}

impl FileTransferError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidManifest => "file_transfer_invalid_manifest",
            Self::Expired => "file_transfer_expired",
            Self::PermissionRevoked => "file_transfer_permission_revoked",
            Self::VersionChanged => "file_transfer_version_changed",
            Self::BindingMismatch => "file_transfer_binding_mismatch",
            Self::InvalidState => "file_transfer_invalid_state",
            Self::ChunkOutOfRange => "file_transfer_chunk_out_of_range",
            Self::ChunkCorrupt => "file_transfer_chunk_corrupt",
            Self::Incomplete => "file_transfer_incomplete",
            Self::IntegrityMismatch => "file_transfer_integrity_mismatch",
        }
    }
}

impl fmt::Display for FileTransferError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidManifest => "invalid transfer manifest",
            Self::Expired => "transfer resume window expired",
            Self::PermissionRevoked => "file permission was revoked",
            Self::VersionChanged => "file version changed",
            Self::BindingMismatch => "transfer resume binding does not match",
            Self::InvalidState => "transfer state does not allow this operation",
            Self::ChunkOutOfRange => "chunk is not part of the transfer manifest",
            Self::ChunkCorrupt => "chunk checksum or length does not match",
            Self::Incomplete => "not every declared chunk was received",
            Self::IntegrityMismatch => "assembled file hash or size does not match",
        })
    }
}

impl std::error::Error for FileTransferError {}

#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
pub struct TransferSession {
    pub binding: TransferBinding,
    pub manifest: TransferManifest,
    pub state: TransferState,
    received_chunks: BTreeMap<u32, ContentHash>,
    pub revision: u64,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

impl TransferSession {
    pub fn new(
        binding: TransferBinding,
        manifest: TransferManifest,
        now_unix_ms: u64,
    ) -> Result<Self, FileTransferError> {
        manifest
            .validate()
            .map_err(|_| FileTransferError::InvalidManifest)?;
        if binding.share_revision == 0
            || binding.access_epoch == 0
            || now_unix_ms >= binding.expires_at_unix_ms
        {
            return Err(FileTransferError::InvalidManifest);
        }
        if binding.direction == TransferDirection::Download
            && binding.file_version.as_ref().is_none_or(|version| {
                version.content_hash != manifest.content_hash
                    || version.size != manifest.total_bytes
            })
        {
            return Err(FileTransferError::InvalidManifest);
        }
        Ok(Self {
            binding,
            manifest,
            state: TransferState::Queued,
            received_chunks: BTreeMap::new(),
            revision: 1,
            created_at_unix_ms: now_unix_ms,
            updated_at_unix_ms: now_unix_ms,
        })
    }

    pub fn received_chunk_count(&self) -> usize {
        self.received_chunks.len()
    }

    pub fn has_received_chunk(&self, index: u32) -> bool {
        self.received_chunks.contains_key(&index)
    }

    pub fn resume(
        &mut self,
        request: &ResumeRequest,
        current_file_version: Option<&FileVersion>,
        current_share_revision: u64,
        authorized: bool,
        current_access_epoch: u64,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferError> {
        if now_unix_ms >= self.binding.expires_at_unix_ms {
            self.state = TransferState::Expired;
            return Err(FileTransferError::Expired);
        }
        if !authorized
            || current_access_epoch != self.binding.access_epoch
            || request.access_epoch != self.binding.access_epoch
        {
            self.state = TransferState::Cancelled;
            return Err(FileTransferError::PermissionRevoked);
        }
        if request.transfer_id != self.binding.transfer_id
            || request.operation_id != self.binding.operation_id
            || request.share_id != self.binding.share_id
            || request.actor != self.binding.actor
            || request.path != self.binding.path
            || request.direction != self.binding.direction
            || request.content_hash != self.manifest.content_hash
            || request.share_revision != self.binding.share_revision
            || current_share_revision != self.binding.share_revision
        {
            return Err(FileTransferError::BindingMismatch);
        }
        if current_file_version != self.binding.file_version.as_ref() {
            return Err(FileTransferError::VersionChanged);
        }
        if !matches!(self.state, TransferState::Queued | TransferState::Paused) {
            return Err(FileTransferError::InvalidState);
        }
        self.transition(TransferState::Active, now_unix_ms);
        Ok(())
    }

    pub fn pause(&mut self, now_unix_ms: u64) -> Result<(), FileTransferError> {
        if self.state != TransferState::Active {
            return Err(FileTransferError::InvalidState);
        }
        self.transition(TransferState::Paused, now_unix_ms);
        Ok(())
    }

    pub fn cancel(&mut self, now_unix_ms: u64) -> Result<(), FileTransferError> {
        if self.state.is_terminal() {
            return Err(FileTransferError::InvalidState);
        }
        self.transition(TransferState::Cancelled, now_unix_ms);
        Ok(())
    }

    pub fn expire(&mut self, now_unix_ms: u64) -> Result<(), FileTransferError> {
        if self.state.is_terminal() {
            return Err(FileTransferError::InvalidState);
        }
        self.transition(TransferState::Expired, now_unix_ms);
        Ok(())
    }

    pub fn fail(&mut self, now_unix_ms: u64) -> Result<(), FileTransferError> {
        if self.state.is_terminal() {
            return Err(FileTransferError::InvalidState);
        }
        self.transition(TransferState::Failed, now_unix_ms);
        Ok(())
    }

    /// Record a chunk after checking its manifest range and digest. Replaying
    /// the same chunk is idempotent; different bytes for a received index are
    /// rejected.
    pub fn record_chunk(
        &mut self,
        index: u32,
        bytes: &[u8],
        now_unix_ms: u64,
    ) -> Result<(), FileTransferError> {
        if self.state != TransferState::Active {
            return Err(FileTransferError::InvalidState);
        }
        let chunk = self
            .manifest
            .chunks
            .get(index as usize)
            .filter(|chunk| chunk.index == index)
            .ok_or(FileTransferError::ChunkOutOfRange)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != chunk.length {
            return Err(FileTransferError::ChunkCorrupt);
        }
        let digest = ContentHash::from_bytes(bytes);
        if digest != chunk.checksum {
            return Err(FileTransferError::ChunkCorrupt);
        }
        if let Some(existing) = self.received_chunks.get(&index) {
            return if existing == &digest {
                Ok(())
            } else {
                Err(FileTransferError::ChunkCorrupt)
            };
        }
        self.received_chunks.insert(index, digest);
        self.revision = self.revision.saturating_add(1);
        self.updated_at_unix_ms = now_unix_ms;
        Ok(())
    }

    /// Rewind the sender-side bookkeeping to the first chunk the peer still
    /// needs after a pause. No file data is discarded; callers must reopen and
    /// rebuild their streaming digest from the committed chunk prefix.
    pub fn rewind_received_chunks_from(
        &mut self,
        index: u32,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferError> {
        if self.state != TransferState::Active {
            return Err(FileTransferError::InvalidState);
        }
        if index as usize > self.manifest.chunks.len() {
            return Err(FileTransferError::ChunkOutOfRange);
        }
        let removed = self.received_chunks.split_off(&index);
        if !removed.is_empty() {
            self.revision = self.revision.saturating_add(1);
            self.updated_at_unix_ms = now_unix_ms;
        }
        Ok(())
    }

    /// Verify all chunks and the assembled object before the adapter atomically
    /// renames the temporary object into its final path.
    pub fn verify_and_complete(
        &mut self,
        assembled_bytes: &[u8],
        now_unix_ms: u64,
    ) -> Result<(), FileTransferError> {
        let content_hash = ContentHash::from_bytes(assembled_bytes);
        let assembled_bytes = u64::try_from(assembled_bytes.len()).unwrap_or(u64::MAX);
        self.verify_and_complete_digest(assembled_bytes, &content_hash, now_unix_ms)
    }

    /// Verify completion from a streaming digest without requiring the adapter
    /// to hold the entire object in memory. The same chunk, size and digest
    /// checks as [`Self::verify_and_complete`] still apply.
    pub fn verify_and_complete_digest(
        &mut self,
        assembled_bytes: u64,
        content_hash: &ContentHash,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferError> {
        self.verify_digest(assembled_bytes, content_hash, now_unix_ms)?;
        self.complete_verified(now_unix_ms)
    }

    /// Verify a complete staged object and leave the session in `Verifying`.
    /// The adapter calls this before atomic publication, then promotes the
    /// session to `Completed` only after publication succeeds.
    pub fn verify_digest(
        &mut self,
        assembled_bytes: u64,
        content_hash: &ContentHash,
        now_unix_ms: u64,
    ) -> Result<(), FileTransferError> {
        if self.state != TransferState::Active {
            return Err(FileTransferError::InvalidState);
        }
        if self.received_chunks.len() != self.manifest.chunks.len() {
            return Err(FileTransferError::Incomplete);
        }
        self.state = TransferState::Verifying;
        if assembled_bytes != self.manifest.total_bytes
            || content_hash != &self.manifest.content_hash
        {
            self.transition(TransferState::Failed, now_unix_ms);
            return Err(FileTransferError::IntegrityMismatch);
        }
        Ok(())
    }

    /// Promote a successfully verified transfer after its final destination is
    /// durable. Calling this before `verify_digest` fails closed.
    pub fn complete_verified(&mut self, now_unix_ms: u64) -> Result<(), FileTransferError> {
        if self.state != TransferState::Verifying {
            return Err(FileTransferError::InvalidState);
        }
        self.transition(TransferState::Completed, now_unix_ms);
        Ok(())
    }

    fn transition(&mut self, state: TransferState, now_unix_ms: u64) {
        self.state = state;
        self.revision = self.revision.saturating_add(1);
        self.updated_at_unix_ms = now_unix_ms;
    }
}
