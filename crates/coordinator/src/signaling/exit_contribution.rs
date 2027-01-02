use super::coordinator_candidates::{CoordinatorCandidateStore, GovernancePermit};
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use fuckipv6_common::domain::{
    AuditEntry, AuditId, AuditLog, AuditOutcome, ContentHash,
    ExitContributionAuthorizationSnapshot, ExitContributionMode, ExitContributionRequest,
    ExitContributionRequestId, ExitContributionRequestState, ExitContributionReviewAction,
    NetworkId, NetworkRecord, NodeId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const EXIT_CONTRIBUTION_REQUEST_FILE_SCHEMA_VERSION: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExitContributionRequestFile {
    schema_version: u16,
    #[serde(default)]
    requests: BTreeMap<ExitContributionRequestId, ExitContributionRequest>,
    #[serde(default)]
    audit_log: AuditLog,
}

impl Default for ExitContributionRequestFile {
    fn default() -> Self {
        Self {
            schema_version: EXIT_CONTRIBUTION_REQUEST_FILE_SCHEMA_VERSION,
            requests: BTreeMap::new(),
            audit_log: AuditLog::default(),
        }
    }
}

impl ExitContributionRequestFile {
    fn validate(&self) -> Result<()> {
        if self.schema_version != EXIT_CONTRIBUTION_REQUEST_FILE_SCHEMA_VERSION {
            bail!("unsupported exit contribution request file schema version");
        }
        for (request_id, request) in &self.requests {
            if request.request_id != *request_id {
                bail!("exit contribution request map key does not match request id");
            }
            request.validate()?;
        }
        for entry in self.audit_log.entries() {
            entry.validate()?;
        }
        Ok(())
    }

    fn expire_and_reconcile(
        &mut self,
        record: &NetworkRecord,
        terms_hash: &ContentHash,
        now_unix_ms: u64,
    ) -> Result<()> {
        let audit_log = &mut self.audit_log;
        for request in self.requests.values_mut() {
            if let Some(change) = request.expire(now_unix_ms)? {
                append_request_audit(
                    audit_log,
                    &request.node_id,
                    "network.exit_contribution.expire",
                    "exit contribution request expired",
                    change.previous_state,
                    &change.request,
                    now_unix_ms,
                )?;
                *request = change.request;
            }
            if let Some(change) =
                request.reconcile_policy(record.policy_revision, terms_hash, now_unix_ms)?
            {
                append_request_audit(
                    audit_log,
                    &record.owner,
                    "network.exit_contribution.supersede",
                    "exit contribution request superseded",
                    change.previous_state,
                    &change.request,
                    now_unix_ms,
                )?;
                *request = change.request;
            }
        }
        Ok(())
    }
}

/// Durable Coordinator authority for approval-gated Exit contribution.
///
/// Every operation reloads the trusted network record and reconciles pending or
/// approved authority against its current policy revision and membership terms.
/// The process mutex and file lock cover the complete read-modify-write
/// transaction; persistence failure leaves the previous file untouched.
pub struct ExitContributionRequestStore {
    path: PathBuf,
    network_record_path: PathBuf,
    coordinator_candidate_store: Option<Arc<CoordinatorCandidateStore>>,
    process_lock: Mutex<()>,
}

impl ExitContributionRequestStore {
    pub fn new(path: impl Into<PathBuf>, network_record_path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            network_record_path: network_record_path.into(),
            coordinator_candidate_store: None,
            process_lock: Mutex::new(()),
        }
    }

    pub fn with_coordinator_candidate_store(
        mut self,
        store: Arc<CoordinatorCandidateStore>,
    ) -> Self {
        self.coordinator_candidate_store = Some(store);
        self
    }

    fn with_governance_allowed<T>(
        &self,
        network_id: &NetworkId,
        now_unix_ms: u64,
        write: impl FnOnce(Option<&GovernancePermit<'_>>) -> Result<T>,
    ) -> Result<T> {
        if let Some(store) = &self.coordinator_candidate_store {
            store.with_governance_allowed(network_id, now_unix_ms, |permit| write(Some(permit)))
        } else {
            write(None)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        &self,
        expected_network_id: &NetworkId,
        requester: &NodeId,
        request_id: ExitContributionRequestId,
        expected_policy_revision: u64,
        expected_terms_hash: fuckipv6_common::domain::ContentHash,
        requested_bandwidth_kbps: Option<u64>,
        requested_traffic_quota_bytes: Option<u64>,
        now_unix_ms: u64,
    ) -> Result<ExitContributionRequest> {
        self.with_governance_allowed(expected_network_id, now_unix_ms, |_| {
            self.transaction(
                expected_network_id,
                now_unix_ms,
                |file, record, terms_hash| {
                    if !record.members.contains(requester) {
                        bail!("exit_contribution.error.member_required");
                    }
                    if record.exit_contribution_mode != ExitContributionMode::ApprovalRequired {
                        bail!("exit_contribution.error.mode_not_allowed");
                    }
                    if expected_policy_revision != record.policy_revision
                        || expected_terms_hash != *terms_hash
                    {
                        bail!("exit_contribution.error.stale_policy");
                    }
                    if let Some(existing) = file.requests.get(&request_id) {
                        if existing.network_id == *expected_network_id
                            && existing.node_id == *requester
                            && existing.policy_revision == expected_policy_revision
                            && existing.terms_hash == expected_terms_hash
                        {
                            return Ok(existing.clone());
                        }
                        bail!("exit_contribution.error.request_id_collision");
                    }
                    if file.requests.values().any(|request| {
                        request.network_id == *expected_network_id
                            && request.node_id == *requester
                            && matches!(
                            request.state,
                            fuckipv6_common::domain::ExitContributionRequestState::Pending
                                | fuckipv6_common::domain::ExitContributionRequestState::Approved
                        )
                    }) {
                        bail!("exit_contribution.error.active_request_exists");
                    }
                    let request = ExitContributionRequest::submit(
                        request_id.clone(),
                        expected_network_id.clone(),
                        requester.clone(),
                        expected_policy_revision,
                        expected_terms_hash,
                        requested_bandwidth_kbps,
                        requested_traffic_quota_bytes,
                        now_unix_ms,
                    )?;
                    append_request_audit(
                        &mut file.audit_log,
                        requester,
                        "network.exit_contribution.submit",
                        "exit contribution request submitted",
                        ExitContributionRequestState::Pending,
                        &request,
                        now_unix_ms,
                    )?;
                    file.requests.insert(request_id, request.clone());
                    Ok(request)
                },
            )
        })
    }

    /// Reviewers see the full network request ledger. Ordinary members only see
    /// their own requests; non-members receive a fail-closed permission error.
    pub fn list(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        now_unix_ms: u64,
    ) -> Result<Vec<ExitContributionRequest>> {
        self.transaction(network_id, now_unix_ms, |file, record, _| {
            let reviewer = record.owner == *actor || record.administrators.contains(actor);
            if !reviewer && !record.members.contains(actor) {
                bail!("exit_contribution.error.permission_denied");
            }
            let mut requests = file
                .requests
                .values()
                .filter(|request| {
                    request.network_id == *network_id && (reviewer || request.node_id == *actor)
                })
                .cloned()
                .collect::<Vec<_>>();
            requests.sort_by(|left, right| {
                right
                    .updated_at_unix_ms
                    .cmp(&left.updated_at_unix_ms)
                    .then_with(|| left.request_id.cmp(&right.request_id))
            });
            Ok(requests)
        })
    }

    pub fn status(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        request_id: &ExitContributionRequestId,
        now_unix_ms: u64,
    ) -> Result<ExitContributionRequest> {
        self.transaction(network_id, now_unix_ms, |file, record, _| {
            let reviewer = record.owner == *actor || record.administrators.contains(actor);
            let request = file
                .requests
                .get(request_id)
                .context("exit_contribution.error.request_not_found")?;
            if request.network_id != *network_id {
                bail!("exit_contribution.error.request_not_found");
            }
            if !reviewer && request.node_id != *actor {
                bail!("exit_contribution.error.permission_denied");
            }
            Ok(request.clone())
        })
    }

    /// Return the sanitized authorization evidence visible to every current
    /// network member. Only the newest state per node is projected so a stale
    /// terminal request cannot overwrite newer approval authority.
    pub fn authorization_snapshots(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        now_unix_ms: u64,
    ) -> Result<Vec<ExitContributionAuthorizationSnapshot>> {
        self.transaction(network_id, now_unix_ms, |file, record, _| {
            if !record.members.contains(actor) {
                bail!("exit_contribution.error.permission_denied");
            }
            let mut latest = BTreeMap::<NodeId, &ExitContributionRequest>::new();
            for request in file.requests.values().filter(|request| {
                request.network_id == *network_id && record.members.contains(&request.node_id)
            }) {
                let replace = latest.get(&request.node_id).is_none_or(|current| {
                    (
                        request.updated_at_unix_ms,
                        request.revision,
                        &request.request_id,
                    ) > (
                        current.updated_at_unix_ms,
                        current.revision,
                        &current.request_id,
                    )
                });
                if replace {
                    latest.insert(request.node_id.clone(), request);
                }
            }
            Ok(latest
                .into_values()
                .map(ExitContributionRequest::authorization_snapshot)
                .collect())
        })
    }

    /// Read the trusted roster for authenticated availability observations.
    pub(crate) fn network_record(&self, network_id: &NetworkId) -> Result<NetworkRecord> {
        read_network_record(&self.network_record_path, network_id)
    }

    /// Return the immutable, sanitized contribution governance ledger.
    pub fn audit_entries(&self) -> Result<Vec<AuditEntry>> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("无法创建 Exit 贡献申请目录: {}", parent.display()))?;
        }
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("exit contribution request store lock is poisoned"))?;
        let lock_path = self.path.with_extension("json.lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("无法打开 Exit 贡献申请锁: {}", lock_path.display()))?;
        lock.lock_exclusive()
            .with_context(|| format!("无法锁定 Exit 贡献申请存储: {}", lock_path.display()))?;
        let entries = self
            .load_unlocked()
            .map(|file| file.audit_log.entries().to_vec());
        let _ = FileExt::unlock(&lock);
        entries
    }

    #[allow(clippy::too_many_arguments)]
    pub fn review(
        &self,
        network_id: &NetworkId,
        reviewer: &NodeId,
        request_id: &ExitContributionRequestId,
        expected_revision: u64,
        action: ExitContributionReviewAction,
        decision_reason_code: Option<String>,
        now_unix_ms: u64,
    ) -> Result<ExitContributionRequest> {
        self.with_governance_allowed(network_id, now_unix_ms, |_| {
            self.transaction(network_id, now_unix_ms, |file, record, _| {
                if record.owner != *reviewer && !record.administrators.contains(reviewer) {
                    bail!("exit_contribution.error.reviewer_required");
                }
                if record.exit_contribution_mode != ExitContributionMode::ApprovalRequired {
                    bail!("exit_contribution.error.mode_not_allowed");
                }
                let request = file
                    .requests
                    .get_mut(request_id)
                    .context("exit_contribution.error.request_not_found")?;
                if request.network_id != *network_id {
                    bail!("exit_contribution.error.request_not_found");
                }
                if request.node_id == *reviewer {
                    bail!("exit_contribution.error.self_review_forbidden");
                }
                let change = request.review(
                    reviewer.clone(),
                    expected_revision,
                    action,
                    decision_reason_code,
                    now_unix_ms,
                )?;
                append_request_audit(
                    &mut file.audit_log,
                    reviewer,
                    "network.exit_contribution.review",
                    "exit contribution request reviewed",
                    change.previous_state,
                    &change.request,
                    now_unix_ms,
                )?;
                *request = change.request.clone();
                Ok(change.request)
            })
        })
    }

    pub fn withdraw(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        request_id: &ExitContributionRequestId,
        expected_revision: u64,
        now_unix_ms: u64,
    ) -> Result<ExitContributionRequest> {
        self.with_governance_allowed(network_id, now_unix_ms, |_| {
            self.transaction(network_id, now_unix_ms, |file, _, _| {
                let request = file
                    .requests
                    .get_mut(request_id)
                    .context("exit_contribution.error.request_not_found")?;
                if request.network_id != *network_id {
                    bail!("exit_contribution.error.request_not_found");
                }
                let change = request.withdraw(actor, expected_revision, now_unix_ms)?;
                append_request_audit(
                    &mut file.audit_log,
                    actor,
                    "network.exit_contribution.withdraw",
                    "exit contribution request withdrawn",
                    change.previous_state,
                    &change.request,
                    now_unix_ms,
                )?;
                *request = change.request.clone();
                Ok(change.request)
            })
        })
    }

    fn transaction<T>(
        &self,
        expected_network_id: &NetworkId,
        now_unix_ms: u64,
        mutate: impl FnOnce(
            &mut ExitContributionRequestFile,
            &NetworkRecord,
            &fuckipv6_common::domain::ContentHash,
        ) -> Result<T>,
    ) -> Result<T> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("exit contribution request store lock is poisoned"))?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("无法创建 Exit 贡献申请目录: {}", parent.display()))?;
        }
        let lock_path = self.path.with_extension("json.lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("无法打开 Exit 贡献申请锁: {}", lock_path.display()))?;
        lock.lock_exclusive()
            .with_context(|| format!("无法锁定 Exit 贡献申请存储: {}", lock_path.display()))?;
        let result = self.transaction_locked(expected_network_id, now_unix_ms, mutate);
        let _ = FileExt::unlock(&lock);
        result
    }

    fn transaction_locked<T>(
        &self,
        expected_network_id: &NetworkId,
        now_unix_ms: u64,
        mutate: impl FnOnce(
            &mut ExitContributionRequestFile,
            &NetworkRecord,
            &fuckipv6_common::domain::ContentHash,
        ) -> Result<T>,
    ) -> Result<T> {
        let record = read_network_record(&self.network_record_path, expected_network_id)?;
        let terms_hash = record
            .membership_terms()
            .content_hash()
            .context("Exit 贡献成员条款内容哈希失败")?;
        let mut candidate = self.load_unlocked()?;
        let before = serde_json::to_vec(&candidate).ok();
        candidate.expire_and_reconcile(&record, &terms_hash, now_unix_ms)?;
        let result = mutate(&mut candidate, &record, &terms_hash)?;
        candidate.validate()?;
        let after = serde_json::to_vec(&candidate).ok();
        if before != after || !self.path.exists() {
            self.persist(&candidate)?;
        }
        Ok(result)
    }

    fn load_unlocked(&self) -> Result<ExitContributionRequestFile> {
        if !self.path.exists() {
            return Ok(ExitContributionRequestFile::default());
        }
        let content = std::fs::read_to_string(&self.path)
            .with_context(|| format!("无法读取 Exit 贡献申请存储: {}", self.path.display()))?;
        let file: ExitContributionRequestFile = serde_json::from_str(&content)
            .with_context(|| format!("无法解析 Exit 贡献申请存储: {}", self.path.display()))?;
        file.validate()?;
        Ok(file)
    }

    fn persist(&self, file: &ExitContributionRequestFile) -> Result<()> {
        file.validate()?;
        let content = serde_json::to_vec_pretty(file).context("无法序列化 Exit 贡献申请存储")?;
        let temporary = self
            .path
            .with_extension(format!("json.tmp-{}", std::process::id()));
        {
            let mut output = File::create(&temporary).with_context(|| {
                format!("无法创建 Exit 贡献申请临时文件: {}", temporary.display())
            })?;
            output.write_all(&content).with_context(|| {
                format!("无法写入 Exit 贡献申请临时文件: {}", temporary.display())
            })?;
            output.sync_all().with_context(|| {
                format!("无法同步 Exit 贡献申请临时文件: {}", temporary.display())
            })?;
        }
        if let Err(error) = std::fs::rename(&temporary, &self.path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error)
                .with_context(|| format!("无法替换 Exit 贡献申请存储: {}", self.path.display()));
        }
        if let Some(parent) = self.path.parent() {
            let directory = File::open(parent)
                .with_context(|| format!("无法打开 Exit 贡献申请目录: {}", parent.display()))?;
            directory
                .sync_all()
                .with_context(|| format!("无法同步 Exit 贡献申请目录: {}", parent.display()))?;
        }
        Ok(())
    }
}

fn append_request_audit(
    audit_log: &mut AuditLog,
    actor: &NodeId,
    action: &str,
    summary: &str,
    previous_state: ExitContributionRequestState,
    request: &ExitContributionRequest,
    now_unix_ms: u64,
) -> Result<()> {
    let seed = format!(
        "exit-contribution-audit:{}:{}:{}:{}",
        request.network_id, request.request_id, action, request.revision
    );
    let mut details = BTreeMap::from([
        ("request_id".into(), request.request_id.to_string()),
        ("requested_node_id".into(), request.node_id.to_string()),
        (
            "policy_revision".into(),
            request.policy_revision.to_string(),
        ),
        ("terms_hash".into(), request.terms_hash.as_str().to_string()),
        (
            "previous_state".into(),
            request_state_code(previous_state).into(),
        ),
        ("state".into(), request_state_code(request.state).into()),
        ("revision".into(), request.revision.to_string()),
    ]);
    if let Some(reason) = request.decision_reason_code.as_deref() {
        details.insert("decision_reason_code".into(), reason.to_string());
    }
    audit_log.append(AuditEntry {
        audit_id: AuditId::from_public_key(seed.as_bytes()),
        operation_id: None,
        actor: actor.clone(),
        network_id: Some(request.network_id.clone()),
        action: action.into(),
        resource: format!(
            "network/{}/exit-contribution/{}",
            request.network_id, request.request_id
        ),
        outcome: AuditOutcome::Succeeded,
        occurred_at_unix_ms: now_unix_ms,
        summary: summary.into(),
        details,
        sensitive_keys: Default::default(),
    })?;
    Ok(())
}

const fn request_state_code(state: ExitContributionRequestState) -> &'static str {
    match state {
        ExitContributionRequestState::Pending => "pending",
        ExitContributionRequestState::Approved => "approved",
        ExitContributionRequestState::Rejected => "rejected",
        ExitContributionRequestState::Withdrawn => "withdrawn",
        ExitContributionRequestState::Expired => "expired",
        ExitContributionRequestState::Superseded => "superseded",
    }
}

fn read_network_record(path: &Path, expected_network_id: &NetworkId) -> Result<NetworkRecord> {
    let lock = lock_profile_shared(path)?;
    let result = (|| {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("无法读取 Exit 贡献授权网络资料: {}", path.display()))?;
        let record: NetworkRecord = serde_json::from_str(&content)
            .with_context(|| format!("无法解析 Exit 贡献授权网络资料: {}", path.display()))?;
        record.validate().context("Exit 贡献授权网络资料校验失败")?;
        if record.network_id != *expected_network_id {
            bail!("Exit 贡献申请网络与 owner 网络资料不一致");
        }
        Ok(record)
    })();
    let _ = FileExt::unlock(&lock);
    result
}

fn lock_profile_shared(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("无法创建网络资料目录: {}", parent.display()))?;
    }
    let lock_path = path.with_file_name(".profile.lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("无法打开网络资料锁: {}", lock_path.display()))?;
    lock.lock_shared()
        .with_context(|| format!("无法锁定网络资料: {}", lock_path.display()))?;
    Ok(lock)
}
