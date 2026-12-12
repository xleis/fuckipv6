use anyhow::{bail, Context, Result};
use fs2::FileExt;
use fuckipv6_common::domain::{
    JoinRequest, JoinRequestId, JoinRequestReviewAction, JoinRequestState, NetworkId,
    NetworkJoinMode, NetworkRecord, NodeId,
};
use fuckipv6_common::{Identity, JoinRequestBatchReviewItem, JoinRequestReviewResult};

use super::coordinator_candidates::{CoordinatorCandidateStore, GovernancePermit};
use super::member_lifecycle::MemberLifecycleStore;
use super::{read_optional_file, restore_file_if_current, rollback_error};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const JOIN_REQUEST_FILE_SCHEMA_VERSION: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinRequestFile {
    schema_version: u16,
    #[serde(default)]
    requests: BTreeMap<JoinRequestId, JoinRequest>,
    #[serde(default)]
    accepted_members: BTreeSet<NodeId>,
}

impl Default for JoinRequestFile {
    fn default() -> Self {
        Self {
            schema_version: JOIN_REQUEST_FILE_SCHEMA_VERSION,
            requests: BTreeMap::new(),
            accepted_members: BTreeSet::new(),
        }
    }
}

impl JoinRequestFile {
    fn validate(&self) -> Result<()> {
        if self.schema_version != JOIN_REQUEST_FILE_SCHEMA_VERSION {
            bail!("unsupported join request file schema version");
        }
        let approved = self
            .requests
            .values()
            .filter(|request| request.state == JoinRequestState::Approved)
            .map(|request| request.applicant.node_id.clone())
            .collect::<BTreeSet<_>>();
        for (request_id, request) in &self.requests {
            if request.request_id != *request_id {
                bail!("join request map key does not match request id");
            }
            request.validate()?;
        }
        if approved != self.accepted_members {
            bail!("approved requests and accepted members are inconsistent");
        }
        Ok(())
    }

    fn expire_and_scrub(&mut self, now_unix_ms: u64) -> Result<bool> {
        let mut changed = false;
        for request in self.requests.values_mut() {
            changed |= request.expire_if_due(now_unix_ms)?;
            changed |= request.scrub_expired_reason(now_unix_ms);
        }
        Ok(changed)
    }
}

#[derive(Debug, Clone)]
struct NetworkRoster {
    owner: NodeId,
    administrators: BTreeSet<NodeId>,
}

impl NetworkRoster {
    fn is_reviewer(&self, actor: &NodeId) -> bool {
        self.owner == *actor || self.administrators.contains(actor)
    }
}

/// Durable, atomic approval-request store owned by one Coordinator.
///
/// The file lock covers the complete read-modify-write transaction. A batch is
/// validated and written once before its lifecycle effects run. If a later
/// effect fails, the request file is restored. Retrying replays completed
/// effects through their stable idempotency keys and continues the batch.
/// Roster data is re-read for every authorization and review so demoting an
/// administrator takes effect immediately.
pub struct JoinRequestStore {
    path: PathBuf,
    network_record_path: Option<PathBuf>,
    fallback_owner: Option<NodeId>,
    fallback_administrators: BTreeSet<NodeId>,
    member_lifecycle_store: Option<Arc<MemberLifecycleStore>>,
    coordinator_candidate_store: Option<Arc<CoordinatorCandidateStore>>,
    process_lock: Mutex<()>,
}

impl JoinRequestStore {
    pub fn new(
        path: impl Into<PathBuf>,
        network_record_path: Option<PathBuf>,
        owner_node_id: Option<String>,
        administrator_node_ids: Vec<String>,
    ) -> Result<Self> {
        let fallback_owner = owner_node_id
            .map(NodeId::parse)
            .transpose()
            .context("协调器显式 owner_node_id 无效")?;
        let fallback_administrators = administrator_node_ids
            .into_iter()
            .map(NodeId::parse)
            .collect::<std::result::Result<BTreeSet<_>, _>>()
            .context("协调器显式 administrator_node_ids 无效")?;
        if fallback_owner
            .as_ref()
            .is_some_and(|owner| fallback_administrators.contains(owner))
        {
            bail!("协调器 owner 不能同时列为管理员");
        }
        Ok(Self {
            path: path.into(),
            network_record_path,
            fallback_owner,
            fallback_administrators,
            member_lifecycle_store: None,
            coordinator_candidate_store: None,
            process_lock: Mutex::new(()),
        })
    }

    pub fn with_member_lifecycle_store(mut self, store: Arc<MemberLifecycleStore>) -> Self {
        self.member_lifecycle_store = Some(store);
        self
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

    pub fn submit(
        &self,
        expected_network_id: &NetworkId,
        applicant: &NodeId,
        authenticated_public_key: &[u8],
        request: JoinRequest,
        now_unix_ms: u64,
    ) -> Result<JoinRequestReviewResult> {
        request.validate()?;
        if request.network_id != *expected_network_id || request.applicant.node_id != *applicant {
            bail!("join request identity does not match the authenticated submission");
        }
        let expected_fingerprint = Identity::public_key_fingerprint(authenticated_public_key);
        if request.applicant.public_key_fingerprint != expected_fingerprint {
            bail!("join request public key fingerprint does not match the authenticated identity");
        }

        let network_record = self.load_network_record_locked(expected_network_id)?;
        if network_record.join_mode != NetworkJoinMode::ApprovalRequired {
            bail!("network is not accepting approval requests");
        }
        if network_record.members.contains(applicant) {
            bail!("applicant is already a network member");
        }
        let mut request = request;
        // The applicant may describe what it wants, but only the current
        // network record can decide the durable terms and granted authority.
        request.terms = network_record.membership_terms();
        request.grant_preview = network_record.approval_grant_preview();
        request.validate()?;

        self.transaction(|file, _| {
            file.expire_and_scrub(now_unix_ms)?;
            if file.accepted_members.contains(applicant) {
                bail!("applicant is already a network member");
            }
            if let Some(existing) = file.requests.get(&request.request_id) {
                if existing.applicant.node_id != *applicant {
                    bail!("join request id collision");
                }
                return Ok(JoinRequestReviewResult {
                    request_id: existing.request_id.clone(),
                    state: existing.state,
                    revision: existing.revision,
                });
            }
            if file.requests.values().any(|existing| {
                existing.applicant.node_id == *applicant && !existing.state.is_terminal()
            }) {
                bail!("applicant already has an active join request");
            }
            let result = JoinRequestReviewResult {
                request_id: request.request_id.clone(),
                state: request.state,
                revision: request.revision,
            };
            file.requests.insert(request.request_id.clone(), request);
            Ok(result)
        })
    }

    /// Internal projection used to assemble the sanitized member directory.
    /// Ordinary members may see approved metadata for the roster, but pending
    /// requests remain limited to their own; reviewers see the full network.
    pub(crate) fn member_directory_requests(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        now_unix_ms: u64,
    ) -> Result<Vec<JoinRequest>> {
        self.repair_roster_projection(network_id)?;
        let record = self.load_network_record_locked(network_id)?;
        let reviewer = record.owner == *actor || record.administrators.contains(actor);
        let member = record.members.contains(actor);
        if !reviewer && !member {
            bail!("member_directory.error.permission_denied");
        }
        self.transaction(|file, _| {
            file.expire_and_scrub(now_unix_ms)?;
            let mut requests = file
                .requests
                .values()
                .filter(|request| {
                    request.network_id == *network_id
                        && (reviewer
                            || request.applicant.node_id == *actor
                            || (member && request.state == JoinRequestState::Approved))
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

    pub(super) fn with_group_admissions<T>(
        &self,
        network_id: &NetworkId,
        read: impl FnOnce(Vec<JoinRequest>) -> Result<T>,
    ) -> Result<T> {
        self.with_file_lock(|file| {
            read(
                file.requests
                    .values()
                    .filter(|request| {
                        request.network_id == *network_id
                            && request.state == JoinRequestState::Approved
                    })
                    .cloned()
                    .collect(),
            )
        })
    }

    /// Reviewers see every request for the network. Other authenticated nodes
    /// only see their own request; no unfiltered list is ever returned.
    pub fn list(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        now_unix_ms: u64,
    ) -> Result<Vec<JoinRequest>> {
        self.repair_roster_projection(network_id)?;
        let roster = self.load_roster(network_id)?;
        let reviewer = roster.is_reviewer(actor);
        self.transaction(|file, _| {
            file.expire_and_scrub(now_unix_ms)?;
            let mut requests = file
                .requests
                .values()
                .filter(|request| {
                    request.network_id == *network_id
                        && (reviewer || request.applicant.node_id == *actor)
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

    /// Recovery-only cancellation of requests that were never approved. The
    /// transition is persisted in one transaction and is idempotent. Existing
    /// approved requests are left to the lifecycle ledger's tombstones.
    pub(crate) fn cancel_unconfirmed_for_recovery(
        &self,
        network_id: &NetworkId,
        recovery_owner: &NodeId,
        now_unix_ms: u64,
    ) -> Result<usize> {
        self.with_file_lock(|file| {
            let mut candidate = file.clone();
            candidate.expire_and_scrub(now_unix_ms)?;
            let pending = candidate
                .requests
                .iter()
                .filter(|(_, request)| {
                    request.network_id == *network_id
                        && matches!(
                            request.state,
                            JoinRequestState::Pending | JoinRequestState::NeedsInformation
                        )
                })
                .map(|(request_id, _)| request_id.clone())
                .collect::<Vec<_>>();
            for request_id in &pending {
                let request = candidate
                    .requests
                    .get_mut(request_id)
                    .context("join request disappeared during recovery cancellation")?;
                request.review(
                    request.revision,
                    JoinRequestReviewAction::Reject,
                    recovery_owner.clone(),
                    Some("authority recovery invalidation".into()),
                    now_unix_ms,
                )?;
            }
            candidate.validate()?;
            self.persist(&candidate)?;
            Ok(pending.len())
        })
    }

    pub fn review(
        &self,
        network_id: &NetworkId,
        reviewer: &NodeId,
        reviews: Vec<JoinRequestBatchReviewItem>,
        now_unix_ms: u64,
    ) -> Result<Vec<JoinRequestReviewResult>> {
        if reviews.is_empty() {
            bail!("batch review requires at least one request");
        }
        if reviews.len() > 100 {
            bail!("batch review exceeds 100 requests");
        }
        self.with_governance_allowed(network_id, now_unix_ms, |permit| {
            self.review_with_governance(network_id, reviewer, reviews, now_unix_ms, permit)
        })
    }

    fn review_with_governance(
        &self,
        network_id: &NetworkId,
        reviewer: &NodeId,
        reviews: Vec<JoinRequestBatchReviewItem>,
        now_unix_ms: u64,
        permit: Option<&GovernancePermit<'_>>,
    ) -> Result<Vec<JoinRequestReviewResult>> {
        let lifecycle = self
            .member_lifecycle_store
            .as_ref()
            .context("协调器未配置成员生命周期台账，审批操作失败关闭")?;
        self.repair_roster_projection(network_id)?;
        let mut seen = BTreeSet::new();
        if reviews
            .iter()
            .any(|review| !seen.insert(review.request_id.clone()))
        {
            bail!("batch review contains duplicate request ids");
        }

        self.with_file_lock(|file| {
            let old_request_bytes = read_optional_file(&self.path)?;
            let mut candidate = file.clone();
            candidate.expire_and_scrub(now_unix_ms)?;
            let mut results = Vec::with_capacity(reviews.len());
            let mut effects = Vec::with_capacity(reviews.len());
            for review in &reviews {
                let request = candidate
                    .requests
                    .get_mut(&review.request_id)
                    .with_context(|| format!("join request not found: {}", review.request_id))?;
                if request.network_id != *network_id {
                    bail!("join request belongs to another network");
                }
                if request.applicant.node_id == *reviewer {
                    bail!("join_request.error.self_review_forbidden");
                }
                request.review(
                    review.expected_revision,
                    review.action,
                    reviewer.clone(),
                    review.note.clone(),
                    now_unix_ms,
                )?;
                if request.state == JoinRequestState::Approved {
                    candidate
                        .accepted_members
                        .insert(request.applicant.node_id.clone());
                }
                effects.push((
                    request.request_id.to_string(),
                    request.applicant.node_id.clone(),
                    review.action,
                ));
                results.push(JoinRequestReviewResult {
                    request_id: request.request_id.clone(),
                    state: request.state,
                    revision: request.revision,
                });
            }

            candidate.validate()?;
            let written_request_bytes =
                serde_json::to_vec_pretty(&candidate).context("无法序列化审批请求存储")?;
            self.persist(&candidate)?;
            for (source_key, applicant, action) in effects {
                let effect = match action {
                    fuckipv6_common::domain::JoinRequestReviewAction::Approve => lifecycle
                        .admit_with_governance(
                            reviewer,
                            network_id,
                            &applicant,
                            fuckipv6_common::domain::MembershipRole::Member,
                            &source_key,
                            now_unix_ms,
                            permit,
                        )
                        .map(|_| ()),
                    fuckipv6_common::domain::JoinRequestReviewAction::Reject => lifecycle
                        .reject_admission_with_governance(
                            reviewer,
                            network_id,
                            &applicant,
                            &source_key,
                            now_unix_ms,
                            permit,
                        )
                        .map(|_| ()),
                    fuckipv6_common::domain::JoinRequestReviewAction::RequestInformation => Ok(()),
                };
                if let Err(error) = effect {
                    let restore = restore_file_if_current(
                        &self.path,
                        old_request_bytes.as_deref(),
                        &written_request_bytes,
                        restore_request_file,
                    );
                    return Err(rollback_error(error, restore, "回滚审批请求失败"));
                }
            }
            Ok(results)
        })
    }

    pub fn resubmit(
        &self,
        network_id: &NetworkId,
        applicant: &NodeId,
        request_id: &JoinRequestId,
        expected_revision: u64,
        reason: String,
        now_unix_ms: u64,
    ) -> Result<JoinRequestReviewResult> {
        self.transaction(|file, _| {
            file.expire_and_scrub(now_unix_ms)?;
            let request = file
                .requests
                .get_mut(request_id)
                .with_context(|| format!("join request not found: {}", request_id))?;
            if request.network_id != *network_id {
                bail!("join request belongs to another network");
            }
            if request.applicant.node_id != *applicant {
                bail!("only the applicant can resubmit this request");
            }
            request.resubmit(expected_revision, reason, now_unix_ms)?;
            let result = JoinRequestReviewResult {
                request_id: request.request_id.clone(),
                state: request.state,
                revision: request.revision,
            };
            file.validate()?;
            Ok(result)
        })
    }

    pub fn withdraw(
        &self,
        network_id: &NetworkId,
        applicant: &NodeId,
        request_id: &JoinRequestId,
        now_unix_ms: u64,
    ) -> Result<JoinRequestReviewResult> {
        self.transaction(|file, _| {
            file.expire_and_scrub(now_unix_ms)?;
            let request = file
                .requests
                .get_mut(request_id)
                .with_context(|| format!("join request not found: {}", request_id))?;
            if request.network_id != *network_id {
                bail!("join request belongs to another network");
            }
            request.withdraw(applicant, now_unix_ms)?;
            let result = JoinRequestReviewResult {
                request_id: request.request_id.clone(),
                state: request.state,
                revision: request.revision,
            };
            file.validate()?;
            Ok(result)
        })
    }

    /// Online identities that may receive a changed notification for one
    /// request. The applicant is always included; reviewer identities come
    /// from the same live roster used to authorize the action.
    pub fn notification_recipients(
        &self,
        network_id: &NetworkId,
        applicant: &NodeId,
    ) -> Result<Vec<NodeId>> {
        let roster = self.load_roster(network_id)?;
        let mut recipients = BTreeSet::from([applicant.clone()]);
        recipients.insert(roster.owner);
        recipients.extend(roster.administrators);
        Ok(recipients.into_iter().collect())
    }

    pub fn status(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        request_id: &JoinRequestId,
        now_unix_ms: u64,
    ) -> Result<Option<JoinRequest>> {
        self.repair_roster_projection(network_id)?;
        let roster = self.load_roster(network_id)?;
        let reviewer = roster.is_reviewer(actor);
        self.transaction(|file, _| {
            file.expire_and_scrub(now_unix_ms)?;
            Ok(file.requests.get(request_id).and_then(|request| {
                (request.network_id == *network_id
                    && (reviewer || request.applicant.node_id == *actor))
                    .then(|| request.clone())
            }))
        })
    }

    /// Complete the crash window between the request decision and the
    /// lifecycle/roster projection through the same governance operation.
    /// Tombstones are authoritative, so recovery can never resurrect a member
    /// who was suspended or removed after approval.
    fn repair_roster_projection(&self, expected_network_id: &NetworkId) -> Result<()> {
        let Some(lifecycle) = &self.member_lifecycle_store else {
            return Ok(());
        };
        let approved = self.with_file_lock(|file| {
            Ok(file
                .requests
                .values()
                .filter(|request| {
                    request.network_id == *expected_network_id
                        && request.state == JoinRequestState::Approved
                })
                .cloned()
                .collect::<Vec<_>>())
        })?;
        for request in approved {
            let current = lifecycle.record(expected_network_id, &request.applicant.node_id)?;
            if current.as_ref().is_some_and(|record| {
                record.status.is_tombstone()
                    || record.status == fuckipv6_common::domain::MemberLifecycleStatus::Suspended
            }) {
                continue;
            }
            let reviewer = request
                .reviewer_node_id
                .as_ref()
                .context("approved join request has no reviewer for recovery")?;
            if let Err(error) = lifecycle.admit(
                reviewer,
                expected_network_id,
                &request.applicant.node_id,
                fuckipv6_common::domain::MembershipRole::Member,
                request.request_id.to_string().as_str(),
                request.updated_at_unix_ms,
            ) {
                if error.to_string() == "member_lifecycle.error.admission_revoked" {
                    continue;
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Fail closed when no trusted roster is configured. Member directories
    /// must never synthesize a roster from fallback owner configuration.
    pub(crate) fn member_directory_network(
        &self,
        expected_network_id: &NetworkId,
    ) -> Result<NetworkRecord> {
        self.repair_roster_projection(expected_network_id)?;
        self.load_network_record_locked(expected_network_id)
    }

    fn load_network_record_locked(&self, expected_network_id: &NetworkId) -> Result<NetworkRecord> {
        let path = self
            .network_record_path
            .as_ref()
            .context("协调器未配置可信 network_record_path，审批操作失败关闭")?;
        let lock = lock_profile_shared(path)?;
        let result = read_network_record(path, expected_network_id);
        let _ = FileExt::unlock(&lock);
        result
    }

    fn load_roster(&self, expected_network_id: &NetworkId) -> Result<NetworkRoster> {
        if let Some(path) = &self.network_record_path {
            let lock = lock_profile_shared(path)?;
            let record = read_network_record(path, expected_network_id)?;
            let _ = FileExt::unlock(&lock);
            return Ok(NetworkRoster {
                owner: record.owner,
                administrators: record.administrators.into_iter().collect(),
            });
        }
        let owner = self
            .fallback_owner
            .clone()
            .context("协调器未配置可信 owner roster，审批操作失败关闭")?;
        Ok(NetworkRoster {
            owner,
            administrators: self.fallback_administrators.clone(),
        })
    }

    fn transaction<T>(
        &self,
        mutate: impl FnOnce(&mut JoinRequestFile, u64) -> Result<T>,
    ) -> Result<T> {
        self.with_file_lock(|file| {
            let mut candidate = file.clone();
            let result = mutate(&mut candidate, unix_time_ms())?;
            candidate.validate()?;
            self.persist(&candidate)?;
            Ok(result)
        })
    }

    fn with_file_lock<T>(&self, action: impl FnOnce(&JoinRequestFile) -> Result<T>) -> Result<T> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("审批请求存储锁已损坏"))?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("无法创建审批请求存储目录: {}", parent.display()))?;
        }
        let lock_path = self.path.with_extension("json.lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("无法打开审批请求锁: {}", lock_path.display()))?;
        lock.lock_exclusive()
            .with_context(|| format!("无法锁定审批请求存储: {}", lock_path.display()))?;
        let result = self.load_unlocked().and_then(|file| action(&file));
        let _ = FileExt::unlock(&lock);
        result
    }

    fn load_unlocked(&self) -> Result<JoinRequestFile> {
        if !self.path.exists() {
            return Ok(JoinRequestFile::default());
        }
        let content = std::fs::read_to_string(&self.path)
            .with_context(|| format!("无法读取审批请求存储: {}", self.path.display()))?;
        let file: JoinRequestFile = serde_json::from_str(&content)
            .with_context(|| format!("无法解析审批请求存储: {}", self.path.display()))?;
        file.validate()?;
        Ok(file)
    }

    fn persist(&self, file: &JoinRequestFile) -> Result<()> {
        file.validate()?;
        let content = serde_json::to_vec_pretty(file).context("无法序列化审批请求存储")?;
        let temporary = self
            .path
            .with_extension(format!("json.tmp-{}", std::process::id()));
        {
            let mut output = File::create(&temporary)
                .with_context(|| format!("无法创建审批请求临时文件: {}", temporary.display()))?;
            output
                .write_all(&content)
                .with_context(|| format!("无法写入审批请求临时文件: {}", temporary.display()))?;
            output
                .sync_all()
                .with_context(|| format!("无法同步审批请求临时文件: {}", temporary.display()))?;
        }
        if let Err(error) = std::fs::rename(&temporary, &self.path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error)
                .with_context(|| format!("无法替换审批请求存储: {}", self.path.display()));
        }
        if let Some(parent) = self.path.parent() {
            let directory = File::open(parent)
                .with_context(|| format!("无法打开审批请求目录: {}", parent.display()))?;
            directory
                .sync_all()
                .with_context(|| format!("无法同步审批请求目录: {}", parent.display()))?;
        }
        Ok(())
    }
}

fn lock_profile_shared(path: &std::path::Path) -> Result<File> {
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

fn read_network_record(
    path: &std::path::Path,
    expected_network_id: &NetworkId,
) -> Result<NetworkRecord> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("无法读取审批授权网络资料: {}", path.display()))?;
    let record: NetworkRecord = serde_json::from_str(&content)
        .with_context(|| format!("无法解析审批授权网络资料: {}", path.display()))?;
    record.validate().context("审批授权网络资料校验失败")?;
    if record.network_id != *expected_network_id {
        bail!("approval request network does not match owner network record");
    }
    Ok(record)
}

fn restore_request_file(path: &std::path::Path, bytes: Option<&[u8]>) -> Result<()> {
    match bytes {
        Some(bytes) => persist_bytes_atomic(path, bytes),
        None => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => {
                Err(error).with_context(|| format!("无法回滚审批请求存储: {}", path.display()))
            }
        },
    }
}

fn persist_bytes_atomic(path: &std::path::Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().context("审批授权网络资料没有父目录")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("无法创建持久化目录: {}", parent.display()))?;
    let temporary = path.with_extension(format!("json.tmp-{}", std::process::id()));
    {
        let mut output = File::create(&temporary)
            .with_context(|| format!("无法创建持久化临时文件: {}", temporary.display()))?;
        output
            .write_all(content)
            .with_context(|| format!("无法写入持久化临时文件: {}", temporary.display()))?;
        output
            .sync_all()
            .with_context(|| format!("无法同步持久化临时文件: {}", temporary.display()))?;
    }
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).with_context(|| format!("无法替换持久化文件: {}", path.display()));
    }
    let directory =
        File::open(parent).with_context(|| format!("无法打开持久化目录: {}", parent.display()))?;
    directory
        .sync_all()
        .with_context(|| format!("无法同步持久化目录: {}", parent.display()))?;
    Ok(())
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
