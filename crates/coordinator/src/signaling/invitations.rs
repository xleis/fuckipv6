use anyhow::{bail, Context, Result};
use fs2::FileExt;
use fuckipv6_common::domain::{
    CapabilityKind, ContentHash, InvitationCode, InvitationCreateRequest, InvitationId,
    InvitationPreview, InvitationRecord, InvitationRedeemRequest, InvitationRedemption,
    InvitationState, InvitationStatusView, IssuedInvitation, MembershipRole, NetworkId,
    NetworkJoinMode, NetworkRecord, NodeId,
};
use serde::{Deserialize, Serialize};

use super::coordinator_candidates::{CoordinatorCandidateStore, GovernancePermit};
use super::member_lifecycle::MemberLifecycleStore;
use super::{read_optional_file, restore_file_if_current, rollback_error};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const INVITATION_FILE_SCHEMA_VERSION: u16 = 1;
const INVITATION_TERMS_ACK_WINDOW_MS: u64 = 15 * 60 * 1000;
const INVITATION_ACK_FUTURE_SKEW_MS: u64 = 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredInvitation {
    digest: ContentHash,
    record: InvitationRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitationFile {
    schema_version: u16,
    #[serde(default)]
    invitations: BTreeMap<InvitationId, StoredInvitation>,
    #[serde(default)]
    redemptions: BTreeMap<InvitationId, BTreeMap<NodeId, InvitationRedemption>>,
}

impl Default for InvitationFile {
    fn default() -> Self {
        Self {
            schema_version: INVITATION_FILE_SCHEMA_VERSION,
            invitations: BTreeMap::new(),
            redemptions: BTreeMap::new(),
        }
    }
}

impl InvitationFile {
    fn validate(&self) -> Result<()> {
        if self.schema_version != INVITATION_FILE_SCHEMA_VERSION {
            bail!("unsupported invitation file schema version");
        }
        let mut digests = BTreeSet::new();
        for (invitation_id, stored) in &self.invitations {
            if stored.record.invitation_id != *invitation_id {
                bail!("invitation map key does not match invitation id");
            }
            stored.record.validate()?;
            if !digests.insert(stored.digest.clone()) {
                bail!("invitation digest is duplicated");
            }
            let redeemed = self.redemptions.get(invitation_id).map_or(0, BTreeMap::len);
            let redeemed = u32::try_from(redeemed).unwrap_or(u32::MAX);
            if stored.record.used_count != redeemed {
                bail!("invitation use count does not match its redemption ledger");
            }
        }
        for (invitation_id, redemptions) in &self.redemptions {
            let stored = self
                .invitations
                .get(invitation_id)
                .context("redemption references an unknown invitation")?;
            for (node_id, redemption) in redemptions {
                if redemption.invitation_id != *invitation_id
                    || redemption.node_id != *node_id
                    || redemption.network_id != stored.record.network_id
                {
                    bail!("invitation redemption identity is inconsistent");
                }
                if redemption.grants_permanent_membership {
                    bail!("invitation redemption cannot grant permanent membership");
                }
            }
        }
        Ok(())
    }

    fn stored_by_code(&self, code: &InvitationCode) -> Option<(&InvitationId, &StoredInvitation)> {
        let digest = code.digest();
        self.invitations
            .iter()
            .find(|(_, stored)| stored.digest == digest)
    }
}

#[derive(Debug, Clone)]
struct NetworkRoster {
    owner: NodeId,
    administrators: BTreeSet<NodeId>,
}

impl NetworkRoster {
    fn is_manager(&self, actor: &NodeId) -> bool {
        self.owner == *actor || self.administrators.contains(actor)
    }
}

/// Durable invitation ledger for one Coordinator.
///
/// Plaintext invitation codes are returned exactly once from `create` and are
/// never written to disk. The ledger persists only a content digest plus the
/// bounded invitation metadata. Redemption records the one-use grant and then
/// delegates Invite/Approve to the lifecycle ledger, the only writer of the
/// authoritative roster. Retries repair that hand-off without consuming a use
/// and are rejected when the resulting membership has since been revoked.
pub struct InvitationStore {
    path: PathBuf,
    network_record_path: Option<PathBuf>,
    fallback_owner: Option<NodeId>,
    fallback_administrators: BTreeSet<NodeId>,
    member_lifecycle_store: Option<Arc<MemberLifecycleStore>>,
    coordinator_candidate_store: Option<Arc<CoordinatorCandidateStore>>,
    process_lock: Mutex<()>,
}

impl InvitationStore {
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

    pub fn create(
        &self,
        network_id: &NetworkId,
        creator: &NodeId,
        request: InvitationCreateRequest,
        now_unix_ms: u64,
    ) -> Result<IssuedInvitation> {
        self.with_governance_allowed(network_id, now_unix_ms, |_| {
            self.create_with_governance(network_id, creator, request, now_unix_ms)
        })
    }

    fn create_with_governance(
        &self,
        network_id: &NetworkId,
        creator: &NodeId,
        request: InvitationCreateRequest,
        now_unix_ms: u64,
    ) -> Result<IssuedInvitation> {
        request.validate()?;
        if request.network_id != *network_id {
            bail!("invitation network does not match the requested network");
        }
        let network_record = self.load_network_record(network_id)?;
        let roster = NetworkRoster {
            owner: network_record.owner.clone(),
            administrators: network_record.administrators.iter().cloned().collect(),
        };
        if !roster.is_manager(creator) {
            bail!("invitation.error.permission_denied");
        }
        if network_record.join_mode != NetworkJoinMode::InviteOnly {
            bail!("invitation.error.network_not_invite_only");
        }
        if request
            .capabilities
            .iter()
            .any(|capability| !network_record.capability_declarations.contains(capability))
        {
            bail!("invitation.error.capability_not_declared");
        }

        let code = InvitationCode::generate()?;
        let invitation_id = new_invitation_id()?;
        let expires_at_unix_ms = match request.expires_in_ms() {
            0 => 0,
            ttl => now_unix_ms
                .checked_add(ttl)
                .context("invitation expiry overflow")?,
        };
        let record = InvitationRecord::new(
            invitation_id,
            network_id.clone(),
            creator.clone(),
            request.role,
            request.capabilities,
            request.max_uses,
            now_unix_ms,
            expires_at_unix_ms,
        )?;
        let digest = code.digest();
        self.transaction(|file| {
            if file.invitations.contains_key(&record.invitation_id) {
                bail!("invitation identifier collision");
            }
            if file
                .invitations
                .values()
                .any(|stored| stored.digest == digest)
            {
                bail!("invitation digest collision");
            }
            file.invitations.insert(
                record.invitation_id.clone(),
                StoredInvitation {
                    digest,
                    record: record.clone(),
                },
            );
            Ok(IssuedInvitation {
                status: InvitationStatusView::new(record, now_unix_ms),
                code,
            })
        })
    }

    pub fn list(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        now_unix_ms: u64,
    ) -> Result<Vec<InvitationStatusView>> {
        let roster = self.load_roster(network_id)?;
        if !roster.is_manager(actor) {
            bail!("invitation.error.permission_denied");
        }
        self.with_file_lock(|file| {
            let mut invitations = file
                .invitations
                .values()
                .filter(|stored| stored.record.network_id == *network_id)
                .map(|stored| InvitationStatusView::new(stored.record.clone(), now_unix_ms))
                .collect::<Vec<_>>();
            invitations.sort_by(|left, right| {
                right
                    .invitation
                    .created_at_unix_ms
                    .cmp(&left.invitation.created_at_unix_ms)
                    .then_with(|| {
                        left.invitation
                            .invitation_id
                            .cmp(&right.invitation.invitation_id)
                    })
            });
            Ok(invitations)
        })
    }

    pub fn status(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        invitation_id: &InvitationId,
        now_unix_ms: u64,
    ) -> Result<InvitationStatusView> {
        let roster = self.load_roster(network_id)?;
        if !roster.is_manager(actor) {
            bail!("invitation.error.permission_denied");
        }
        self.with_file_lock(|file| {
            let stored = file
                .invitations
                .get(invitation_id)
                .context("invitation not found")?;
            if stored.record.network_id != *network_id {
                bail!("invitation belongs to another network");
            }
            Ok(InvitationStatusView::new(
                stored.record.clone(),
                now_unix_ms,
            ))
        })
    }

    pub fn revoke(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        invitation_id: &InvitationId,
        expected_revision: u64,
        now_unix_ms: u64,
    ) -> Result<InvitationStatusView> {
        self.with_governance_allowed(network_id, now_unix_ms, |_| {
            self.revoke_with_governance(
                network_id,
                actor,
                invitation_id,
                expected_revision,
                now_unix_ms,
            )
        })
    }

    fn revoke_with_governance(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
        invitation_id: &InvitationId,
        expected_revision: u64,
        now_unix_ms: u64,
    ) -> Result<InvitationStatusView> {
        let roster = self.load_roster(network_id)?;
        if !roster.is_manager(actor) {
            bail!("invitation.error.permission_denied");
        }
        self.transaction(|file| {
            let stored = file
                .invitations
                .get_mut(invitation_id)
                .context("invitation not found")?;
            if stored.record.network_id != *network_id {
                bail!("invitation belongs to another network");
            }
            if stored.record.revision != expected_revision {
                bail!("invitation.error.stale_revision");
            }
            stored.record.revoke(actor.clone(), now_unix_ms)?;
            Ok(InvitationStatusView::new(
                stored.record.clone(),
                now_unix_ms,
            ))
        })
    }

    /// Recovery-only bulk invalidation. The caller must be the newly installed
    /// recovery owner and is expected to persist the approved recovery
    /// execution before invoking this method. Re-running is idempotent.
    pub(crate) fn revoke_all_for_recovery(
        &self,
        network_id: &NetworkId,
        recovery_owner: &NodeId,
        now_unix_ms: u64,
    ) -> Result<usize> {
        self.transaction(|file| {
            let mut revoked = 0;
            for stored in file
                .invitations
                .values_mut()
                .filter(|stored| stored.record.network_id == *network_id)
            {
                if stored.record.revoke(recovery_owner.clone(), now_unix_ms)? {
                    revoked += 1;
                }
            }
            Ok(revoked)
        })
    }

    pub fn preview(
        &self,
        request_network_id: &NetworkId,
        actor: &NodeId,
        code: &InvitationCode,
        now_unix_ms: u64,
    ) -> Result<InvitationPreview> {
        let network_record = self.load_network_record(request_network_id)?;
        let roster = NetworkRoster {
            owner: network_record.owner.clone(),
            administrators: network_record.administrators.iter().cloned().collect(),
        };
        self.with_file_lock(|file| {
            let (_, stored) = file
                .stored_by_code(code)
                .context("invitation.error.invalid_code")?;
            if stored.record.network_id != *request_network_id {
                bail!("invitation.error.network_mismatch");
            }
            let already_member = network_record.members.contains(actor);
            build_preview(
                stored,
                &network_record,
                &roster,
                already_member,
                now_unix_ms,
            )
        })
    }

    pub fn redeem(
        &self,
        request: InvitationRedeemRequest,
        actor: &NodeId,
        now_unix_ms: u64,
    ) -> Result<InvitationRedemption> {
        let network_id = request.network_id.clone();
        self.with_governance_allowed(&network_id, now_unix_ms, |permit| {
            self.redeem_with_governance(request, actor, now_unix_ms, permit)
        })
    }

    fn redeem_with_governance(
        &self,
        request: InvitationRedeemRequest,
        actor: &NodeId,
        now_unix_ms: u64,
        permit: Option<&GovernancePermit<'_>>,
    ) -> Result<InvitationRedemption> {
        if now_unix_ms.saturating_sub(request.acknowledged_at_unix_ms)
            > INVITATION_TERMS_ACK_WINDOW_MS
            || request.acknowledged_at_unix_ms
                > now_unix_ms.saturating_add(INVITATION_ACK_FUTURE_SKEW_MS)
        {
            bail!("invitation.error.terms_acknowledgement_stale");
        }
        let lifecycle = self
            .member_lifecycle_store
            .as_ref()
            .context("协调器未配置成员生命周期台账，邀请兑换失败关闭")?;
        let record_path = self
            .network_record_path
            .as_ref()
            .context("协调器未配置可信 network_record_path，邀请兑换失败关闭")?;
        let network_id = request.network_id.clone();
        let network_record = load_trusted_network_record(record_path, Some(&network_id))?;
        if network_record.join_mode != NetworkJoinMode::InviteOnly {
            bail!("invitation.error.network_not_invite_only");
        }
        let roster = NetworkRoster {
            owner: network_record.owner.clone(),
            administrators: network_record.administrators.iter().cloned().collect(),
        };
        self.with_file_lock(|file| {
            let old_file_bytes = read_optional_file(&self.path)?;
            let mut candidate = file.clone();
            let stored = candidate
                .invitations
                .get(&request.invitation_id)
                .context("invitation not found")?;
            if stored.record.network_id != network_id || stored.digest != request.code.digest() {
                bail!("invitation.error.invalid_code");
            }

            let existing = candidate
                .redemptions
                .get(&request.invitation_id)
                .and_then(|entries| entries.get(actor))
                .cloned();
            let (value, written_bytes) =
                if let Some(existing) = existing {
                    (with_retry_flag(existing, true), None)
                } else {
                    if network_record.members.contains(actor) {
                        bail!("invitation.error.already_member");
                    }
                    let stored = candidate
                        .invitations
                        .get_mut(&request.invitation_id)
                        .context("invitation not found")?;
                    if stored.record.revision != request.expected_invitation_revision {
                        bail!("invitation.error.stale_revision");
                    }
                    if !roster.is_manager(&stored.record.created_by) {
                        bail!("invitation.error.creator_authority_revoked");
                    }
                    if !stored.record.state_at(now_unix_ms).is_active() {
                        return Err(anyhow::anyhow!(invitation_state_error(
                            stored.record.state_at(now_unix_ms)
                        )));
                    }
                    if stored.record.capabilities.iter().any(|capability| {
                        !network_record.capability_declarations.contains(capability)
                    }) {
                        bail!("invitation.error.capability_policy_changed");
                    }
                    let preview =
                        build_preview(stored, &network_record, &roster, false, now_unix_ms)?;
                    if preview.preview_digest != request.preview_digest
                        || preview.terms_hash != request.terms_hash
                    {
                        bail!("invitation.error.preview_changed");
                    }

                    let created_by = stored.record.created_by.clone();
                    let role = stored.record.role;
                    stored.record.consume_one(now_unix_ms)?;
                    let value = InvitationRedemption {
                        invitation_id: stored.record.invitation_id.clone(),
                        network_id: network_id.clone(),
                        node_id: actor.clone(),
                        role,
                        capabilities: stored.record.capabilities.clone(),
                        network_revision: network_record.revision,
                        invitation_revision: stored.record.revision,
                        invited_by: created_by,
                        joined_at_unix_ms: now_unix_ms,
                        already_redeemed: false,
                        grants_permanent_membership: false,
                    };
                    candidate
                        .redemptions
                        .entry(request.invitation_id.clone())
                        .or_default()
                        .insert(actor.clone(), value.clone());
                    candidate.validate()?;
                    let written_bytes =
                        serde_json::to_vec_pretty(&candidate).context("无法序列化邀请存储")?;
                    self.persist(&candidate)?;
                    (value, Some(written_bytes))
                };

            if let Err(error) = lifecycle.admit_with_governance(
                &value.invited_by,
                &value.network_id,
                &value.node_id,
                value.role,
                &format!(
                    "invitation:{}:{}",
                    value.invitation_id.as_str(),
                    value.node_id.as_str()
                ),
                now_unix_ms,
                permit,
            ) {
                if let Some(written_bytes) = written_bytes {
                    let rollback = restore_file_if_current(
                        &self.path,
                        old_file_bytes.as_deref(),
                        &written_bytes,
                        restore_invitation_file,
                    );
                    return Err(rollback_error(error, rollback, "邀请存储回滚失败"));
                }
                return Err(error);
            }
            Ok(value)
        })
    }

    /// Return the identity/state required for a server-originated change
    /// notification. This is intentionally separate from the manager-only
    /// status API because an invited node may trigger the final redemption.
    pub fn notification_metadata(
        &self,
        invitation_id: &InvitationId,
        now_unix_ms: u64,
    ) -> Result<(NetworkId, NodeId, InvitationState, u64)> {
        self.with_file_lock(|file| {
            let stored = file
                .invitations
                .get(invitation_id)
                .context("invitation not found")?;
            Ok((
                stored.record.network_id.clone(),
                stored.record.created_by.clone(),
                stored.record.state_at(now_unix_ms),
                stored.record.revision,
            ))
        })
    }

    /// Return only the sanitized redemption projection needed to badge an
    /// authoritative member directory. Invitation digests, codes and ticket
    /// material are never exposed outside the private ledger.
    pub(crate) fn member_directory_redemptions(
        &self,
        network_id: &NetworkId,
        actor: &NodeId,
    ) -> Result<Vec<InvitationRedemption>> {
        let record = self.load_network_record(network_id)?;
        let is_member = record.members.contains(actor);
        let is_reviewer = record.owner == *actor || record.administrators.contains(actor);
        if !is_member && !is_reviewer {
            bail!("invitation.error.permission_denied");
        }
        self.with_file_lock(|file| {
            let mut redemptions = file
                .redemptions
                .values()
                .flat_map(|entries| entries.values())
                .filter(|redemption| redemption.network_id == *network_id)
                .cloned()
                .collect::<Vec<_>>();
            redemptions.sort_by(|left, right| {
                right
                    .joined_at_unix_ms
                    .cmp(&left.joined_at_unix_ms)
                    .then_with(|| left.node_id.cmp(&right.node_id))
            });
            Ok(redemptions)
        })
    }

    pub(super) fn with_group_redemptions<T>(
        &self,
        network_id: &NetworkId,
        read: impl FnOnce(Vec<InvitationRedemption>) -> Result<T>,
    ) -> Result<T> {
        self.with_file_lock(|file| {
            read(
                file.redemptions
                    .values()
                    .flat_map(|entries| entries.values())
                    .filter(|redemption| redemption.network_id == *network_id)
                    .cloned()
                    .collect(),
            )
        })
    }

    pub fn notification_recipients(
        &self,
        network_id: &NetworkId,
        creator: &NodeId,
    ) -> Result<Vec<NodeId>> {
        let roster = self.load_roster(network_id)?;
        let mut recipients = BTreeSet::from([roster.owner.clone()]);
        recipients.extend(roster.administrators.clone());
        if roster.is_manager(creator) {
            recipients.insert(creator.clone());
        }
        Ok(recipients.into_iter().collect())
    }

    fn load_network_record(&self, expected_network_id: &NetworkId) -> Result<NetworkRecord> {
        let Some(path) = &self.network_record_path else {
            bail!("协调器未配置可信 network_record_path，邀请操作失败关闭");
        };
        load_trusted_network_record(path, Some(expected_network_id))
    }

    fn load_roster(&self, network_id: &NetworkId) -> Result<NetworkRoster> {
        if self.network_record_path.is_some() {
            let record = self.load_network_record(network_id)?;
            return Ok(NetworkRoster {
                owner: record.owner,
                administrators: record.administrators.into_iter().collect(),
            });
        }
        let owner = self
            .fallback_owner
            .clone()
            .context("协调器未配置可信 owner roster，邀请操作失败关闭")?;
        Ok(NetworkRoster {
            owner,
            administrators: self.fallback_administrators.clone(),
        })
    }

    fn transaction<T>(&self, mutate: impl FnOnce(&mut InvitationFile) -> Result<T>) -> Result<T> {
        self.with_file_lock(|file| {
            let mut candidate = file.clone();
            let result = mutate(&mut candidate)?;
            candidate.validate()?;
            self.persist(&candidate)?;
            Ok(result)
        })
    }

    fn with_file_lock<T>(&self, action: impl FnOnce(&InvitationFile) -> Result<T>) -> Result<T> {
        let _process_guard = self
            .process_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("邀请存储锁已损坏"))?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("无法创建邀请存储目录: {}", parent.display()))?;
        }
        let lock_path = self.path.with_extension("json.lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("无法打开邀请存储锁: {}", lock_path.display()))?;
        lock.lock_exclusive()
            .with_context(|| format!("无法锁定邀请存储: {}", lock_path.display()))?;
        let result = self.load_unlocked().and_then(|file| action(&file));
        let _ = FileExt::unlock(&lock);
        result
    }

    fn load_unlocked(&self) -> Result<InvitationFile> {
        if !self.path.exists() {
            return Ok(InvitationFile::default());
        }
        let content = std::fs::read_to_string(&self.path)
            .with_context(|| format!("无法读取邀请存储: {}", self.path.display()))?;
        let file: InvitationFile = serde_json::from_str(&content)
            .with_context(|| format!("无法解析邀请存储: {}", self.path.display()))?;
        file.validate()?;
        Ok(file)
    }

    fn persist(&self, file: &InvitationFile) -> Result<()> {
        file.validate()?;
        let content = serde_json::to_vec_pretty(file).context("无法序列化邀请存储")?;
        persist_bytes_atomic(&self.path, &content)
    }
}

fn build_preview(
    stored: &StoredInvitation,
    network_record: &NetworkRecord,
    roster: &NetworkRoster,
    already_member: bool,
    now_unix_ms: u64,
) -> Result<InvitationPreview> {
    let state = stored.record.state_at(now_unix_ms);
    let capability_policy_changed = stored
        .record
        .capabilities
        .iter()
        .any(|capability| !network_record.capability_declarations.contains(capability));
    let member_limit_reached = network_record
        .member_limit
        .is_some_and(|limit| network_record.members.len() >= limit as usize);
    let creator_authorized = roster.is_manager(&stored.record.created_by);
    let denial_key = if !state.is_active() {
        Some(invitation_state_error(state).to_string())
    } else if !creator_authorized {
        Some("invitation.error.creator_authority_revoked".into())
    } else if network_record.join_mode != NetworkJoinMode::InviteOnly {
        Some("invitation.error.network_not_invite_only".into())
    } else if capability_policy_changed {
        Some("invitation.error.capability_policy_changed".into())
    } else if already_member {
        Some("invitation.error.already_member".into())
    } else if member_limit_reached {
        Some("invitation.error.member_limit_reached".into())
    } else {
        None
    };
    let terms = network_record.membership_terms();
    let terms_hash = terms.content_hash()?;
    let mut permission_changes = vec![format!("role.{}", role_key(stored.record.role))];
    permission_changes.extend(
        stored
            .record
            .capabilities
            .iter()
            .map(|capability| format!("capability.{}", capability_key(*capability))),
    );
    let mut preview = InvitationPreview {
        invitation_id: stored.record.invitation_id.clone(),
        invitation_revision: stored.record.revision,
        network_id: stored.record.network_id.clone(),
        network_name: network_record.name.clone(),
        network_revision: network_record.revision,
        role: stored.record.role,
        capabilities: stored.record.capabilities.clone(),
        remaining_uses: stored.record.remaining_uses(),
        expires_at_unix_ms: stored.record.expires_at_unix_ms,
        state,
        terms,
        terms_hash,
        preview_digest: ContentHash::from_bytes(b"pending"),
        permission_changes,
        creates_permanent_membership: false,
        requires_recent_reauthentication: true,
        can_accept: denial_key.is_none(),
        denial_key,
    };
    preview.preview_digest = preview.compute_digest()?;
    Ok(preview)
}

fn with_retry_flag(
    mut redemption: InvitationRedemption,
    already_redeemed: bool,
) -> InvitationRedemption {
    redemption.already_redeemed = already_redeemed;
    redemption
}

fn invitation_state_error(state: InvitationState) -> &'static str {
    match state {
        InvitationState::Active => "invitation.error.unavailable",
        InvitationState::Exhausted => "invitation.error.exhausted",
        InvitationState::Expired => "invitation.error.expired",
        InvitationState::Revoked => "invitation.error.revoked",
    }
}

fn role_key(role: MembershipRole) -> &'static str {
    match role {
        MembershipRole::Owner => "owner",
        MembershipRole::Administrator => "administrator",
        MembershipRole::Member => "member",
    }
}

fn capability_key(capability: CapabilityKind) -> &'static str {
    match capability {
        CapabilityKind::Exit => "exit",
        CapabilityKind::File => "file",
        CapabilityKind::Coordinator => "coordinator",
        CapabilityKind::Relay => "relay",
    }
}

fn new_invitation_id() -> Result<InvitationId> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).context("无法生成邀请标识随机数")?;
    Ok(InvitationId::from_public_key(&bytes))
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

pub(crate) fn load_trusted_network_record(
    path: &Path,
    expected_network_id: Option<&NetworkId>,
) -> Result<NetworkRecord> {
    let lock = lock_profile_shared(path)?;
    let result = read_network_record(path, expected_network_id);
    let _ = FileExt::unlock(&lock);
    result
}

fn read_network_record(
    path: &Path,
    expected_network_id: Option<&NetworkId>,
) -> Result<NetworkRecord> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("无法读取邀请授权网络资料: {}", path.display()))?;
    let record: NetworkRecord = serde_json::from_str(&content)
        .with_context(|| format!("无法解析邀请授权网络资料: {}", path.display()))?;
    record.validate().context("邀请授权网络资料校验失败")?;
    if expected_network_id.is_some_and(|expected| record.network_id != *expected) {
        bail!("invitation network does not match owner network record");
    }
    Ok(record)
}

fn restore_invitation_file(path: &Path, bytes: Option<&[u8]>) -> Result<()> {
    match bytes {
        Some(bytes) => persist_bytes_atomic(path, bytes),
        None => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => {
                Err(error).with_context(|| format!("无法回滚邀请存储: {}", path.display()))
            }
        },
    }
}

fn persist_bytes_atomic(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().context("持久化路径没有父目录")?;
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
