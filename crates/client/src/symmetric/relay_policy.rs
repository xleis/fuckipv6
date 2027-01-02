//! Production Relay policy assembly for an embedded Coordinator.
//!
//! The Relay server deliberately knows only a trusted policy authority. This
//! adapter reads the durable network roster with a short bounded cache so a
//! busy data plane does not re-read and re-parse files for every packet, while
//! membership revocation still takes effect within a fraction of a second and
//! without restarting the listener. The ACL / Policy subsystem has been
//! removed: referencing a network's members is enough to authorize Relay use,
//! bounded by the provider's default limits.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use fuckipv6_common::domain::{
    NetworkRecord, NetworkRole, NodeId, RelayAccessPolicy, RelayAuthorizationDecision,
    RelayLimitPolicy, RelayLimitSource, RelayMemberGrant, RelayMemberPolicyContext,
};
use fuckipv6_coordinator::relay::server::{RelayAuthorizationUnavailable, RelayPolicyAuthority};

use crate::config_manager::ConfigManager;
use crate::policy_transaction::{PolicySnapshot, PolicyTransactionStore};

const RELAY_POLICY_CACHE_TTL: Duration = Duration::from_millis(250);

/// Conservative limits used until an owner or network policy authors a
/// stricter/looser explicit value. The runtime additionally enforces hard
/// task caps.
fn default_provider_limits() -> RelayLimitPolicy {
    RelayLimitPolicy {
        max_connections: Some(128),
        max_concurrent_streams: Some(1_024),
        max_bandwidth_kbps: Some(100_000),
        max_bytes: None,
        max_cpu_percent: None,
        max_memory_bytes: None,
        max_session_duration_secs: Some(24 * 60 * 60),
        quota_reset_at_unix_ms: None,
    }
}

/// Relay authorization backed by this node's durable configuration and
/// persisted `PolicyTransactionStore` limits.
#[derive(Clone)]
pub(crate) struct DurableRelayPolicyAuthority {
    configs: ConfigManager,
    policy_store: PolicyTransactionStore,
    fallback_snapshot: PolicySnapshot,
    network_name: String,
    reload_lock: Arc<Mutex<()>>,
    state: Arc<Mutex<PolicyAuthorityState>>,
}

#[derive(Default)]
struct PolicyAuthorityState {
    cached: Option<CachedPolicy>,
    /// Monotonic policy snapshot tracked across reloads so wall-clock skew or
    /// same-millisecond roster mutations can never roll back `revision` or
    /// mutate policy content under an unchanged revision.
    last_policy: Option<RelayAccessPolicy>,
    last_record_version: (u64, u64),
    last_member_fingerprint: u64,
}

struct CachedPolicy {
    record: NetworkRecord,
    policy: RelayAccessPolicy,
    loaded_at: Instant,
}

impl DurableRelayPolicyAuthority {
    pub(crate) fn new(
        configs: ConfigManager,
        network_name: impl Into<String>,
        fallback_snapshot: PolicySnapshot,
    ) -> Self {
        let policy_store = PolicyTransactionStore::new(configs.config_dir().to_path_buf());
        Self {
            configs,
            policy_store,
            fallback_snapshot,
            network_name: network_name.into(),
            reload_lock: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(PolicyAuthorityState::default())),
        }
    }

    fn load_record(&self) -> Result<NetworkRecord> {
        self.configs
            .load_network_record(&self.network_name)
            .map_err(anyhow::Error::new)
            .context("无法加载 Relay 网络名册")
    }

    fn load_policy_at(&self, now: u64) -> Result<(NetworkRecord, RelayAccessPolicy)> {
        let checked_at = Instant::now();
        if let Ok(state) = self.state.lock() {
            if let Some(cached) = state.cached.as_ref() {
                if checked_at.saturating_duration_since(cached.loaded_at) < RELAY_POLICY_CACHE_TTL {
                    return Ok((cached.record.clone(), cached.policy.clone()));
                }
            }
        }

        // Serialize disk reloads so two concurrent readers cannot race with
        // stale/fresh roster versions and assign a higher revision to an older
        // roster snapshot.
        let _reload_guard = self
            .reload_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("Relay 策略重载锁已损坏"))?;
        let reloaded_at = Instant::now();
        if let Ok(state) = self.state.lock() {
            if let Some(cached) = state.cached.as_ref() {
                if reloaded_at.saturating_duration_since(cached.loaded_at) < RELAY_POLICY_CACHE_TTL
                {
                    return Ok((cached.record.clone(), cached.policy.clone()));
                }
            }
        }

        let record = self.load_record()?;
        let policy_snapshot = self
            .policy_store
            .current_snapshot(&self.fallback_snapshot)
            .unwrap_or_else(|error| {
                tracing::debug!(%error, "读取持久化 Relay 策略事务快照失败，回退默认配额");
                self.fallback_snapshot.clone()
            });
        let effective_now = now.max(now_unix_ms().unwrap_or(now));
        let (_, mut policy) =
            policy_from_record(&self.configs, &record, &policy_snapshot, effective_now)?;
        let record_version = (record.revision, record.policy_revision);
        let member_fingerprint = roster_fingerprint(&record);
        if let Ok(mut state) = self.state.lock() {
            if let Some(previous) = state.last_policy.as_ref() {
                let same_content = same_policy_content(previous, &policy)
                    && record_version == state.last_record_version
                    && member_fingerprint == state.last_member_fingerprint;
                if same_content {
                    policy.revision = previous.revision;
                    policy.updated_at_unix_ms = previous.updated_at_unix_ms;
                } else {
                    policy.revision = policy
                        .revision
                        .max(previous.revision.saturating_add(1))
                        .max(1);
                    policy.updated_at_unix_ms = policy
                        .updated_at_unix_ms
                        .max(previous.updated_at_unix_ms);
                }
            }
            state.last_policy = Some(policy.clone());
            state.last_record_version = record_version;
            state.last_member_fingerprint = member_fingerprint;
            state.cached = Some(CachedPolicy {
                record: record.clone(),
                policy: policy.clone(),
                loaded_at: reloaded_at,
            });
        }
        Ok((record, policy))
    }
}

impl RelayPolicyAuthority for DurableRelayPolicyAuthority {
    fn current_policy(&self) -> Result<RelayAccessPolicy> {
        let now = now_unix_ms()?;
        let (_, policy) = self.load_policy_at(now)?;
        Ok(policy)
    }

    fn authorize_grant(
        &self,
        grant: &RelayMemberGrant,
        now: u64,
    ) -> Result<(RelayAccessPolicy, RelayAuthorizationDecision)> {
        let (record, mut policy) = self.load_policy_at(now)?;
        grant.validate_binding(
            &policy.network_id,
            &policy.provider_node_id,
            &grant.consumer_node_id,
            now,
        )?;
        let role = network_role(&record, &grant.consumer_node_id);
        let membership_active = record.members.contains(&grant.consumer_node_id);
        let decision = policy
            .authorize_signed_grant(grant, role, membership_active, false, now)
            .context("Relay 使用方签名授权无效")?;
        Ok((policy, decision))
    }
}

fn policy_from_record(
    configs: &ConfigManager,
    record: &NetworkRecord,
    policy_snapshot: &PolicySnapshot,
    now: u64,
) -> Result<(NetworkRecord, RelayAccessPolicy)> {
    let identity = configs
        .load_node_identity()
        .context("无法加载 Relay 提供者身份")?;
    let provider_node_id = NodeId::from_public_key(&identity.public_key());
    if !record.members.contains(&provider_node_id) {
        return Err(RelayAuthorizationUnavailable::Denied("本节点不是该网络的成员").into());
    }

    let provider_role = network_role(record, &provider_node_id);
    let mut limits = default_provider_limits();
    let mut limit_sources = vec![RelayLimitSource::ProviderDefault];
    // ACL/策略子系统已移除：遗留的过期文档不应阻断 Relay 注册，只保留
    // 仍在有效期内、可校验的策略继续约束配额。
    let network_acl = policy_snapshot
        .network_acls
        .iter()
        .find(|acl| acl.network_id == record.network_id)
        .filter(|acl| match acl.validate_at(now) {
            Ok(()) => true,
            Err(error) if error.code() == "domain.network_acl_expired" => {
                tracing::warn!(network_id = %record.network_id, %error, "网络 ACL 已过期，忽略该遗留策略并继续使用有效配额");
                false
            }
            Err(_) => true,
        })
        .cloned();
    if let Some(acl) = network_acl.as_ref() {
        if let Ok(merged) = limits.intersection(&acl.relay_limits) {
            limits = merged;
            limit_sources.push(RelayLimitSource::NetworkAcl);
        }
    }
    let local_access_policy = policy_snapshot
        .local_policy
        .clone()
        .filter(|local| match local.validate_at(now) {
            Ok(()) => true,
            Err(error) if error.code() == "domain.node_access_policy_expired" => {
                tracing::warn!(%error, "本地访问策略已过期，忽略该遗留策略并继续使用有效配额");
                false
            }
            Err(_) => true,
        });
    if let Some(local) = local_access_policy.as_ref() {
        if let Ok(merged) = limits.intersection(&local.relay_limits) {
            limits = merged;
            limit_sources.push(RelayLimitSource::NodeLocal);
        }
    }
    let provider = RelayMemberPolicyContext {
        role: provider_role,
        membership_active: true,
        recent_reauthentication: false,
        local_rules: Vec::new(),
        local_access_policy,
        limits: limits.clone(),
    };

    // Member entries are intentionally empty until a consumer presents a
    // verifiable signed grant. Membership or visibility alone is never an
    // authorization to consume Relay.
    let members = BTreeMap::new();

    let policy = RelayAccessPolicy {
        network_id: record.network_id.clone(),
        provider_node_id,
        provider,
        existing_session_policy: Default::default(),
        revision: relay_policy_revision(record),
        updated_at_unix_ms: record.updated_at_unix_ms.min(now),
        network_rules: Vec::new(),
        network_acl,
        members,
        limits,
        limit_sources,
    };
    policy.validate_at(now).context("组装后的 Relay 策略无效")?;
    Ok((record.clone(), policy))
}

fn same_policy_content(left: &RelayAccessPolicy, right: &RelayAccessPolicy) -> bool {
    left.network_id == right.network_id
        && left.provider_node_id == right.provider_node_id
        && left.provider == right.provider
        && left.existing_session_policy == right.existing_session_policy
        && left.network_rules == right.network_rules
        && left.network_acl == right.network_acl
        && left.members == right.members
        && left.limits == right.limits
        && left.limit_sources == right.limit_sources
}

/// Derive a monotonic base revision from durable revision counters. Wall-clock
/// timestamps are deliberately excluded here because NTP step-backs would cause
/// revision rollbacks; content-change tracking in `DurableRelayPolicyAuthority`
/// advances the revision monotonically whenever the assembled policy changes.
fn relay_policy_revision(record: &NetworkRecord) -> u64 {
    record.revision.max(record.policy_revision).max(1)
}

fn network_role(record: &NetworkRecord, node_id: &NodeId) -> NetworkRole {
    if &record.owner == node_id {
        NetworkRole::Owner
    } else if record.administrators.contains(node_id) {
        NetworkRole::Administrator
    } else {
        NetworkRole::Member
    }
}

fn roster_fingerprint(record: &NetworkRecord) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(record.owner.as_str().as_bytes());
    hasher.update(&[0]);
    let mut admins: Vec<&str> = record
        .administrators
        .iter()
        .map(|id| id.as_str())
        .collect();
    admins.sort_unstable();
    for admin in admins {
        hasher.update(admin.as_bytes());
        hasher.update(&[1]);
    }
    let mut members: Vec<&str> = record.members.iter().map(|id| id.as_str()).collect();
    members.sort_unstable();
    for member in members {
        hasher.update(member.as_bytes());
        hasher.update(&[2]);
    }
    let hash = hasher.finalize();
    u64::from_le_bytes(hash.as_bytes()[..8].try_into().expect("8-byte prefix"))
}

fn now_unix_ms() -> Result<u64> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("系统时间早于 Unix epoch")?
        .as_millis();
    u64::try_from(millis).context("系统时间超出 Relay 策略范围")
}
