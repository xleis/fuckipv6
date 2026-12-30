//! Production Relay policy assembly for an embedded Coordinator.
//!
//! The Relay server deliberately knows only a trusted policy authority. This
//! adapter re-reads the durable network roster for every decision so membership
//! revocation takes effect without restarting the listener. The ACL / Policy
//! subsystem has been removed: referencing a network's members is enough to
//! authorize Relay use, bounded by the provider's default limits.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use fuckipv6_common::domain::{
    GroupId, NetworkRecord, NetworkRole, NodeId, RelayAccessPolicy, RelayAuthorizationDecision,
    RelayLimitPolicy, RelayLimitSource, RelayMemberGrant, RelayMemberPolicyContext,
};
use fuckipv6_coordinator::{
    relay::server::{RelayAuthorizationUnavailable, RelayPolicyAuthority},
    signaling::GroupRosterSource,
};

use crate::config_manager::ConfigManager;
use crate::policy_transaction::PolicySnapshot;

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

/// Relay authorization backed by this node's durable configuration.
#[derive(Clone)]
pub(crate) struct DurableRelayPolicyAuthority {
    configs: ConfigManager,
    network_name: String,
    group_roster: Option<GroupRosterSource>,
}

impl DurableRelayPolicyAuthority {
    pub(crate) fn new(
        configs: ConfigManager,
        network_name: impl Into<String>,
        _fallback_snapshot: PolicySnapshot,
    ) -> Self {
        Self {
            configs,
            network_name: network_name.into(),
            group_roster: None,
        }
    }

    pub(crate) fn with_group_roster(mut self, group_roster: GroupRosterSource) -> Self {
        self.group_roster = Some(group_roster);
        self
    }

    fn resolve_policy_groups(
        &self,
        _policy: &mut RelayAccessPolicy,
        _consumer: &NodeId,
        _now: u64,
    ) -> Result<Option<(BTreeSet<GroupId>, NetworkRole)>> {
        // ACL / Policy subsystem has been removed.
        Ok(None)
    }

    fn load_record(&self) -> Result<NetworkRecord> {
        self.configs
            .load_network_record(&self.network_name)
            .map_err(anyhow::Error::new)
            .context("无法加载 Relay 网络名册")
    }

    fn load_policy_at(&self, now: u64) -> Result<(NetworkRecord, RelayAccessPolicy)> {
        let record = self.load_record()?;
        policy_from_record(&self.configs, &record, now)
    }
}

impl RelayPolicyAuthority for DurableRelayPolicyAuthority {
    fn current_policy(&self) -> Result<RelayAccessPolicy> {
        let now = now_unix_ms()?;
        let (_, mut policy) = self.load_policy_at(now)?;
        let provider = policy.provider_node_id.clone();
        self.resolve_policy_groups(&mut policy, &provider, now)?;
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
        let (groups, role, membership_active) =
            match self.resolve_policy_groups(&mut policy, &grant.consumer_node_id, now)? {
                Some((groups, role)) => (groups, role, true),
                None => (
                    BTreeSet::new(),
                    network_role(&record, &grant.consumer_node_id),
                    record.members.contains(&grant.consumer_node_id),
                ),
            };
        let decision = policy
            .authorize_signed_grant(grant, role, groups, membership_active, false, now)
            .context("Relay 使用方签名授权无效")?;
        Ok((policy, decision))
    }
}

fn policy_from_record(
    configs: &ConfigManager,
    record: &NetworkRecord,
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
    let limits = default_provider_limits();
    let provider = RelayMemberPolicyContext {
        role: provider_role,
        groups: Default::default(),
        membership_active: true,
        recent_reauthentication: false,
        local_rules: Vec::new(),
        local_access_policy: None,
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
        revision: record.revision.max(record.policy_revision).max(1),
        updated_at_unix_ms: record.updated_at_unix_ms,
        network_rules: Vec::new(),
        network_acl: None,
        members,
        limits: limits.clone(),
        limit_sources: vec![RelayLimitSource::ProviderDefault],
    };
    policy.validate_at(now).context("组装后的 Relay 策略无效")?;
    Ok((record.clone(), policy))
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

fn now_unix_ms() -> Result<u64> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("系统时间早于 Unix epoch")?
        .as_millis();
    u64::try_from(millis).context("系统时间超出 Relay 策略范围")
}
