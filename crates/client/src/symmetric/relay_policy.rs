//! Production Relay policy assembly for an embedded Coordinator.
//!
//! The Relay server deliberately knows only a trusted policy authority. This
//! adapter re-reads the durable network roster and policy transaction snapshot
//! for every decision so revocation and expiry take effect without restarting
//! the listener.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use fuckipv6_common::domain::{permission_group_references, GroupId, PolicyAction, ResourceKind};
use fuckipv6_common::domain::{
    NetworkAcl, NetworkRecord, NetworkRole, NodeId, NodeLocalAccessPolicy, RelayAccessPolicy,
    RelayAuthorizationDecision, RelayLimitPolicy, RelayLimitSource, RelayMemberGrant,
    RelayMemberPolicyContext,
};
use fuckipv6_coordinator::{
    relay::server::{RelayAuthorizationUnavailable, RelayPolicyAuthority},
    signaling::GroupRosterSource,
};

use crate::config_manager::ConfigManager;
use crate::policy_transaction::{PolicySnapshot, PolicyTransactionStore};

/// Conservative limits used until an owner or network policy authors a
/// stricter/looser explicit value. They are always combined with the limits in
/// the network snapshot; the runtime additionally enforces hard task caps.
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
    fallback_snapshot: PolicySnapshot,
    group_roster: Option<GroupRosterSource>,
}

impl DurableRelayPolicyAuthority {
    pub(crate) fn new(
        configs: ConfigManager,
        network_name: impl Into<String>,
        fallback_snapshot: PolicySnapshot,
    ) -> Self {
        Self {
            configs,
            network_name: network_name.into(),
            fallback_snapshot,
            group_roster: None,
        }
    }

    pub(crate) fn with_group_roster(mut self, group_roster: GroupRosterSource) -> Self {
        self.group_roster = Some(group_roster);
        self
    }

    fn resolve_policy_groups(
        &self,
        policy: &mut RelayAccessPolicy,
        consumer: &NodeId,
        now: u64,
    ) -> Result<Option<(BTreeSet<GroupId>, NetworkRole)>> {
        let acl = policy.network_acl.as_ref();
        let local = policy.provider.local_access_policy.as_ref();
        let required = permission_group_references(
            policy
                .provider
                .local_rules
                .iter()
                .chain(&policy.network_rules)
                .chain(acl.into_iter().flat_map(|acl| &acl.rules))
                .chain(local.into_iter().flat_map(|local| &local.rules)),
            acl.into_iter().flat_map(|acl| &acl.grants),
            PolicyAction::Use,
            ResourceKind::Relay,
            now,
        );
        if required.is_empty() {
            return Ok(None);
        }
        let path = self.configs.network_record_path(&self.network_name)?;
        let ((provider, provider_role), (member, member_role)) = self
            .group_roster
            .as_ref()
            .context("Relay group roster is unavailable")?
            .resolve_relay(
                &path,
                &policy.network_id,
                &policy.provider_node_id,
                consumer,
                &required,
            )?;
        policy.provider.groups = provider
            .groups_for(&policy.network_id, &policy.provider_node_id, &required)
            .context("Relay provider group evidence is invalid")?;
        policy.provider.role = provider_role;
        let groups = member
            .groups_for(&policy.network_id, consumer, &required)
            .context("Relay consumer group evidence is invalid")?;
        Ok(Some((groups, member_role)))
    }

    fn load_record(&self) -> Result<NetworkRecord> {
        self.configs
            .load_network_record(&self.network_name)
            .map_err(anyhow::Error::new)
            .context("无法加载 Relay 网络名册")
    }

    fn load_snapshot(&self) -> Result<PolicySnapshot> {
        let store = PolicyTransactionStore::new(self.configs.config_dir().to_path_buf());
        store
            .current_snapshot(&self.fallback_snapshot)
            .map_err(anyhow::Error::new)
            .context("无法加载 Relay 策略事务快照")
    }

    fn load_policy_at(&self, now: u64) -> Result<(NetworkRecord, RelayAccessPolicy)> {
        let record = self.load_record()?;
        let snapshot = self.load_snapshot()?;
        policy_from_snapshot(&self.configs, &record, &snapshot, now)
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

fn policy_from_snapshot(
    configs: &ConfigManager,
    record: &NetworkRecord,
    snapshot: &PolicySnapshot,
    now: u64,
) -> Result<(NetworkRecord, RelayAccessPolicy)> {
    snapshot
        .validate_at(now)
        .context("Relay 策略事务快照无效")?;

    let identity = configs
        .load_node_identity()
        .context("无法加载 Relay 提供者身份")?;
    let provider_node_id = NodeId::from_public_key(&identity.public_key());
    if !record.members.contains(&provider_node_id) {
        return Err(RelayAuthorizationUnavailable::Denied("本节点不是该网络的成员").into());
    }

    let provider_role = network_role(record, &provider_node_id);
    let provider_local =
        snapshot
            .local_policy
            .clone()
            .ok_or(RelayAuthorizationUnavailable::NotConfigured(
                "本机尚未设置中继授权",
            ))?;
    if provider_local.node_id != provider_node_id {
        return Err(RelayAuthorizationUnavailable::Denied("本机的中继授权属于其他节点").into());
    }
    if !provider_local.network_scope.allows(&record.network_id) {
        return Err(RelayAuthorizationUnavailable::Denied("本机的中继授权未包含此网络").into());
    }
    provider_local
        .validate_at(now)
        .context("Relay 本地授权策略无效或已过期")?;

    let network_acl = snapshot
        .network_acls
        .iter()
        .find(|acl| acl.network_id == record.network_id)
        .cloned()
        .ok_or(RelayAuthorizationUnavailable::NotConfigured(
            "此网络尚未设置中继授权",
        ))?;
    network_acl
        .validate_at(now)
        .context("Relay 网络 ACL 无效或已过期")?;

    let (local_limits, limit_sources) = provider_limits(&provider_local, &network_acl)?;
    let provider = RelayMemberPolicyContext {
        role: provider_role,
        groups: Default::default(),
        membership_active: true,
        recent_reauthentication: false,
        local_rules: Vec::new(),
        local_access_policy: Some(provider_local.clone()),
        limits: local_limits.clone(),
    };

    // Member entries are intentionally empty until a consumer presents a
    // verifiable local grant. Membership or visibility alone is never an
    // authorization to consume Relay.
    let members = BTreeMap::new();

    let policy = RelayAccessPolicy {
        network_id: record.network_id.clone(),
        provider_node_id,
        provider,
        existing_session_policy: Default::default(),
        revision: policy_revision(record, snapshot, &network_acl, &provider_local),
        updated_at_unix_ms: record
            .updated_at_unix_ms
            .max(provider_local.issued_at_unix_ms)
            .max(network_acl.issued_at_unix_ms),
        network_rules: Vec::new(),
        network_acl: Some(network_acl),
        members,
        limits: local_limits,
        limit_sources,
    };
    policy.validate_at(now).context("组装后的 Relay 策略无效")?;
    Ok((record.clone(), policy))
}

fn provider_limits(
    local: &NodeLocalAccessPolicy,
    acl: &NetworkAcl,
) -> Result<(RelayLimitPolicy, Vec<RelayLimitSource>)> {
    local.validate_definition_for_relay(acl.network_id())?;
    let limits = local
        .relay_limits
        .intersection(&acl.relay_limits)
        .map_err(anyhow::Error::new)?
        .intersection(&default_provider_limits())
        .map_err(anyhow::Error::new)?;

    let mut sources = Vec::new();
    if acl.relay_limits.has_configured_values() {
        sources.push(RelayLimitSource::NetworkAcl);
    }
    if local.relay_limits.has_configured_values() {
        sources.push(RelayLimitSource::NodeLocal);
    }
    // The provider defaults always contribute configured safety bounds.
    sources.push(RelayLimitSource::ProviderDefault);
    Ok((limits, sources))
}

fn policy_revision(
    record: &NetworkRecord,
    snapshot: &PolicySnapshot,
    acl: &NetworkAcl,
    local: &NodeLocalAccessPolicy,
) -> u64 {
    record
        .revision
        .max(record.policy_revision)
        .max(snapshot_revision(snapshot))
        .max(acl.revision)
        .max(local.revision)
        .max(1)
}

fn snapshot_revision(snapshot: &PolicySnapshot) -> u64 {
    // PolicyCurrent's transaction revision is not part of PolicySnapshot. The
    // document revisions still advance on mutation and are enough to prevent a
    // stale assembled policy from appearing newer. Monotonic rollback rejection
    // remains the Relay server's responsibility.
    snapshot
        .local_policy
        .as_ref()
        .map_or(0, |policy| policy.revision)
        .max(
            snapshot
                .network_acls
                .iter()
                .map(|acl| acl.revision)
                .max()
                .unwrap_or(0),
        )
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

trait RelayNetworkId {
    fn network_id(&self) -> &fuckipv6_common::domain::NetworkId;
}

impl RelayNetworkId for NetworkAcl {
    fn network_id(&self) -> &fuckipv6_common::domain::NetworkId {
        &self.network_id
    }
}

trait RelayLocalPolicyValidation {
    fn validate_definition_for_relay(
        &self,
        network_id: &fuckipv6_common::domain::NetworkId,
    ) -> Result<()>;
}

impl RelayLocalPolicyValidation for NodeLocalAccessPolicy {
    fn validate_definition_for_relay(
        &self,
        network_id: &fuckipv6_common::domain::NetworkId,
    ) -> Result<()> {
        if !self.network_scope.allows(network_id) {
            anyhow::bail!("Relay 本地授权策略未覆盖当前网络");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_policy(limits: RelayLimitPolicy) -> NodeLocalAccessPolicy {
        NodeLocalAccessPolicy {
            node_id: NodeId::from_public_key(b"relay-provider"),
            revision: 1,
            issued_at_unix_ms: 1,
            expires_at_unix_ms: u64::MAX,
            network_scope: fuckipv6_common::domain::NodeNetworkScope::All,
            contribution_vetoes: Vec::new(),
            exit_contribution: None,
            relay_limits: Box::new(limits),
            rules: Vec::new(),
        }
    }

    fn network_acl(limits: RelayLimitPolicy) -> NetworkAcl {
        NetworkAcl {
            network_id: fuckipv6_common::domain::NetworkId::from_public_key(b"relay-network"),
            revision: 1,
            issued_at_unix_ms: 1,
            expires_at_unix_ms: u64::MAX,
            rules: Vec::new(),
            grants: Vec::new(),
            relay_limits: Box::new(limits),
        }
    }

    #[test]
    fn missing_authority_files_denies_relay_policy() {
        let root = std::env::temp_dir().join(format!(
            "fuckipv6-relay-policy-missing-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let configs = ConfigManager::new_for_dir(root.clone()).expect("config manager");
        let authority =
            DurableRelayPolicyAuthority::new(configs, "missing", PolicySnapshot::default());
        assert!(authority.current_policy().is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn default_limits_are_bounded_and_valid() {
        let limits = default_provider_limits();
        limits.validate().expect("default limits must validate");
        assert_eq!(limits.max_connections, Some(128));
        assert_eq!(limits.max_concurrent_streams, Some(1024));
        assert_eq!(limits.max_bandwidth_kbps, Some(100_000));
    }

    #[test]
    fn network_limit_is_stricter_than_node_and_provider_defaults() {
        let (limits, sources) = provider_limits(
            &local_policy(RelayLimitPolicy {
                max_connections: Some(64),
                ..RelayLimitPolicy::default()
            }),
            &network_acl(RelayLimitPolicy {
                max_connections: Some(4),
                ..RelayLimitPolicy::default()
            }),
        )
        .expect("limits");

        assert_eq!(limits.max_connections, Some(4));
        assert_eq!(
            sources,
            vec![
                RelayLimitSource::NetworkAcl,
                RelayLimitSource::NodeLocal,
                RelayLimitSource::ProviderDefault,
            ]
        );
    }

    #[test]
    fn node_local_limit_is_stricter_than_network_and_provider_defaults() {
        let (limits, sources) = provider_limits(
            &local_policy(RelayLimitPolicy {
                max_concurrent_streams: Some(7),
                ..RelayLimitPolicy::default()
            }),
            &network_acl(RelayLimitPolicy {
                max_concurrent_streams: Some(32),
                ..RelayLimitPolicy::default()
            }),
        )
        .expect("limits");

        assert_eq!(limits.max_concurrent_streams, Some(7));
        assert_eq!(
            sources,
            vec![
                RelayLimitSource::NetworkAcl,
                RelayLimitSource::NodeLocal,
                RelayLimitSource::ProviderDefault,
            ]
        );
    }

    #[test]
    fn unconfigured_fields_are_merged_without_overwriting_each_other() {
        let (limits, sources) = provider_limits(
            &local_policy(RelayLimitPolicy {
                max_memory_bytes: Some(64 * 1024 * 1024),
                ..RelayLimitPolicy::default()
            }),
            &network_acl(RelayLimitPolicy {
                max_bytes: Some(1_000_000),
                ..RelayLimitPolicy::default()
            }),
        )
        .expect("limits");

        assert_eq!(limits.max_bytes, Some(1_000_000));
        assert_eq!(limits.max_memory_bytes, Some(64 * 1024 * 1024));
        assert_eq!(limits.max_connections, Some(128));
        assert_eq!(limits.max_concurrent_streams, Some(1_024));
        assert_eq!(limits.max_bandwidth_kbps, Some(100_000));
        assert_eq!(limits.max_session_duration_secs, Some(86_400));
        assert_eq!(
            sources,
            vec![
                RelayLimitSource::NetworkAcl,
                RelayLimitSource::NodeLocal,
                RelayLimitSource::ProviderDefault,
            ]
        );
    }

    #[test]
    fn provider_defaults_cannot_be_loosened_by_either_policy_layer() {
        let (limits, _) = provider_limits(
            &local_policy(RelayLimitPolicy {
                max_connections: Some(1_024),
                max_bandwidth_kbps: Some(1_000_000),
                max_session_duration_secs: Some(7 * 24 * 60 * 60),
                ..RelayLimitPolicy::default()
            }),
            &network_acl(RelayLimitPolicy {
                max_connections: Some(512),
                max_bandwidth_kbps: Some(500_000),
                max_session_duration_secs: Some(3 * 24 * 60 * 60),
                ..RelayLimitPolicy::default()
            }),
        )
        .expect("limits");

        assert_eq!(limits.max_connections, Some(128));
        assert_eq!(limits.max_bandwidth_kbps, Some(100_000));
        assert_eq!(limits.max_session_duration_secs, Some(86_400));
    }

    #[test]
    fn zero_limit_fails_closed() {
        let error = provider_limits(
            &local_policy(RelayLimitPolicy {
                max_connections: Some(0),
                ..RelayLimitPolicy::default()
            }),
            &network_acl(RelayLimitPolicy::default()),
        )
        .expect_err("zero limit must be rejected");

        assert!(format!("{error:#}").contains("must be positive"));
    }

    #[test]
    fn only_configured_policy_layers_are_reported_as_sources() {
        let (_, sources) = provider_limits(
            &local_policy(RelayLimitPolicy::default()),
            &network_acl(RelayLimitPolicy::default()),
        )
        .expect("limits");

        assert_eq!(sources, vec![RelayLimitSource::ProviderDefault]);
    }
}
