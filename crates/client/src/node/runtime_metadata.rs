use fuckipv6_common::domain::NodeId;
use fuckipv6_common::{AggregatedLogEntry, ClientConfig, Identity, RoutingMode};

use super::{
    NodeAccessModel, NodeIdentitySnapshot, NodeLogEntry, NodeLogLevel, NodeNetworkConfigSnapshot,
    NodePermission, NodePermissionSnapshot, NodeRoutingMode,
};

/// Keep the shared snapshot bounded when logs are refreshed from the runtime.
pub(crate) const NODE_LOG_LIMIT: usize = 256;

/// Project only public identity metadata into the transport-neutral node snapshot.
///
/// The source `Identity` owns signing material, but this DTO deliberately contains
/// only the node id, an optional display name, and the public-key fingerprint.
pub(crate) fn identity_snapshot(
    identity: &Identity,
    display_name: Option<String>,
    avatar: Option<String>,
    created_at_unix_ms: Option<u64>,
) -> NodeIdentitySnapshot {
    NodeIdentitySnapshot {
        node_id: NodeId::from_public_key(&identity.public_key_bytes()).to_string(),
        display_name,
        avatar,
        public_key_fingerprint: Identity::public_key_fingerprint(&identity.public_key_bytes()),
        created_at_unix_ms,
    }
}

/// Read the current bounded WARN/ERROR aggregation and convert it for state consumers.
pub(crate) fn recent_log_entries() -> Vec<NodeLogEntry> {
    log_entries(fuckipv6_common::recent_error_logs(NODE_LOG_LIMIT))
}

/// Project effective network configuration without exposing host-local paths.
pub(crate) fn network_config_snapshot(
    network_name: &str,
    config: &ClientConfig,
) -> NodeNetworkConfigSnapshot {
    NodeNetworkConfigSnapshot {
        network_name: network_name.to_string(),
        coordinator_url: config.coordinator_url.clone(),
        virtual_mode: config.network.mode,
        preferred_ipv4: config.network.preferred_ipv4,
        preferred_ipv6: config.network.preferred_ipv6,
        virtual_network: config.network.virtual_network.clone(),
        tun_name: config.tun.name.clone(),
        mtu: config.tun.mtu,
        p2p_listen_port: config.p2p.listen_port,
        p2p_connect_timeout_secs: config.p2p.connect_timeout,
        p2p_heartbeat_interval_secs: config.p2p.heartbeat_interval,
        routing_mode: match config.routing.mode {
            RoutingMode::MeshOnly => NodeRoutingMode::MeshOnly,
            RoutingMode::BypassMainland => NodeRoutingMode::BypassMainland,
            RoutingMode::GlobalProxy => NodeRoutingMode::GlobalProxy,
        },
        exit_node: config.routing.exit_node.clone(),
        direct_cidrs: config.routing.direct_cidrs.clone(),
        proxy_cidrs: config.routing.proxy_cidrs.clone(),
        exit_node_enabled: config.exit_node.enabled,
        exit_node_allowed_clients: config.exit_node.allowed_clients.clone(),
        exit_node_allow_lan_access: config.exit_node.allow_lan_access,
        exit_node_region: config.exit_node.region.clone(),
        acl_enabled: config.acl.enabled,
        acl_default_action: config.acl.default_action,
        acl_rule_count: config.acl.rules.len(),
        log_level: config.log.level.clone(),
        log_file_configured: config.log.file.is_some(),
        identity_configured: !config.private_key_path.as_os_str().is_empty(),
    }
}

/// The current control plane has no per-principal authorization. Publish that
/// limitation explicitly instead of implying that remote authentication exists.
pub(crate) fn trusted_control_plane_permissions() -> NodePermissionSnapshot {
    NodePermissionSnapshot {
        access_model: NodeAccessModel::TrustedControlPlane,
        permissions: NodePermission::ALL.to_vec(),
    }
}

fn log_entries(entries: impl IntoIterator<Item = AggregatedLogEntry>) -> Vec<NodeLogEntry> {
    entries
        .into_iter()
        .filter_map(|entry| {
            let level = parse_log_level(&entry.level)?;
            Some(NodeLogEntry {
                unix_ms: u64::try_from(entry.timestamp_ms).unwrap_or(u64::MAX),
                level,
                target: entry.target,
                message: entry.message,
            })
        })
        .collect()
}

fn parse_log_level(level: &str) -> Option<NodeLogLevel> {
    match level.trim().to_ascii_lowercase().as_str() {
        "trace" => Some(NodeLogLevel::Trace),
        "debug" => Some(NodeLogLevel::Debug),
        "info" => Some(NodeLogLevel::Info),
        "warn" | "warning" => Some(NodeLogLevel::Warn),
        "error" => Some(NodeLogLevel::Error),
        // Drop unknown levels rather than assigning a misleading severity.
        _ => None,
    }
}
