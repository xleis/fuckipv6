export const CONFIGURATION_ACTION_IDS = new Set([
  "get_configuration",
  "preview_configuration",
  "apply_configuration",
  "rollback_configuration",
  "get_configuration_history",
]);

export type ConnectionFieldKind = "number" | "percent" | "text" | "select" | "list";

export type ConnectionField = {
  /** 叶子键名，用于控件 name 与 issue 匹配。 */
  id: string;
  /** 网络配置下的点分路径，例如 `p2p.fallback_threshold.max_rtt_ms`。 */
  path: string;
  labelKey: string;
  group: string;
  kind: ConnectionFieldKind;
  min?: number;
  max?: number;
  presets?: readonly number[];
  /** select 类型的候选值（原样写回配置）。 */
  options?: readonly string[];
  helpKey?: string;
};

export const CONNECTION_FIELD_GROUPS = [
  "settings.connection.group.transport",
  "settings.connection.group.fallback",
  "settings.connection.group.nat",
  "settings.connection.group.tun",
  "settings.connection.group.network",
] as const;

/**
 * 连接页暴露的底层传输参数，取值范围与 `crates/common/src/config.rs` 的校验一致：
 * inbound_queue_capacity 1..=65536、udp_batch_size 1..=128、crypto_workers 0..=256、
 * fallback_threshold.max_rtt_ms/timeout_secs > 0、max_loss_rate 0..=1、
 * nat_detection.timeout_ms > 0、tun.mtu >= 1280、tun.name 非空。
 */
export const CONNECTION_FIELDS: readonly ConnectionField[] = [
  { id: "listen_port", path: "p2p.listen_port", labelKey: "settings.connection.listen_port", group: "settings.connection.group.transport", kind: "number", min: 0, max: 65535, presets: [0, 3000, 41868, 51820] },
  { id: "connect_timeout", path: "p2p.connect_timeout", labelKey: "settings.connection.timeout", group: "settings.connection.group.transport", kind: "number", min: 1, max: 3600, presets: [5, 10, 15, 30, 60, 120] },
  { id: "heartbeat_interval", path: "p2p.heartbeat_interval", labelKey: "settings.connection.keepalive", group: "settings.connection.group.transport", kind: "number", min: 1, max: 3600, presets: [5, 10, 15, 30, 60, 120] },
  { id: "inbound_queue_capacity", path: "p2p.inbound_queue_capacity", labelKey: "settings.connection.inbound_queue", group: "settings.connection.group.transport", kind: "number", min: 1, max: 65536, presets: [256, 512, 1024, 4096, 8192] },
  { id: "udp_batch_size", path: "p2p.udp_batch_size", labelKey: "settings.connection.udp_batch", group: "settings.connection.group.transport", kind: "number", min: 1, max: 128, presets: [8, 16, 32, 64, 128] },
  { id: "crypto_workers", path: "p2p.crypto_workers", labelKey: "settings.connection.crypto_workers", group: "settings.connection.group.transport", kind: "number", min: 0, max: 256, presets: [0, 1, 2, 4, 8], helpKey: "settings.connection.crypto_workers_hint" },
  { id: "max_rtt_ms", path: "p2p.fallback_threshold.max_rtt_ms", labelKey: "settings.connection.max_rtt", group: "settings.connection.group.fallback", kind: "number", min: 1, max: 60000, presets: [100, 200, 300, 500, 1000] },
  { id: "max_loss_rate", path: "p2p.fallback_threshold.max_loss_rate", labelKey: "settings.connection.max_loss", group: "settings.connection.group.fallback", kind: "percent", min: 0, max: 100, presets: [0, 1, 5, 10, 20, 50], helpKey: "settings.connection.max_loss_hint" },
  { id: "timeout_secs", path: "p2p.fallback_threshold.timeout_secs", labelKey: "settings.connection.fallback_timeout", group: "settings.connection.group.fallback", kind: "number", min: 1, max: 3600, presets: [10, 30, 60, 120, 300] },
  { id: "timeout_ms", path: "p2p.nat_detection.timeout_ms", labelKey: "settings.connection.nat_timeout", group: "settings.connection.group.nat", kind: "number", min: 1, max: 60000, presets: [400, 800, 1500, 3000] },
  { id: "stun_servers", path: "p2p.nat_detection.stun_servers", labelKey: "settings.connection.stun_servers", group: "settings.connection.group.nat", kind: "list", helpKey: "settings.connection.stun_servers_hint" },
  { id: "mtu", path: "tun.mtu", labelKey: "settings.connection.mtu", group: "settings.connection.group.tun", kind: "number", min: 1280, max: 65535, presets: [1280, 1360, 1380, 1400, 1420, 1500] },
  { id: "name", path: "tun.name", labelKey: "settings.connection.tun_name", group: "settings.connection.group.tun", kind: "text" },
  { id: "mode", path: "network.mode", labelKey: "settings.connection.mode", group: "settings.connection.group.network", kind: "select", options: ["dual_stack", "ipv4_only", "ipv6_only"] },
  { id: "virtual_network", path: "network.virtual_network", labelKey: "settings.connection.virtual_network", group: "settings.connection.group.network", kind: "text", helpKey: "settings.connection.virtual_network_hint" },
];
