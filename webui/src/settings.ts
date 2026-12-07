export const CONFIGURATION_ACTION_IDS = new Set([
  "get_configuration",
  "preview_configuration",
  "apply_configuration",
  "rollback_configuration",
  "get_configuration_history",
]);

export const CONNECTION_FIELDS = [
  { id: "listen_port", section: "p2p", labelKey: "settings.connection.listen_port", min: 0, max: 65535, presets: [0, 3000, 41868, 51820] },
  { id: "connect_timeout", section: "p2p", labelKey: "settings.connection.timeout", min: 1, presets: [5, 10, 15, 30, 60, 120] },
  { id: "heartbeat_interval", section: "p2p", labelKey: "settings.connection.keepalive", min: 1, presets: [5, 10, 15, 30, 60, 120] },
  { id: "mtu", section: "tun", labelKey: "settings.connection.mtu", min: 1280, max: 65535, presets: [1280, 1360, 1380, 1400, 1420, 1500] },
] as const;
