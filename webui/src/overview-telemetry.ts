import type { NodeSnapshot } from "../../contracts/typescript/node-contract-v1";

export function isMeasuringNetwork(status: NodeSnapshot["networks"][number]["status"]): boolean {
  return status === "online" || status === "degraded";
}

type NetworkCounters = { upload: number; download: number; uptime: number };
type Sample = { at: number; networks: Map<string, NetworkCounters> };

export type TelemetryPoint = {
  at: number;
  upload: number | null;
  download: number | null;
  latency: number | null;
};

export type OverviewTelemetry = { sample: Sample | null; points: TelemetryPoint[] };
export const EMPTY_TELEMETRY: OverviewTelemetry = { sample: null, points: [] };
export const OVERVIEW_IDLE_REFRESH_MS = 4_000;

export function measureOverview(
  previous: OverviewTelemetry,
  snapshot: Pick<NodeSnapshot, "networks" | "peers">,
  at: number | null,
): OverviewTelemetry {
  if (at === null) return EMPTY_TELEMETRY;
  const baseline = previous.sample;
  if (baseline && at - baseline.at < 900) return previous;

  const networks = new Map<string, NetworkCounters>();
  for (const network of snapshot.networks) {
    if (!isMeasuringNetwork(network.status)) continue;
    networks.set(network.name, {
      // Counters are named from the daemon's perspective: reading the TUN is
      // outbound from the device, writing it delivers inbound traffic to it.
      upload: network.traffic.tun_rx_bytes,
      download: network.traffic.tun_tx_bytes,
      uptime: network.uptime_secs,
    });
  }
  if (networks.size === 0) return EMPTY_TELEMETRY;

  const elapsed = baseline ? at - baseline.at : 0;
  let upload: number | null = null;
  let download: number | null = null;
  if (baseline && elapsed <= OVERVIEW_IDLE_REFRESH_MS * 3 && baseline.networks.size === networks.size) {
    let uploaded = 0;
    let downloaded = 0;
    let comparable = true;
    for (const [name, next] of networks) {
      const older = baseline.networks.get(name);
      if (!older || next.uptime < older.uptime || next.upload < older.upload || next.download < older.download) {
        comparable = false;
        break;
      }
      uploaded += next.upload - older.upload;
      downloaded += next.download - older.download;
    }
    if (comparable) {
      upload = (uploaded * 8_000) / elapsed;
      download = (downloaded * 8_000) / elapsed;
    }
  }

  const rtts = snapshot.peers.flatMap((peer) =>
    peer.online && networks.has(peer.network_name) && peer.rtt_us != null && peer.rtt_us >= 0
      ? [peer.rtt_us]
      : [],
  ).sort((left, right) => left - right);
  const middle = Math.floor(rtts.length / 2);
  const latency = rtts.length === 0 ? null :
    (rtts[middle] + rtts[Math.floor((rtts.length - 1) / 2)]) / 2_000;

  const history = elapsed > OVERVIEW_IDLE_REFRESH_MS * 3 ? [] : previous.points;
  return {
    sample: { at, networks },
    points: [...history.slice(-19), { at, upload, download, latency }],
  };
}
