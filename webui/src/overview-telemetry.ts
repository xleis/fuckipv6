import { useEffect, useState } from "react";
import type { NodeSnapshot } from "../../contracts/typescript/node-contract-v1";
import { knownNetworkNames } from "./network-workspace";

export function isMeasuringNetwork(status: NodeSnapshot["networks"][number]["status"]): boolean {
  return status === "online" || status === "degraded";
}

type Traffic = { upload: number; download: number };
type NetworkCounters = {
  traffic: Traffic | null;
  uptime: number;
  lastDisconnectedAt: number | null;
  live: boolean;
};
type Sample = { at: number; networks: Map<string, NetworkCounters> };
export type NetworkQuality = {
  network: string;
  available: boolean;
  onlinePeers: number;
  latency: number | null;
  variation: number | null;
  loss: number | null;
  samples: number;
  uptime: number;
  lastDisconnectedAt: number | null;
};

export type TelemetryPoint = {
  at: number;
  upload: number | null;
  download: number | null;
  quality: NetworkQuality[];
};
export type TrafficRateSample = { at: number; upload: number; download: number };
export type OverviewTelemetry = {
  sample: Sample | null;
  points: TelemetryPoint[];
  rateHistory: TrafficRateSample[];
};
export const EMPTY_TELEMETRY: OverviewTelemetry = { sample: null, points: [], rateHistory: [] };
export const OVERVIEW_IDLE_REFRESH_MS = 2_000;
export const OVERVIEW_GRAPH_MS = 60_000;
export const TRAFFIC_RATE_HISTORY_MS = 5 * 60_000;
export const OVERVIEW_MAX_SAMPLE_GAP_MS = 15_000;
export const OVERVIEW_QUALITY_MIN_UPTIME_SECS = 5;
export const OVERVIEW_QUALITY_MIN_SAMPLES = 5;

function nonnegative(value: number | undefined | null): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  values.sort((left, right) => left - right);
  return (values[Math.floor(values.length / 2)] + values[Math.floor((values.length - 1) / 2)]) / 2;
}

function trafficCounters(network: NodeSnapshot["networks"][number]): Traffic | null {
  // The node reads upload bytes from the TUN and writes downloaded bytes to it.
  const upload = network.traffic?.tun_rx_bytes;
  const download = network.traffic?.tun_tx_bytes;
  return nonnegative(upload) && nonnegative(download) ? { upload, download } : null;
}

export function connectionTotals(networks: NodeSnapshot["networks"]): Traffic | null {
  const active = networks.filter((network) => isMeasuringNetwork(network.status));
  if (!active.length) return null;
  const totals = { upload: 0, download: 0 };
  for (const network of active) {
    const counts = trafficCounters(network);
    if (!counts) return null;
    totals.upload += counts.upload;
    totals.download += counts.download;
  }
  return totals;
}

export function observedPaths(peers: NodeSnapshot["peers"]) {
  const paths = new Map<string, { direct: number; relay: number; observed: number }>();
  for (const peer of peers) {
    if (peer.online !== true) continue;
    const counts = paths.get(peer.network_name) ?? { direct: 0, relay: 0, observed: 0 };
    if (peer.last_tx_path === "direct" || peer.last_tx_path === "relay") counts[peer.last_tx_path] += 1;
    counts.observed += 1;
    paths.set(peer.network_name, counts);
  }
  return paths;
}

function meshQuality(peers: NodeSnapshot["peers"], active: Map<string, NetworkCounters>): NetworkQuality[] {
  const networks = new Map<string, {
    live: boolean;
    onlinePeers: number;
    uptime: number;
    lastDisconnectedAt: number | null;
    rtts: number[];
    variations: number[];
    probes: number;
    lost: number;
  }>();
  for (const [name, counters] of active) {
    networks.set(name, {
      live: counters.live,
      onlinePeers: 0,
      uptime: counters.uptime,
      lastDisconnectedAt: counters.lastDisconnectedAt,
      rtts: [],
      variations: [],
      probes: 0,
      lost: 0,
    });
  }
  for (const peer of peers) {
    if (peer.online !== true) continue;
    const quality = networks.get(peer.network_name);
    if (!quality) continue;
    quality.onlinePeers += 1;
    if (nonnegative(peer.rtt_us)) quality.rtts.push(peer.rtt_us / 1_000);
    if (nonnegative(peer.rtt_variation_us)) quality.variations.push(peer.rtt_variation_us / 1_000);
    if (
      (peer.p2p_active || nonnegative(peer.rtt_us)) &&
      nonnegative(peer.loss_probe_count) &&
      peer.loss_probe_count > 0 &&
      nonnegative(peer.loss_rate) &&
      peer.loss_rate <= 1
    ) {
      quality.probes += peer.loss_probe_count;
      quality.lost += Math.round(peer.loss_rate * peer.loss_probe_count);
    }
  }
  return [...networks.entries()].map(([network, quality]) => ({
    network,
    available: quality.live,
    onlinePeers: quality.onlinePeers,
    latency: median(quality.rtts),
    variation: median(quality.variations),
    loss: quality.probes > 0 ? quality.lost / quality.probes * 100 : null,
    samples: quality.probes,
    uptime: quality.uptime,
    lastDisconnectedAt: quality.lastDisconnectedAt,
  }));
}

let sharedTelemetry: OverviewTelemetry = EMPTY_TELEMETRY;
let sharedSampledAt: number | null = null;

// One bandwidth history per node session: the overview and the traffic page
// share it so switching tabs never throws away the sampled window.
export function useOverviewTelemetry(
  snapshot: NodeSnapshot,
  sampledAt: number | null,
): OverviewTelemetry {
  const [telemetry, setTelemetry] = useState(sharedTelemetry);
  if (telemetry !== sharedTelemetry) setTelemetry(sharedTelemetry);
  useEffect(() => {
    if (sampledAt === null) {
      if (sharedSampledAt !== null) {
        sharedSampledAt = null;
        sharedTelemetry = EMPTY_TELEMETRY;
        setTelemetry(sharedTelemetry);
      }
      return;
    }
    if (sharedSampledAt === sampledAt) return;
    sharedSampledAt = sampledAt;
    sharedTelemetry = measureOverview(sharedTelemetry, snapshot, sampledAt);
    setTelemetry(sharedTelemetry);
  }, [sampledAt, snapshot]);
  return telemetry;
}

export function measureOverview(
  previous: OverviewTelemetry,
  snapshot: NodeSnapshot,
  at: number | null,
): OverviewTelemetry {
  if (at === null) return EMPTY_TELEMETRY;
  const networks = new Map<string, NetworkCounters>();
  for (const network of snapshot.networks) {
    if (!isMeasuringNetwork(network.status)) continue;
    networks.set(network.name, {
      traffic: trafficCounters(network),
      uptime: network.uptime_secs,
      lastDisconnectedAt: network.last_disconnected_at_unix_ms ?? null,
      live: true,
    });
  }
  // Quality covers every known network, including networks without a live
  // runtime interface. Those are reported as not measured instead of as an
  // endless warm-up.
  const qualityNetworks = new Map<string, NetworkCounters>();
  for (const name of knownNetworkNames(snapshot)) {
    qualityNetworks.set(name, networks.get(name) ?? { traffic: null, uptime: 0, lastDisconnectedAt: null, live: false });
  }
  if (!qualityNetworks.size) return EMPTY_TELEMETRY;

  const baseline = previous.sample;
  const elapsed = baseline ? at - baseline.at : 0;
  const sameSet = baseline?.networks.size === networks.size && [...networks.keys()].every((name) => baseline.networks.has(name));
  const continuous = sameSet && [...networks].every(([name, next]) => next.uptime >= baseline.networks.get(name)!.uptime);
  if (continuous && elapsed >= 0 && elapsed < 900) return previous;

  let upload: number | null = null;
  let download: number | null = null;
  if (baseline && continuous && elapsed <= OVERVIEW_MAX_SAMPLE_GAP_MS && elapsed > 0) {
    let uploaded = 0;
    let downloaded = 0;
    let comparable = true;
    for (const [name, next] of networks) {
      const older = baseline.networks.get(name)?.traffic;
      if (!older || !next.traffic || next.traffic.upload < older.upload || next.traffic.download < older.download) {
        comparable = false;
        break;
      }
      uploaded += next.traffic.upload - older.upload;
      downloaded += next.traffic.download - older.download;
    }
    if (comparable) {
      upload = (uploaded * 8_000) / elapsed;
      download = (downloaded * 8_000) / elapsed;
    }
  }

  // A gap in a continuing connection stays visible as a missing point;
  // never derive a rate across it or connect the strokes on either side.
  const history = continuous && elapsed >= 0 ? previous.points : [];
  const prevRates = continuous && elapsed >= 0 ? previous.rateHistory : [];
  const nextRates = prevRates.filter((point) => point.at >= at - TRAFFIC_RATE_HISTORY_MS);
  if (upload !== null && download !== null) {
    nextRates.push({ at, upload: upload / 8, download: download / 8 });
  }
  return {
    sample: { at, networks },
    points: [
      ...history.filter((point) => point.at >= at - OVERVIEW_GRAPH_MS),
      { at, upload, download, quality: meshQuality(snapshot.peers, qualityNetworks) },
    ],
    rateHistory: nextRates,
  };
}
