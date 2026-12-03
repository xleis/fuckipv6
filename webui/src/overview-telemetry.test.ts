import { describe, expect, it } from "vitest";
import fixture from "../../contracts/typescript/fixtures/product-visual-snapshot.json";
import type { NodeNetworkSnapshot, NodePeerSnapshot } from "../../contracts/typescript/node-contract-v1";
import { connectionTotals, EMPTY_TELEMETRY, measureOverview, observedPaths } from "./overview-telemetry";

const network = (name: string, upload: number, download: number, uptime = 100): NodeNetworkSnapshot => ({
  ...fixture.snapshot.networks[0] as NodeNetworkSnapshot,
  name,
  status: "online",
  uptime_secs: uptime,
  traffic: { ...fixture.snapshot.networks[0].traffic, tun_rx_bytes: upload, tun_tx_bytes: download },
});

const peer = (name: string, online: boolean, rtt: number | null): NodePeerSnapshot => ({
  ...fixture.snapshot.peers[0] as NodePeerSnapshot,
  network_name: name,
  online,
  rtt_us: rtt,
});

describe("overview telemetry", () => {
  it("uses elapsed time and counts each live network once, in the device's directions", () => {
    const peers = [peer("home", true, 10_000), peer("work", true, 30_000), peer("work", false, 80_000), peer("missing", true, 5_000), peer("home", true, null)];
    const sample = measureOverview(EMPTY_TELEMETRY, { networks: [network("home", 12, 10), network("work", 20, 20)], peers }, 1_000);
    expect(sample.points.at(-1)).toMatchObject({ upload: null, download: null, latency: 20 });
    const snapshot = { networks: [network("work", 520, 1020), network("home", 262, 760)], peers };
    const active = measureOverview(sample, snapshot, 3_000);
    expect(active.points.at(-1)).toMatchObject({ upload: 3_000, download: 7_000, latency: 20 });
    expect(measureOverview(active, snapshot, 3_050)).toBe(active);
    const idle = measureOverview(active, snapshot, 7_000);
    expect(idle.points.at(-1)).toMatchObject({ upload: 0, download: 0 });
  });

  it("does not turn resets or changes to the set of networks into speed spikes", () => {
    const first = measureOverview(EMPTY_TELEMETRY, { networks: [network("home", 100, 50)], peers: [] }, 1_000);
    const reset = measureOverview(first, { networks: [network("home", 10, 500, 1)], peers: [] }, 2_000);
    expect(reset.points.at(-1)).toMatchObject({ upload: null, download: null, latency: null });
    const joined = measureOverview(reset, { networks: [network("home", 20, 800, 2), network("work", 500_000, 500_000)], peers: [] }, 3_000);
    expect(joined.points.at(-1)).toMatchObject({ upload: null, download: null });
    expect(measureOverview(joined, { networks: [], peers: [] }, 4_000)).toBe(EMPTY_TELEMETRY);
  });

  it("ignores unknown quality, pools completed probes and keeps a real zero variation", () => {
    const snapshot = { networks: [network("home", 1, 2)], peers: [
      { ...peer("home", true, null), loss_rate: 0, loss_probe_count: 0 },
      { ...peer("home", true, 18_000), loss_rate: 0.5, loss_probe_count: 2, rtt_variation_us: 0 },
      { ...peer("home", true, 22_000), loss_rate: 0, loss_probe_count: 8, rtt_variation_us: 2_000 },
      { ...peer("home", false, 1_000), loss_rate: 1, loss_probe_count: 100, rtt_variation_us: 90_000 },
    ] };
    expect(measureOverview(EMPTY_TELEMETRY, snapshot, 1_000).points[0]).toMatchObject({
      latency: 20, loss: 10, variation: 1,
    });
    expect(measureOverview(EMPTY_TELEMETRY, { ...snapshot, peers: snapshot.peers.slice(0, 1) }, 1_000).points[0]).toMatchObject({
      latency: null, loss: null, variation: null,
    });
  });

  it("counts only observed paths and live network counters", () => {
    const networks = [network("home", 100, 200), { ...network("old", 10, 20), status: "offline" as const }];
    expect(connectionTotals(networks)).toEqual({ upload: 100, download: 200 });
    expect(connectionTotals(networks.slice(1))).toBeNull();
    expect(observedPaths([
      { ...peer("home", true, null), last_tx_path: "direct" },
      { ...peer("home", true, null), last_tx_path: "relay" },
      { ...peer("home", true, null), p2p_active: false },
      { ...peer("home", false, null), last_tx_path: "relay" },
    ]).get("home")).toEqual({ direct: 1, relay: 1, observed: 3 });
  });

  it("clears stale readings and preserves lacunae without treating long gaps as zero", () => {
    const snapshot = { networks: [network("home", 500, 500)], peers: [] };
    const first = measureOverview(EMPTY_TELEMETRY, snapshot, 1_000);
    expect(measureOverview(first, snapshot, null)).toBe(EMPTY_TELEMETRY);
    const moving = measureOverview(first, { networks: [network("home", 600, 600)], peers: [] }, 2_000);
    const resumed = measureOverview(moving, snapshot, 20_000);
    expect(resumed.points.map(({ at, upload }) => [at, upload])).toEqual([[1_000, null], [2_000, 800], [20_000, null]]);
  });
});
