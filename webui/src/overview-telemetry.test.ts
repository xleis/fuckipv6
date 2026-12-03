import { describe, expect, it } from "vitest";
import fixture from "../../contracts/typescript/fixtures/product-visual-snapshot.json";
import type { NodeNetworkSnapshot, NodePeerSnapshot } from "../../contracts/typescript/node-contract-v1";
import { EMPTY_TELEMETRY, measureOverview } from "./overview-telemetry";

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

  it("clears unavailable and long-interrupted observations", () => {
    const snapshot = { networks: [network("home", 500, 500)], peers: [] };
    const first = measureOverview(EMPTY_TELEMETRY, snapshot, 1_000);
    expect(measureOverview(first, snapshot, null)).toBe(EMPTY_TELEMETRY);
    const resumed = measureOverview(first, snapshot, 20_000);
    expect(resumed.points).toEqual([{ at: 20_000, upload: null, download: null, latency: null }]);
  });
});
