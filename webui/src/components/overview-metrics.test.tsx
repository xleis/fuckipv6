import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import fixture from "../../../contracts/typescript/fixtures/product-visual-snapshot.json";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import { installTestI18nRuntime } from "../test/runtime";
import { OverviewMetrics } from "./overview-metrics";

afterEach(cleanup);

it("renders live rates, only charts real samples and clears the values when stale", () => {
  installTestI18nRuntime();
  const source = fixture.snapshot as NodeSnapshot;
  const active = source.networks[0];
  const sample = (delta: number): NodeSnapshot => ({
    ...source,
    networks: [{ ...active, status: "online", traffic: {
      ...active.traffic,
      tun_tx_bytes: active.traffic.tun_tx_bytes + delta * 2,
      tun_rx_bytes: active.traffic.tun_rx_bytes + delta,
    } }],
    peers: [{ ...source.peers[0], network_name: active.name, online: true, rtt_us: 18_500 }],
  });
  const { rerender } = render(<OverviewMetrics snapshot={sample(0)} sampledAt={1_000} locale="en" />);
  const metrics = screen.getByTestId("overview-metrics");
  const readings = () => Array.from(metrics.querySelectorAll("dd"), (element) => element.textContent);
  expect(readings()).toEqual(["—", "—", "18.5ms"]);
  expect(metrics.querySelectorAll(".overview-metric-trend")).toHaveLength(0);
  rerender(<OverviewMetrics snapshot={sample(1_000_000)} sampledAt={2_000} locale="en" />);
  expect(readings()).toEqual(["16Mbps", "8Mbps", "18.5ms"]);
  rerender(<OverviewMetrics snapshot={sample(1_500_000)} sampledAt={3_000} locale="en" />);
  rerender(<OverviewMetrics snapshot={sample(2_500_000)} sampledAt={4_000} locale="en" />);
  expect(metrics.querySelectorAll(".overview-metric-trend")).toHaveLength(3);
  rerender(<OverviewMetrics snapshot={sample(2_500_000)} sampledAt={null} locale="en" />);
  expect(readings()).toEqual(["—", "—", "—"]);
  expect(metrics.querySelectorAll(".overview-metric-trend")).toHaveLength(0);
});
