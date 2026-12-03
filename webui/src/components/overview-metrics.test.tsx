import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import fixture from "../../../contracts/typescript/fixtures/product-visual-snapshot.json";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import { installTestI18nRuntime } from "../test/runtime";
import { OverviewMetrics } from "./overview-metrics";

const sampleSource = fixture.snapshot as NodeSnapshot;
const active = sampleSource.networks[0];

function sample(delta: number): NodeSnapshot {
  return {
    ...sampleSource,
    networks: [{ ...active, status: "online", last_disconnected_at_unix_ms: 50, traffic: {
      ...active.traffic,
      tun_tx_bytes: active.traffic.tun_tx_bytes + delta * 2,
      tun_rx_bytes: active.traffic.tun_rx_bytes + delta,
    } }],
    peers: [{ ...sampleSource.peers[0], network_name: active.name, online: true, rtt_us: 18_500,
      loss_probe_count: 10, loss_rate: 0, rtt_variation_us: 1_300 }],
  };
}

const props = {
  locale: "en" as const,
  onExitDetails: vi.fn(),
  formatDuration: (seconds: number) => `${seconds}s`,
  formatTimestamp: (ms: number) => `at ${ms}`,
};

afterEach(cleanup);

it("combines real samples in one shared plot and clears measurements when stale", () => {
  installTestI18nRuntime();
  const { rerender } = render(<OverviewMetrics {...props} snapshot={sample(0)} sampledAt={1_000} />);
  const metrics = screen.getByTestId("overview-metrics");
  const graph = screen.getByTestId("overview-traffic-graph");
  const readings = () => Array.from(metrics.querySelectorAll(".overview-series-legend dd, .overview-quality-readings dd"), (element) => element.textContent);
  expect(readings()).toEqual(["—", "—", "18.5 ms", "0%"]);
  expect(graph.querySelectorAll("polyline")).toHaveLength(0);
  rerender(<OverviewMetrics {...props} snapshot={sample(1_000_000)} sampledAt={2_000} />);
  expect(readings()).toEqual(["16 Mbps", "8 Mbps", "18.5 ms", "0%"]);
  rerender(<OverviewMetrics {...props} snapshot={sample(1_500_000)} sampledAt={3_000} />);
  expect(graph.querySelectorAll("svg")).toHaveLength(1);
  expect(graph.querySelectorAll("polyline")).toHaveLength(2);
  expect(graph.querySelectorAll("polygon")).toHaveLength(2);
  rerender(<OverviewMetrics {...props} snapshot={sample(1_500_000)} sampledAt={null} />);
  expect(readings()).toEqual(["—", "—", "—", "—"]);
  expect(graph.querySelectorAll("polyline")).toHaveLength(0);
});

it("keeps the chart mounted, drawing only measured zero and retaining nonzero samples until they expire", () => {
  installTestI18nRuntime();
  const { rerender } = render(<OverviewMetrics {...props} snapshot={sample(0)} sampledAt={1_000} />);
  const graph = screen.getByTestId("overview-traffic-graph");
  const plot = graph.querySelector("svg");
  expect(graph).toHaveAttribute("data-state", "unmeasured");
  expect(plot).toBeInTheDocument();
  expect(graph.querySelectorAll("circle, polyline")).toHaveLength(0);
  expect(graph.querySelector(".overview-graph-scale")).toBeEmptyDOMElement();
  expect(screen.queryByRole("slider")).not.toBeInTheDocument();
  rerender(<OverviewMetrics {...props} snapshot={sample(0)} sampledAt={2_000} />);
  expect(graph).toHaveAttribute("data-state", "idle");
  expect(graph.querySelector("svg")).toBe(plot);
  expect(graph.querySelector(".overview-graph-scale")).toHaveTextContent(/^0 bps$/);
  expect(graph.querySelectorAll('circle[cy="160"]')).toHaveLength(2);
  expect(graph.querySelectorAll("polyline, polygon")).toHaveLength(0);
  rerender(<OverviewMetrics {...props} snapshot={sample(100_000)} sampledAt={3_000} />);
  rerender(<OverviewMetrics {...props} snapshot={sample(100_000)} sampledAt={4_000} />);
  expect(graph).toHaveAttribute("data-state", "history");
  const slider = screen.getByRole("slider");
  expect(slider).toHaveAttribute("aria-valuetext", expect.stringContaining("0 bps"));
  fireEvent.focus(slider);
  fireEvent.keyDown(slider, { key: "ArrowLeft" });
  expect(slider).toHaveAttribute("aria-valuetext", expect.stringContaining("1.6 Mbps"));
  expect(screen.getByTestId("overview-graph-inspection")).toHaveTextContent("800 Kbps");
  fireEvent.keyDown(slider, { key: "Escape" });
  expect(screen.queryByTestId("overview-graph-inspection")).not.toBeInTheDocument();
  rerender(<OverviewMetrics {...props} snapshot={sample(100_000)} sampledAt={63_100} />);
  expect(graph).toHaveAttribute("data-state", "idle");
  expect(graph.querySelectorAll('circle[cy="160"]')).toHaveLength(2);
  expect(slider).toHaveAttribute("aria-valuetext", expect.stringContaining("—"));
  rerender(<OverviewMetrics {...props} snapshot={sample(100_000)} sampledAt={64_100} />);
  expect(graph).toHaveAttribute("data-state", "idle");
  rerender(<OverviewMetrics {...props} snapshot={sample(100_000)} sampledAt={65_100} />);
  expect(graph.querySelectorAll("polyline")).toHaveLength(2);
  expect(graph.querySelector("polyline")).toHaveAttribute("points", "590,160 600,160");
  expect(graph.querySelector("polygon")).toBeNull();
});

it("does not bridge a missing interval or fill under isolated measurements", () => {
  installTestI18nRuntime();
  const { rerender } = render(<OverviewMetrics {...props} snapshot={sample(0)} sampledAt={1_000} />);
  rerender(<OverviewMetrics {...props} snapshot={sample(10_000)} sampledAt={2_000} />);
  rerender(<OverviewMetrics {...props} snapshot={sample(20_000)} sampledAt={15_000} />);
  rerender(<OverviewMetrics {...props} snapshot={sample(30_000)} sampledAt={16_000} />);
  const graph = screen.getByTestId("overview-traffic-graph");
  expect(graph.querySelectorAll("circle")).toHaveLength(4);
  expect(graph.querySelectorAll("polyline, polygon")).toHaveLength(0);
});

it("progressively discloses jitter, uptime, and the last disconnect; only names a confirmed exit", () => {
  installTestI18nRuntime();
  const snapshot = { ...sample(0), traffic_exit_name: "Gateway", traffic_session: { state: "migrating" as const } };
  const { rerender } = render(<OverviewMetrics {...props} snapshot={snapshot} sampledAt={1_000} />);
  const details = screen.getByTestId("overview-quality-details");
  const exit = screen.getByTestId("overview-traffic-session");
  const summary = details.closest("details")!.querySelector("summary")!;
  expect(details).not.toBeVisible();
  expect(exit).not.toHaveTextContent("Gateway");
  fireEvent.click(summary);
  expect(details).toBeVisible();
  expect(details).toHaveTextContent("1.3 ms");
  expect(details).toHaveTextContent(`${active.uptime_secs}s`);
  expect(details).toHaveTextContent("at 50");
  rerender(<OverviewMetrics {...props} snapshot={{ ...snapshot, traffic_session: { state: "protected" } }} sampledAt={1_000} />);
  expect(exit).toHaveTextContent("Gateway");
  fireEvent.click(exit.querySelector("button")!);
  expect(props.onExitDetails).toHaveBeenCalledOnce();
  rerender(<OverviewMetrics {...props} snapshot={{ ...snapshot, traffic_session: { state: "protected" } }} sampledAt={null} unavailable />);
  expect(exit).not.toHaveTextContent("Gateway");
  expect(details).not.toHaveTextContent("at 50");
});
