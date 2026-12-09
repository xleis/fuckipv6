import { afterEach, describe, expect, it, vi } from "vitest";
import type { NodeCommandHttpRequest, NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import {
  AuthenticationError,
  NodeReadTimeoutError,
  ReauthenticationRequiredError,
  cancelOperation,
  loadManifest,
  loadSnapshot,
  newIdempotencyKey,
  nextRequestId,
  sendCommand,
  waitForOperation,
} from "./client";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("node read deadlines", () => {
  it("aborts a stalled response body", async () => {
    vi.useFakeTimers();
    const fetch = vi.fn<typeof globalThis.fetch>(async () => ({
      json: () => new Promise(() => {}),
    } as Response));
    vi.stubGlobal("fetch", fetch);

    const failure = expect(loadManifest()).rejects.toBeInstanceOf(NodeReadTimeoutError);
    await vi.advanceTimersByTimeAsync(10_000);
    await failure;
    expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
  });

  it("starts the first snapshot request inline and cancels it when live state arrives", async () => {
    const fetch = vi.fn<typeof globalThis.fetch>(() => new Promise(() => {}));
    const worker = vi.fn();
    vi.stubGlobal("fetch", fetch);
    vi.stubGlobal("Worker", worker);
    const controller = new AbortController();

    const read = loadSnapshot(undefined, controller.signal);
    const failure = expect(read).rejects.toMatchObject({ name: "AbortError" });
    expect(fetch).toHaveBeenCalledOnce();
    expect(worker).not.toHaveBeenCalled();
    controller.abort();
    await failure;
    expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
  });

  it("terminates a stalled snapshot worker and allows a retry with a fresh worker", async () => {
    vi.useFakeTimers();
    const workers: StalledWorker[] = [];
    class StalledWorker {
      postMessage = vi.fn();
      terminate = vi.fn();

      constructor() {
        workers.push(this);
      }
    }
    vi.stubGlobal("Worker", StalledWorker);

    for (let attempt = 0; attempt < 2; attempt++) {
      const failure = expect(loadSnapshot({} as NodeSnapshot)).rejects.toBeInstanceOf(NodeReadTimeoutError);
      await vi.advanceTimersByTimeAsync(10_000);
      await failure;
      expect(workers[attempt]?.postMessage).toHaveBeenCalledOnce();
      expect(workers[attempt]?.terminate).toHaveBeenCalledOnce();
    }
    expect(workers).toHaveLength(2);
  });
});

describe("request identities", () => {
  it("allocates strictly increasing positive request ids", () => {
    const first = nextRequestId();
    const second = nextRequestId();
    expect(first).toBeGreaterThan(0);
    expect(second).toBe(first + 1);
  });

  it.each([
    { message_key: "permission.recent_authentication_required", params: {} },
    { params: { authorization_code: "permission.recent_authentication_required" } },
  ])("recognizes a recent-authentication command rejection: %j", async (problem) => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(
          JSON.stringify({
            schema_version: 1,
            request_id: 31,
            server_time: "2026-11-02T00:00:00Z",
            result: {
              request_id: 31,
              outcome: {
                status: "rejected",
                data: {
                  code: "authentication_required",
                  ...problem,
                },
              },
            },
            operation: null,
          }),
          { status: 401, headers: { "Content-Type": "application/json" } },
        ),
      ),
    );
    const envelope: NodeCommandHttpRequest = {
      schema_version: 1,
      idempotency_key: "reauth-test",
      request: {
        request_id: 31,
        command: {
          command: "preview_invitation",
          payload: {
            network_id: "net_test",
            coordinator_url: "wss://coordinator.example.test",
            code: `fkinv_${"A".repeat(43)}`,
          },
        },
      },
    };

    await expect(sendCommand(envelope)).rejects.toBeInstanceOf(
      ReauthenticationRequiredError,
    );
  });

  it("delivers the coordinator rejection from a non-success HTTP status", async () => {
    const outcome = {
      status: "rejected",
      data: { code: "permission_denied", message_key: "invitation.error.forbidden" },
    };
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({
      schema_version: 1,
      result: { request_id: 33, outcome },
    }), { status: 403 })));
    await expect(sendCommand({
      schema_version: 1,
      request: { request_id: 33, command: { command: "list_invitations", payload: { network_id: "net_test" } } },
    })).resolves.toMatchObject({ result: { outcome } });
  });

  it("keeps ordinary authentication failures distinct from reauthentication", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(
          JSON.stringify({
            code: "authentication_required",
            message: "owner session expired",
            request_id: 32,
          }),
          { status: 401, headers: { "Content-Type": "application/json" } },
        ),
      ),
    );
    const envelope: NodeCommandHttpRequest = {
      schema_version: 1,
      idempotency_key: "reauth-test",
      request: {
        request_id: 32,
        command: { command: "shutdown" },
      },
    };

    await expect(sendCommand(envelope)).rejects.toBeInstanceOf(
      AuthenticationError,
    );
  });

  it("allocates contract-valid unique idempotency keys", () => {
    const first = newIdempotencyKey();
    const second = newIdempotencyKey();
    expect(first).toMatch(/^idem_[A-Za-z0-9_-]{43}$/);
    expect(second).toMatch(/^idem_[A-Za-z0-9_-]{43}$/);
    expect(second).not.toBe(first);
  });

  it("reports every polled operation snapshot until it reaches a terminal state", async () => {
    let poll = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        poll += 1;
        return new Response(
          JSON.stringify({
            schema_version: 1,
            request_id: poll,
            server_time: `2026-11-02T00:00:0${poll}Z`,
            operation: {
              operation_id: "op-polled",
              state: poll === 1 ? "running" : "succeeded",
              stage: poll === 1 ? "stopping" : "stopped",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }),
    );
    const observed: string[] = [];

    const terminal = await waitForOperation("op-polled", {
      intervalMs: 1,
      onOperation: (operation) => observed.push(operation.state),
    });

    expect(poll).toBe(2);
    expect(observed).toEqual(["running", "succeeded"]);
    expect(terminal.state).toBe("succeeded");
  });

  it.each(["timeout", "cancel"])("aborts a stalled operation response on %s", async (reason) => {
    vi.useFakeTimers();
    const fetch = vi.fn<typeof globalThis.fetch>(async () => ({
      json: () => new Promise(() => {}),
    } as Response));
    vi.stubGlobal("fetch", fetch);
    const controller = new AbortController();
    const onOperation = vi.fn();
    const pending = waitForOperation("op-stalled", { timeoutMs: 50, signal: controller.signal, onOperation });
    const failure = reason === "timeout"
      ? expect(pending).rejects.toBeInstanceOf(NodeReadTimeoutError)
      : expect(pending).rejects.toHaveProperty("name", "AbortError");
    if (reason === "timeout") await vi.advanceTimersByTimeAsync(50);
    else controller.abort();
    await failure;
    expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
    expect(onOperation).not.toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("cancels an operation through the versioned POST endpoint", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          schema_version: 1,
          request_id: 41,
          server_time: "2026-11-03T00:00:00Z",
          operation: {
            operation_id: "op/with space",
            state: "running",
            stage: "cancelling",
            attempt: 1,
            max_attempts: 1,
            cancellable: true,
          },
        }),
        { status: 202, headers: { "Content-Type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    const operation = await cancelOperation("op/with space");

    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/operations/op%2Fwith%20space/cancel?schema_version=1",
      expect.objectContaining({ method: "POST" }),
    );
    expect(operation.operation_id).toBe("op/with space");
    expect(operation.stage).toBe("cancelling");
  });
});
