import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import productFixture from "../../../contracts/typescript/fixtures/product-visual-snapshot.json";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import { installTestI18nRuntime, translated } from "../test/runtime";
import { MessagePage } from "./message-page";

class TestSocket {
  static OPEN = 1;
  readyState = 0;
  bufferedAmount = 0;
  binaryType = "";
  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent) => void) | null = null;
  onclose: ((event: CloseEvent) => void) | null = null;
  send = vi.fn();
  close = vi.fn(() => { this.readyState = 3; });
  constructor(readonly url: string) { sockets.push(this); }
}
let sockets: TestSocket[] = [];
const snapshot = productFixture.snapshot as NodeSnapshot;

beforeEach(() => {
  sockets = [];
  installTestI18nRuntime();
  vi.stubGlobal("WebSocket", TestSocket);
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("MessagePage", () => {
  it("explains how to start when the mesh has no online members", () => {
    render(<MessagePage snapshot={{ ...snapshot, peers: [] }} locale="en" />);
    expect(screen.getByRole("heading", { name: translated("message.no_peers") })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: translated("message.start_chat") })).not.toBeInTheDocument();
  });

  it("accepts an incoming invitation from its actual caller", async () => {
    const user = userEvent.setup();
    render(<MessagePage snapshot={snapshot} locale="en" />);
    await waitFor(() => expect(sockets.some(socket => String(socket.url).includes("/api/v1/message/inbox"))).toBe(true));
    const inbox = sockets.find(socket => String(socket.url).includes("/api/v1/message/inbox"))!;
    act(() => inbox.onmessage?.(new MessageEvent("message", { data: "peer-london" })));
    await user.click(await screen.findByRole("button", { name: translated("message.accept") }));
    await waitFor(() => expect(sockets.some(socket => String(socket.url).includes("/api/v1/message/session"))).toBe(true));
    const session = sockets.find(socket => String(socket.url).includes("/api/v1/message/session"))!;
    expect(new URL(String(session.url)).searchParams.get("peer")).toBe("peer-london");
    expect(new URL(String(session.url)).searchParams.get("notify")).toBe("false");
  });

  it("connects through the authenticated session socket and sends a bounded text message", async () => {
    const user = userEvent.setup();
    render(<MessagePage snapshot={snapshot} locale="en" />);
    expect(await screen.findByRole("button", { name: translated("message.start_chat") })).toBeEnabled();
    await user.click(screen.getByRole("button", { name: translated("message.start_chat") }));
    await waitFor(() => expect(sockets.some(socket => String(socket.url).includes("/api/v1/message/session"))).toBe(true));
    const session = sockets.find(socket => String(socket.url).includes("/api/v1/message/session"));
    expect(new URL(String(session!.url)).searchParams.get("notify")).toBe("true");
    session!.readyState = 1;
    act(() => session!.onmessage?.(new MessageEvent("message", { data: "ready" })));
    const composer = await screen.findByRole("textbox", { name: translated("message.message_label") });
    await user.type(composer, "Hello mesh{Enter}");
    expect(screen.getByText("Hello mesh")).toBeInTheDocument();
    const frame = session!.send.mock.calls[0][0] as Uint8Array;
    expect(frame[0]).toBe(1);
    expect(new TextDecoder().decode(frame.subarray(1))).toBe("Hello mesh");
  });
});
