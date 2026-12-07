import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import manifestFixture from "../../../contracts/typescript/fixtures/node-manifest.json";
import productFixture from "../../../contracts/typescript/fixtures/product-visual-snapshot.json";
import type {
  ConfigurationApplyResult,
  ConfigurationDocument,
  ConfigurationHistoryEntry,
  ConfigurationPreview,
  NodeCommandOutcome,
  NodeSnapshot,
  NodeUiAction,
  NodeUiManifest,
} from "../../../contracts/typescript/node-contract-v1";
import type { ActionValues } from "../contract/invariants";
import type { PageStateKind } from "../state-matrix";
import { installTestI18nRuntime } from "../test/runtime";
import {
  CONFIGURATION_ACTION_IDS,
  ConfigurationWorkflow,
  type ConfigurationDraftMemo,
} from "./configuration-workflow";

const manifest = manifestFixture as NodeUiManifest;
const snapshot = productFixture.snapshot as NodeSnapshot;
const actions = (manifest.pages.find((page) => page.id === "settings")?.actions ?? []).filter(
  (action) => CONFIGURATION_ACTION_IDS.has(action.id),
);

function documentAt(revision: number, mtu = 1280): ConfigurationDocument {
  return {
    schema_version: 1,
    revision,
    networks: { home: { mtu } },
  };
}

function previewAt(
  revision: number,
  mtu: number,
  overrides: Partial<ConfigurationPreview> = {},
): ConfigurationPreview {
  return {
    expected_revision: revision,
    current_revision: revision,
    candidate_revision: revision + 1,
    revision_conflict: false,
    current: documentAt(revision),
    candidate: documentAt(revision + 1, mtu),
    diffs: [
      {
        path: "/networks/home/mtu",
        before: 1280,
        after: mtu,
        impact: "restart_required",
      },
    ],
    validation_errors: [],
    has_changes: true,
    can_apply: true,
    ...overrides,
  };
}

function appliedAt(revision: number, mtu: number): ConfigurationApplyResult {
  return {
    previous_revision: revision,
    revision: revision + 1,
    no_op: false,
    document: documentAt(revision + 1, mtu),
    diffs: previewAt(revision, mtu).diffs,
    audit: historyAt(revision + 1, "apply"),
  };
}

function historyAt(revision: number, action: "apply" | "rollback" = "apply"): ConfigurationHistoryEntry {
  return {
    transaction_id: `tx-${revision}-${action}`,
    revision,
    previous_revision: revision - 1,
    action,
    target_revision: action === "rollback" ? revision - 2 : null,
    actor: "owner",
    source: "webui",
    occurred_at: "2026-11-02T00:00:00Z",
    changed_paths: ["/networks/home/mtu"],
  };
}

function renderWorkflow(onSubmit: (
  action: NodeUiAction,
  values: ActionValues,
) => Promise<NodeCommandOutcome>, overrides: {
  actions?: NodeUiAction[];
  connectionForm?: boolean;
  draft?: ConfigurationDraftMemo | null;
  onDraftChange?(draft: ConfigurationDraftMemo): void;
  pendingAction?: string | null;
  interactionBlocked?: PageStateKind | null;
} = {}) {
  return render(
    <ConfigurationWorkflow
      actions={overrides.actions ?? actions}
      snapshot={snapshot}
      selectedNetwork="home"
      locale="zh-CN"
      pendingAction={overrides.pendingAction ?? null}
      interactionBlocked={overrides.interactionBlocked ?? null}
      onSubmit={onSubmit}
      connectionForm={overrides.connectionForm}
      draft={overrides.draft}
      onDraftChange={overrides.onDraftChange}
    />,
  );
}

function controlReason(button: HTMLElement): string {
  return button
    .closest(".configuration-control")
    ?.querySelector(".control-reason")
    ?.textContent?.trim() ?? "";
}

beforeEach(() => {
  installTestI18nRuntime();
});

afterEach(() => {
  cleanup();
});

describe("transactional configuration workflow", () => {
  it("loads a document, previews an edit, confirms apply, and refreshes history", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(async (action: NodeUiAction): Promise<NodeCommandOutcome> => {
      switch (action.id) {
        case "get_configuration":
          return { status: "configuration", data: documentAt(2) };
        case "get_configuration_history":
          return { status: "configuration_history", data: [historyAt(2)] };
        case "preview_configuration":
          return { status: "configuration_preview", data: previewAt(2, 1400) };
        case "apply_configuration":
          return { status: "configuration_applied", data: appliedAt(2, 1400) };
        default:
          throw new Error(`unexpected action ${action.id}`);
      }
    });
    renderWorkflow(onSubmit);

    const editor = await screen.findByRole("textbox", {
      name: "translated:configuration.editor.label",
    });
    expect(editor).toHaveValue(JSON.stringify(documentAt(2).networks, null, 2));

    fireEvent.change(editor, {
      target: { value: JSON.stringify({ home: { mtu: 1400 } }, null, 2) },
    });
    await user.click(
      screen.getByRole("button", { name: "translated:configuration.preview" }),
    );

    expect((await screen.findAllByText("/networks/home/mtu")).length).toBeGreaterThan(0);
    expect(screen.getByText("translated:configuration.apply.ready")).toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "translated:configuration.apply" }),
    );
    await user.click(
      await screen.findByRole("button", {
        name: "translated:configuration.apply.confirm_action",
      }),
    );

    await waitFor(() => {
      expect(onSubmit).toHaveBeenCalledWith(
        expect.objectContaining({ id: "apply_configuration" }),
        expect.objectContaining({
          expected_revision: "2",
          networks: JSON.stringify({ home: { mtu: 1400 } }, null, 2),
        }),
      );
    });
    expect(await screen.findByText("translated:outcome.configuration_applied")).toBeInTheDocument();
    expect(screen.getByText("translated:configuration.audit.title")).toBeInTheDocument();
  });

  it("locates validation issues in the editor and blocks apply", async () => {
    const user = userEvent.setup();
    const invalidPreview = previewAt(2, 900, {
      can_apply: false,
      validation_errors: [
        {
          path: "/networks/home/mtu",
          code: "invalid_value",
          message: "MTU out of range",
        },
      ],
    });
    const onSubmit = vi.fn(async (action: NodeUiAction): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") {
        return { status: "configuration", data: documentAt(2) };
      }
      if (action.id === "get_configuration_history") {
        return { status: "configuration_history", data: [] };
      }
      if (action.id === "preview_configuration") {
        return { status: "configuration_preview", data: invalidPreview };
      }
      throw new Error(`unexpected action ${action.id}`);
    });
    renderWorkflow(onSubmit);

    const editor = await screen.findByRole("textbox", {
      name: "translated:configuration.editor.label",
    });
    fireEvent.change(editor, {
      target: { value: JSON.stringify({ home: { mtu: 900 } }, null, 2) },
    });
    await user.click(
      screen.getByRole("button", { name: "translated:configuration.preview" }),
    );

    const [issuePath] = await screen.findAllByText("/networks/home/mtu");
    await user.click(issuePath.closest("button")!);
    expect(editor).toHaveFocus();
    expect((editor as HTMLTextAreaElement).selectionStart).toBeGreaterThan(0);
    expect(
      screen.getByRole("button", { name: "translated:configuration.apply" }),
    ).toBeDisabled();
  });

  it("reports malformed JSON, imports a networks file, and reports revision conflicts", async () => {
    const user = userEvent.setup();
    let conflict = false;
    const onSubmit = vi.fn(async (action: NodeUiAction): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") {
        return { status: "configuration", data: documentAt(2) };
      }
      if (action.id === "get_configuration_history") {
        return { status: "configuration_history", data: [] };
      }
      if (action.id === "preview_configuration") {
        return {
          status: "configuration_preview",
          data: previewAt(2, 1500, conflict
            ? {
                current_revision: 3,
                revision_conflict: true,
                can_apply: false,
              }
            : {}),
        };
      }
      throw new Error(`unexpected action ${action.id}`);
    });
    const { container } = renderWorkflow(onSubmit);

    const editor = await screen.findByRole("textbox", {
      name: "translated:configuration.editor.label",
    });
    fireEvent.change(editor, { target: { value: "{not json" } });
    await user.click(
      screen.getByRole("button", { name: "translated:configuration.preview" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "translated:validation.configuration_json_invalid",
    );

    const raw = JSON.stringify({ networks: { home: { mtu: 1500 } } });
    const file = new File([raw], "settings.json", { type: "application/json" });
    Object.defineProperty(file, "text", { value: async () => raw });
    await user.upload(container.querySelector('input[type="file"]')!, file);
    expect(await screen.findByText("translated:configuration.imported_from")).toBeInTheDocument();
    expect(editor).toHaveValue(JSON.stringify({ home: { mtu: 1500 } }, null, 2));

    conflict = true;
    await user.click(
      screen.getByRole("button", { name: "translated:configuration.preview" }),
    );
    expect(
      (await screen.findAllByText("translated:configuration.revision_conflict")).length,
    ).toBeGreaterThan(0);
    expect(
      screen.getByRole("button", { name: "translated:configuration.apply" }),
    ).toBeDisabled();
  });

  it("keeps the original version with a restored draft until the user discards it", async () => {
    const user = userEvent.setup();
    const original = documentAt(5);
    const latest = documentAt(6, 1400);
    const editor = JSON.stringify(documentAt(5, 1500).networks, null, 2);
    const onSubmit = vi.fn(async (action: NodeUiAction): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") return { status: "configuration", data: latest };
      if (action.id === "get_configuration_history") return { status: "configuration_history", data: [] };
      if (action.id === "preview_configuration") return {
        status: "configuration_preview",
        data: previewAt(5, 1500, {
          current: latest, current_revision: 6, revision_conflict: true, can_apply: false,
        }),
      };
      throw new Error(`unexpected action ${action.id}`);
    });
    const onDraftChange = vi.fn<(draft: ConfigurationDraftMemo) => void>();
    renderWorkflow(onSubmit, {
      draft: { document: original, editor, history: [], preview: null, applied: null, importName: "", activeIssuePath: "" },
      onDraftChange,
    });

    expect(await screen.findByRole("alert")).toHaveTextContent("translated:configuration.draft_outdated");
    const textbox = screen.getByRole("textbox", { name: "translated:configuration.editor.label" });
    expect(textbox).toHaveValue(editor);
    expect(onDraftChange).toHaveBeenLastCalledWith(expect.objectContaining({ document: original, editor }));

    const previewButton = screen.getByRole("button", { name: "translated:configuration.preview" });
    await waitFor(() => expect(previewButton).toBeEnabled());
    await user.click(previewButton);
    expect(onSubmit).toHaveBeenCalledWith(expect.objectContaining({ id: "preview_configuration" }), {
      expected_revision: "5", networks: editor,
    });
    expect(screen.getByRole("button", { name: "translated:configuration.apply" })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "translated:configuration.discard_and_reload" }));
    await waitFor(() => expect(textbox).toHaveValue(JSON.stringify(latest.networks, null, 2)));
    expect(onDraftChange).toHaveBeenLastCalledWith(expect.objectContaining({ document: latest }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("replaces a clean editor and its version when reloading", async () => {
    const user = userEvent.setup();
    let current = documentAt(5);
    const onSubmit = vi.fn(async (action: NodeUiAction): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") return { status: "configuration", data: current };
      if (action.id === "get_configuration_history") return { status: "configuration_history", data: [] };
      throw new Error(`unexpected action ${action.id}`);
    });
    const onDraftChange = vi.fn<(draft: ConfigurationDraftMemo) => void>();
    renderWorkflow(onSubmit, { onDraftChange });
    const textbox = await screen.findByRole("textbox", { name: "translated:configuration.editor.label" });
    expect(textbox).toHaveValue(JSON.stringify(current.networks, null, 2));

    const reload = screen.getByRole("button", { name: "translated:configuration.reload_latest" });
    await waitFor(() => expect(reload).toBeEnabled());
    current = documentAt(6, 1400);
    await user.click(reload);

    const editor = JSON.stringify(current.networks, null, 2);
    await waitFor(() => expect(textbox).toHaveValue(editor));
    expect(onDraftChange).toHaveBeenLastCalledWith(expect.objectContaining({ document: current, editor }));
  });

  it("confirms rollback and exposes the resulting audit details", async () => {
    const user = userEvent.setup();
    const rollbackEntry = historyAt(4, "rollback");
    const onSubmit = vi.fn(async (
      action: NodeUiAction,
      values: ActionValues,
    ): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") {
        return { status: "configuration", data: documentAt(3) };
      }
      if (action.id === "get_configuration_history") {
        return { status: "configuration_history", data: [historyAt(2)] };
      }
      if (action.id === "rollback_configuration") {
        expect(values).toEqual({ expected_revision: "3", target_revision: "2" });
        return {
          status: "configuration_applied",
          data: {
            previous_revision: 3,
            revision: 4,
            no_op: false,
            document: documentAt(4),
            diffs: previewAt(3, 1280).diffs,
            audit: rollbackEntry,
          },
        };
      }
      throw new Error(`unexpected action ${action.id}`);
    });
    renderWorkflow(onSubmit);

    await user.click(
      await screen.findByRole("button", {
        name: "translated:configuration.rollback.action",
      }),
    );
    await user.click(
      screen.getByRole("button", {
        name: "translated:configuration.rollback.confirm_action",
      }),
    );

    expect(await screen.findByText("translated:configuration.audit.title")).toBeInTheDocument();
    expect(screen.getByText(rollbackEntry.transaction_id)).toBeInTheDocument();
    expect(onSubmit).toHaveBeenCalledWith(
      expect.objectContaining({ id: "rollback_configuration" }),
      { expected_revision: "3", target_revision: "2" },
    );
  });

  it("surfaces asynchronous command failures without applying the draft", async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(async (action: NodeUiAction): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") {
        return { status: "configuration", data: documentAt(2) };
      }
      if (action.id === "get_configuration_history") {
        return { status: "configuration_history", data: [] };
      }
      if (action.id === "preview_configuration") {
        throw new Error("control service unavailable");
      }
      throw new Error(`unexpected action ${action.id}`);
    });
    renderWorkflow(onSubmit);

    await screen.findByRole("textbox", {
      name: "translated:configuration.editor.label",
    });
    await user.click(
      screen.getByRole("button", { name: "translated:configuration.preview" }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "translated:common.operation_failed_generic",
    );
    expect(onSubmit).not.toHaveBeenCalledWith(
      expect.objectContaining({ id: "apply_configuration" }),
      expect.anything(),
    );
  });

  it("renders a visible reason for every control blocked by stale state", async () => {
    const onSubmit = vi.fn(async (action: NodeUiAction): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") {
        return { status: "configuration", data: documentAt(2) };
      }
      if (action.id === "get_configuration_history") {
        return { status: "configuration_history", data: [historyAt(1)] };
      }
      throw new Error(`unexpected action ${action.id}`);
    });
    const { container } = renderWorkflow(onSubmit, {
      interactionBlocked: "stale",
    });

    await screen.findByRole("textbox", {
      name: "translated:configuration.editor.label",
    });
    const disabled = Array.from(
      container.querySelectorAll<HTMLButtonElement>(
        ".configuration-workspace button:disabled",
      ),
    );
    expect(disabled.length).toBeGreaterThanOrEqual(5);
    for (const button of disabled) {
      expect(controlReason(button)).toBe("translated:state.stale.title");
    }
  });

  it("explains backend-unavailable apply, history and rollback actions", async () => {
    const user = userEvent.setup();
    const blockedActions = actions.map((action) =>
      ["apply_configuration", "rollback_configuration"].includes(action.id)
        ? { ...action, backend_status: "unavailable" as const }
        : action,
    );
    const onSubmit = vi.fn(async (action: NodeUiAction): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") {
        return { status: "configuration", data: documentAt(2) };
      }
      if (action.id === "get_configuration_history") {
        return { status: "configuration_history", data: [historyAt(1)] };
      }
      if (action.id === "preview_configuration") {
        return { status: "configuration_preview", data: previewAt(2, 1400) };
      }
      throw new Error(`unexpected action ${action.id}`);
    });
    renderWorkflow(onSubmit, { actions: blockedActions });

    const editor = await screen.findByRole("textbox", {
      name: "translated:configuration.editor.label",
    });
    fireEvent.change(editor, {
      target: { value: JSON.stringify({ home: { mtu: 1400 } }, null, 2) },
    });
    await user.click(
      screen.getByRole("button", { name: "translated:configuration.preview" }),
    );

    const apply = await screen.findByRole("button", {
      name: "translated:configuration.apply",
    });
    const rollback = await screen.findByRole("button", {
      name: "translated:configuration.rollback.action",
    });
    expect(apply).toBeDisabled();
    expect(rollback).toBeDisabled();
    expect(controlReason(apply)).toBe("translated:blocked.backend_unavailable");
    expect(controlReason(rollback)).toBe("translated:blocked.backend_unavailable");
  });

  it.each([
    {
      name: "validation errors",
      preview: previewAt(2, 1400, {
        can_apply: false,
        validation_errors: [
          {
            code: "invalid_value" as const,
            message: "mtu is invalid",
            path: "/networks/home/mtu",
          },
        ],
      }),
      reason: "translated:configuration.apply.invalid",
    },
    {
      name: "a revision conflict",
      preview: previewAt(2, 1400, {
        can_apply: false,
        current_revision: 3,
        revision_conflict: true,
      }),
      reason: "translated:configuration.apply.conflict",
    },
    {
      name: "no changes",
      preview: previewAt(2, 1280, {
        diffs: [],
        has_changes: false,
      }),
      reason: "translated:configuration.apply.no_changes",
    },
  ])("explains apply blocked by $name", async ({ preview, reason }) => {
    const user = userEvent.setup();
    const onSubmit = vi.fn(async (action: NodeUiAction): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") {
        return { status: "configuration", data: documentAt(2) };
      }
      if (action.id === "get_configuration_history") {
        return { status: "configuration_history", data: [] };
      }
      if (action.id === "preview_configuration") {
        return { status: "configuration_preview", data: preview };
      }
      throw new Error(`unexpected action ${action.id}`);
    });
    renderWorkflow(onSubmit);

    await screen.findByRole("textbox", {
      name: "translated:configuration.editor.label",
    });
    await user.click(
      screen.getByRole("button", { name: "translated:configuration.preview" }),
    );
    const apply = await screen.findByRole("button", {
      name: "translated:configuration.apply",
    });
    expect(apply).toBeDisabled();
    expect(controlReason(apply)).toBe(reason);
  });

  it("explains why the current revision cannot be rolled back", async () => {
    const onSubmit = vi.fn(async (action: NodeUiAction): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") {
        return { status: "configuration", data: documentAt(2) };
      }
      if (action.id === "get_configuration_history") {
        return { status: "configuration_history", data: [historyAt(2), historyAt(1)] };
      }
      throw new Error(`unexpected action ${action.id}`);
    });
    renderWorkflow(onSubmit);

    await screen.findAllByRole("button", {
      name: "translated:configuration.rollback.action",
    });
    const rollbackButtons = screen.getAllByRole("button", {
      name: "translated:configuration.rollback.action",
    });
    expect(rollbackButtons[0]).toBeDisabled();
    expect(controlReason(rollbackButtons[0]!)).toBe(
      "translated:configuration.rollback.current",
    );
    expect(rollbackButtons[1]).toBeEnabled();
  });
});


describe("editable connection settings", () => {
  const document: ConfigurationDocument = {
    schema_version: 1,
    revision: 5,
    networks: {
      home: {
        p2p: { listen_port: 3000, connect_timeout: 30, heartbeat_interval: 15, nat_detection: { enabled: true, stun_servers: ["stun.example:3478"] } },
        tun: { mtu: 1280, enabled: true },
        log: { level: "info", file: "/private/node.log" },
        credentials: "[redacted]",
      },
      studio: { p2p: { listen_port: 4000 }, tun: { mtu: 1400 } },
    },
  };

  function backend(failure?: "conflict" | "invalid_request") {
    return vi.fn(async (action: NodeUiAction, values: ActionValues): Promise<NodeCommandOutcome> => {
      if (action.id === "get_configuration") return { status: "configuration", data: document };
      if (action.id === "get_configuration_history") return { status: "configuration_history", data: [] };
      const networks = JSON.parse(String(values.networks)) as ConfigurationDocument["networks"];
      const candidate = { ...document, revision: 6, networks };
      if (action.id === "apply_configuration" && failure) return {
        status: "rejected", data: {
          code: failure, message: "", message_key: `error.${failure}`, category: "validation", retryable: false,
          details: failure === "conflict" ? { expected_revision: 5, current_revision: 6 } : {
            validation_issues: [{ path: "/networks/home/tun/mtu", code: "out_of_range", message: "MTU rejected by the node" }],
          },
        },
      };
      if (action.id === "apply_configuration") return {
        status: "configuration_applied",
        data: { ...appliedAt(5, 1500), document: candidate },
      };
      throw new Error(`unexpected action ${action.id}`);
    });
  }

  it("saves the full document while preserving hidden fields and changes across network selection", async () => {
    const user = userEvent.setup();
    const onSubmit = backend();
    renderWorkflow(onSubmit, { connectionForm: true });
    const port = await screen.findByRole("combobox", { name: "translated:settings.connection.listen_port" });
    await user.selectOptions(port, "51820");
    const picker = screen.getByRole("combobox", { name: "translated:common.choose_network" });
    await user.selectOptions(picker, "studio");
    const mtu = screen.getByRole("combobox", { name: "translated:settings.connection.mtu" });
    await user.selectOptions(mtu, "1500");
    await user.selectOptions(picker, "home");
    expect(port).toHaveValue("51820");
    await user.click(screen.getByRole("button", { name: "translated:settings.save" }));
    await screen.findByText("translated:management.restart_to_apply");
    const writes = onSubmit.mock.calls.filter(([action]) => ["preview_configuration", "apply_configuration"].includes(action.id));
    expect(writes.map(([action]) => action.id)).toEqual(["apply_configuration"]);
    expect(writes[0][1].expected_revision).toBe("5");
    expect(JSON.parse(String(writes[0][1].networks))).toEqual({
      home: { ...document.networks.home as object, p2p: {
        listen_port: 51820, connect_timeout: 30, heartbeat_interval: 15,
        nat_detection: { enabled: true, stun_servers: ["stun.example:3478"] },
      } },
      studio: { p2p: { listen_port: 4000 }, tun: { mtu: 1500 } },
    });
    expect(screen.getByRole("button", { name: "translated:settings.save" })).toBeDisabled();
  });

  it("shares form edits with the JSON editor and restores them after remounting", async () => {
    const user = userEvent.setup();
    const onSubmit = backend();
    let draft: ConfigurationDraftMemo | null = null;
    const onDraftChange = (next: ConfigurationDraftMemo) => { draft = next; };
    const first = renderWorkflow(onSubmit, { connectionForm: true, onDraftChange });
    const preset = await screen.findByRole("combobox", { name: "translated:settings.connection.timeout" });
    const exact = preset.closest(".preset-field")!.querySelector("details")!;
    expect(exact).not.toHaveAttribute("open");
    await user.click(within(exact).getByText("translated:form.exact_value"));
    const timeout = within(exact).getByRole("spinbutton");
    await user.clear(timeout);
    await user.type(timeout, "45");
    await user.click(screen.getByRole("button", { name: "translated:settings.json_editor" }));
    const editor = screen.getByRole("textbox", { name: "translated:configuration.editor.label" });
    expect(JSON.parse((editor as HTMLTextAreaElement).value).home.p2p.connect_timeout).toBe(45);
    first.unmount();
    renderWorkflow(onSubmit, { connectionForm: true, draft, onDraftChange });
    expect(await screen.findByRole("combobox", { name: "translated:settings.connection.timeout" })).toHaveValue("45");
    await waitFor(() => expect(screen.getByRole("button", { name: "translated:settings.save" })).toBeEnabled());
  });

  it("keeps edited values when the save reports a revision conflict", async () => {
    const user = userEvent.setup();
    const onSubmit = backend("conflict");
    renderWorkflow(onSubmit, { connectionForm: true });
    const mtu = await screen.findByRole("combobox", { name: "translated:settings.connection.mtu" });
    await user.selectOptions(mtu, "1500");
    await user.click(screen.getByRole("button", { name: "translated:settings.save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("translated:configuration.revision_conflict");
    expect(mtu).toHaveValue("1500");
    expect(onSubmit.mock.calls.filter(([action]) => action.id === "apply_configuration")).toHaveLength(1);
  });

  it("keeps the draft and shows a server validation issue beside its field", async () => {
    const user = userEvent.setup();
    const onSubmit = backend("invalid_request");
    renderWorkflow(onSubmit, { connectionForm: true });
    const mtu = await screen.findByRole("combobox", { name: "translated:settings.connection.mtu" });
    await user.selectOptions(mtu, "1500");
    await user.click(screen.getByRole("button", { name: "translated:settings.save" }));
    const field = screen.getByRole("group", { name: "translated:settings.connection.mtu" });
    expect(await within(field).findByText("MTU rejected by the node")).toBeInTheDocument();
    expect(mtu).toHaveValue("1500");
  });
});
