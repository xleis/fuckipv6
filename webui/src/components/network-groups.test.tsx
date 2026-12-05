import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import manifestFixture from "../../../contracts/typescript/fixtures/node-manifest.json";
import productFixture from "../../../contracts/typescript/fixtures/product-visual-snapshot.json";
import type { NetworkGroupPreview, NetworkGroupState, NodeSnapshot, NodeUiManifest } from "../../../contracts/typescript/node-contract-v1";
import { installTestI18nRuntime, translated } from "../test/runtime";
import type { TopologyActionSubmit } from "../topology-actions";
import { NetworkGroups } from "./network-groups";

const networkId = `net_${"N".repeat(43)}`;
const otherNetworkId = `net_${"M".repeat(43)}`;
const manifest = manifestFixture as NodeUiManifest;
const actions = manifest.pages.flatMap((page) => page.actions).filter(({ id }) => id.endsWith("_network_groups"));
const snapshot = productFixture.snapshot as NodeSnapshot;

function groupState(id: string, revision = 1): NetworkGroupState {
  return {
    catalog: { network_id: id, revision, groups: [] },
    evaluations: [],
    available_members: [],
    can_rollback: false,
  };
}

function groupPreview(id: string, revision: number): NetworkGroupPreview {
  return {
    network_id: id,
    changes: {
      base_revision: revision,
      candidate_revision: revision + 1,
      applicable: true,
      added_group_ids: [],
      updated_group_ids: [],
      removed_group_ids: [],
      member_changes: [],
      permission_impact: [],
      identity_changes: 0,
      blocking_references: [],
    },
    affected_rule_ids: [],
    acl_impact: [],
  };
}

function panel(id: string, onSubmit: TopologyActionSubmit) {
  return <NetworkGroups key={id} networkId={id} networkName="home" actions={actions}
    snapshot={snapshot} locale="en" blocked={false} onSubmit={onSubmit} />;
}

function button(key: string) {
  return screen.getByRole("button", { name: translated(key) });
}

afterEach(cleanup);

it("requires a matching preview for the current draft, then applies the same edit and revision", async () => {
  installTestI18nRuntime();
  const user = userEvent.setup();
  const onSubmit = vi.fn<TopologyActionSubmit>(async (action) => {
    if (action.id === "preview_network_groups") {
      return { outcome: { status: "network_group_preview", data: groupPreview(networkId, 1) } };
    }
    return { outcome: { status: "network_groups", data: groupState(networkId, action.id === "apply_network_groups" ? 2 : 1) } };
  });
  render(panel(networkId, onSubmit));

  await user.click(button("action.list_network_groups"));
  await user.click(button("groups.create"));
  expect(button("groups.preview")).toBeDisabled();
  const name = screen.getByRole("textbox", { name: translated("groups.name") });
  await user.type(name, "Operators");
  expect(screen.queryByRole("button", { name: translated("groups.apply") })).toBeNull();
  await user.click(button("groups.preview"));
  expect(button("groups.apply")).toBeEnabled();

  await user.type(name, " East");
  expect(screen.queryByRole("button", { name: translated("groups.apply") })).toBeNull();
  await user.click(button("groups.preview"));
  await user.click(button("groups.apply"));

  const [preview, apply] = onSubmit.mock.calls.slice(-2);
  expect(preview[0].id).toBe("preview_network_groups");
  expect(apply[0].id).toBe("apply_network_groups");
  expect(apply[1]).toEqual(preview[1]);
  expect(apply[1]).toMatchObject({ network_id: networkId, expected_revision: "1" });
  expect(JSON.parse(String(apply[1].edit_json)).upserts[0].name).toBe("Operators East");
  expect(screen.queryByRole("textbox", { name: translated("groups.name") })).toBeNull();
});

it("keeps a rejected apply draft for refresh and discards it on a network switch", async () => {
  installTestI18nRuntime();
  const user = userEvent.setup();
  const onSubmit = vi.fn<TopologyActionSubmit>(async ({ id }, values) => {
    const target = String(values.network_id);
    if (id === "preview_network_groups") {
      return { outcome: { status: "network_group_preview", data: groupPreview(target, 1) } };
    }
    if (id === "apply_network_groups") {
      return { outcome: { status: "rejected", data: { category: "state", code: "conflict", message: "Group catalog changed", message_key: "groups.error.stale", retryable: true } } };
    }
    return { outcome: { status: "network_groups", data: groupState(target) } };
  });
  const view = render(panel(networkId, onSubmit));

  await user.click(button("action.list_network_groups"));
  await user.click(button("groups.create"));
  await user.type(screen.getByRole("textbox", { name: translated("groups.name") }), "Operators");
  await user.click(button("groups.preview"));
  await user.click(button("groups.apply"));
  expect(screen.getByRole("textbox", { name: translated("groups.name") })).toHaveValue("Operators");
  expect(button("groups.preview")).toBeDisabled();
  expect(within(screen.getByRole("alert")).getByText(translated("groups.error.stale"))).toBeVisible();

  view.rerender(panel(otherNetworkId, onSubmit));
  expect(screen.queryByRole("textbox", { name: translated("groups.name") })).toBeNull();
  await user.click(button("action.list_network_groups"));
  expect(onSubmit.mock.lastCall?.[1]).toEqual({ network_id: otherNetworkId });
  expect(button("groups.create")).toBeEnabled();
});
