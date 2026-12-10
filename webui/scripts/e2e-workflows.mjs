#!/usr/bin/env node
/** Playwright journeys through the built WebUI against deterministic contract fixtures. */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { chromium } from "playwright";

import { startFixtureServer } from "./lib/fixture-server.mjs";

const exec = promisify(execFile);
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const DIST_ROOT = join(REPO_ROOT, "crates/client/src/webui/dist");
const FIXTURE_ROOT = join(REPO_ROOT, "contracts/typescript/fixtures");
const OUTPUT_ROOT = resolve(process.env.E2E_OUTPUT_DIR ?? join(REPO_ROOT, "target/e2e-webui"));
const SHARED_ROOT = join(OUTPUT_ROOT, "shared");
const CONFIGURATION_REVISION = 2;
const POLICY_REVISION = 7;

async function readJson(path) {
  return JSON.parse(await readFile(path, "utf8"));
}

async function verifyShell(page, server, manifest, modules, messages, record) {
  await page.goto(server.origin);
  const shell = page.locator(".app-shell");
  const sidebar = page.locator('[data-ui-region="sidebar"]:visible');
  await record("shell-renders", () => shell.waitFor());
  await record("main-pages-open-from-navigation", async () => {
    for (const key of ["nav.networks", "nav.nodes", "nav.routing", "nav.settings", "nav.overview"]) {
      const button = sidebar.locator(`.module-button[aria-label=${JSON.stringify(messages[key])}]`);
      await button.click();
      assert.equal(await button.getAttribute("aria-current"), "page");
    }
  });
  await record("document-lang", async () => {
    assert.equal(await page.locator("html").getAttribute("lang"), "en");
  });
  await record("tab-enters-the-shell", async () => {
    await page.keyboard.press("Tab");
    assert.equal(await shell.locator(":focus").count(), 1);
  });

  // Begin away from the initial Overview page so a no-op click cannot pass.
  for (const module of [...modules.slice(1), modules[0]]) {
    const button = sidebar.locator(`.module-button[aria-label=${JSON.stringify(messages[module.label_key])}]`);
    const target = manifest.pages.find((entry) => entry.id === module.default_page_id) ?? {
      id: module.default_page_id, title_key: `page.${module.default_page_id}`,
    };
    if (!await record(`module-${module.id}-clickable`, () => button.click())) continue;
    await record(`module-${module.id}-heading`, async () => {
      const title = messages[target.id === "networks" ? "network.tab.mine" : target.id === "settings" ? "nav.settings" : target.title_key];
      const main = page.locator(`.app-main[data-page="${target.id}"]`);
      const region = main.getByRole("region", { name: title, exact: true });
      await region.getByRole("heading", { level: 1, name: title, exact: true }).waitFor();
    });
    await record(`module-${module.id}-selected`, async () => {
      assert.equal(await button.getAttribute("aria-current"), "page");
      assert.equal(await sidebar.locator('button[aria-current="page"]').count(), 1);
    });
    if (target.id === "networks") {
      await record("network-landing-keeps-topology-and-joined-networks", async () => {
        await page.locator(".topology-stage").waitFor();
        await page.getByRole("button", { name: messages["action.create_network"], exact: true }).waitFor();
        await page.getByRole("button", { name: messages["network.view.list"], exact: true }).click();
        await page.getByTestId("joined-networks-section").waitFor();
        assert.equal(await page.getByTestId("discovery-results-section").count(), 0);
      });
      await record("network-discovery-opens-from-its-icon", async () => {
        const discover = page.getByRole("button", { name: messages["nav.network_discovery"], exact: true });
        assert.equal((await discover.textContent()).trim(), "");
        await discover.focus();
        await page.keyboard.press("Enter");
        await page.getByTestId("discovery-results-section").waitFor();
        assert.equal(await button.getAttribute("aria-current"), "page");
      });
    }
    if (target.id === "settings") {
      await record("settings-edits-language", () =>
        page.getByRole("combobox", { name: messages["common.language"], exact: true }).waitFor());
      await record("settings-edits-password", async () => {
        const passwordFields = page.locator('.settings-content input[type="password"]:visible');
        assert.equal(await passwordFields.count(), 0);
        await page.locator(".password-settings summary").click();
        assert.equal(await passwordFields.count(), 2);
        await page.locator(".password-settings summary").click();
        assert.equal(await page.getByTestId("configuration-workspace").count(), 0);
        assert.equal(await page.getByTestId("coordinator-governance-frozen").count(), 0);
      });
    }
  }
  await record("icon-buttons-labelled", async () => {
    assert.equal(await shell.getByRole("button", { name: /^\s*$/ }).count(), 0);
  });
}

async function verifyRuntimeActions(page, server, fixture, messages, record) {
  const runningSnapshot = fixture.snapshot;
  const commands = [];
  function recordCommand(request) {
    if (request.method() === "POST" && request.url().endsWith("/api/v1/commands")) {
      commands.push(request.postDataJSON().request.command.command);
    }
  }
  page.on("request", recordCommand);
  fixture.snapshot = { ...runningSnapshot, lifecycle: { ...runningSnapshot.lifecycle, phase: "failed" } };
  try {
    await page.goto(server.origin);
    await page.locator('[data-ui-region="sidebar"]').getByRole("button", { name: messages["nav.nodes"], exact: true }).click();
    const toolbar = page.getByRole("toolbar");
    const commandFeedback = page.getByTestId("page-command-surface").getByRole("status");
    await record("failed-node-start-runs-once-without-opening-a-dialog", async () => {
      await toolbar.getByRole("button", { name: messages["action.start_node"], exact: true }).click();
      await commandFeedback.waitFor();
      assert.deepEqual(commands, ["start_node"]);
      assert.equal(await page.getByRole("dialog").count(), 0);
    });
    await record("runtime-diagnostics-load-on-the-first-click", async () => {
      await toolbar.getByRole("button", { name: messages["action.get_node_diagnostics"], exact: true }).click();
      await page.getByTestId("runtime-diagnostics").getByText("diagnostic-runtime-e2e", { exact: true }).waitFor();
      assert.deepEqual(commands, ["start_node", "get_node_diagnostics"]);
      assert.equal(await page.getByRole("dialog").count(), 0);
    });
    await record("refresh-updates-the-runtime-page-on-the-first-click", async () => {
      // Only the explicit command returns the running snapshot at this point.
      await toolbar.getByRole("button", { name: messages["action.refresh_snapshot"], exact: true }).click();
      await toolbar.getByRole("button", { name: messages["action.restart_node"], exact: true }).waitFor();
      assert.deepEqual(commands, ["start_node", "get_node_diagnostics", "get_snapshot"]);
      assert.equal(await page.getByRole("dialog").count(), 0);
      assert.equal(await page.getByTestId("runtime-state").locator("time[datetime]").count(), 1);
      assert.equal(await page.getByText(messages["runtime.row.revision"], { exact: true }).count(), 0);
    });
    await record("restart-opens-the-consequence-confirmation-directly", async () => {
      const restart = toolbar.getByRole("button", { name: messages["action.restart_node"], exact: true });
      await restart.click();
      const dialog = page.getByRole("dialog", { name: messages["confirm.restart_node.title"] });
      await dialog.getByText(messages["confirm.restart_node.consequence"], { exact: true }).waitFor();
      assert.equal(await page.locator(".action-workspace").count(), 0);
      await page.keyboard.press("Escape");
      await dialog.waitFor({ state: "hidden" });
      await page.locator(".page-command-primary:focus").waitFor();
      assert.equal(commands.filter((command) => command === "restart_node").length, 0);
    });
  } finally {
    fixture.snapshot = runningSnapshot;
    page.off("request", recordCommand);
  }
}

async function verifyDesktopOverview(page, record) {
  await record("overview-uses-only-the-page-background", async () => {
    const overview = page.locator(".overview-stack");
    await overview.locator(".overview-network-row").first().hover();
    const painted = await overview.evaluate((stack) => {
      const view = stack.ownerDocument.defaultView;
      const nodes = [stack.closest(".workspace"), stack, ...stack.querySelectorAll("*")];
      return nodes.filter((node) => {
        if (!(node instanceof view.HTMLElement)) return false;
        const { backgroundColor, backgroundImage } = view.getComputedStyle(node);
        return backgroundColor !== "rgba(0, 0, 0, 0)" || backgroundImage !== "none";
      }).map((node) => node.className);
    });
    assert.deepEqual(painted, []);
  });
  await record("overview-keeps-rules-between-sections-not-between-rows", async () => {
    const overview = page.locator(".overview-stack");
    const rules = await overview.evaluate((stack) => {
      const view = stack.ownerDocument.defaultView;
      return [...stack.querySelectorAll(".overview-networks, .overview-activity, .overview-list-row")]
        .filter((node) => view.getComputedStyle(node).borderBlockStartWidth !== "0px")
        .map((node) => node.className);
    });
    assert.deepEqual(rules, ["overview-networks", "overview-activity"]);
  });
  await record("overview-lists-share-columns-and-insets", async () => {
    const overview = page.locator(".overview-stack");
    await overview.getByTestId("overview-activity").waitFor();
    const alignments = await overview.evaluate(async (stack) => {
      await stack.ownerDocument.fonts.ready;
      const bounds = (selector) => stack.querySelector(selector).getBoundingClientRect();
      const aligned = (a, b, edge) => Math.abs(bounds(a)[edge] - bounds(b)[edge]) <= 1;
      return {
        headings: aligned(".overview-networks h3", ".overview-activity h3", "left"),
        titles: aligned(".overview-network-label strong", ".overview-activity-row strong > span", "left"),
        detail: aligned(".overview-network-devices", ".overview-activity-row small", "left"),
        rightEdge: aligned(".overview-network-arrow", ".overview-activity-row time", "right"),
        shortcuts: aligned(".overview-shortcuts", ".overview-more", "right"),
      };
    });
    for (const [part, aligned] of Object.entries(alignments)) assert.ok(aligned, `${part} is not aligned`);
  });
  await record("overview-instrument-shares-heading-readout-and-footer-baselines", async () => {
    const overview = page.locator(".overview-stack");
    await overview.waitFor();
    const layout = await overview.evaluate(async (stack) => {
      await stack.ownerDocument.fonts.ready;
      const bounds = (selector) => stack.querySelector(selector).getBoundingClientRect();
      const aligned = (one, two, edge) => Math.abs(bounds(one)[edge] - bounds(two)[edge]) <= 1;
      return {
        headings: aligned(".overview-bandwidth h3", ".overview-quality h3", "top"),
        readouts: aligned(".overview-series-legend dd", ".overview-quality-readings dd", "top"),
        footerStart: aligned(".overview-volume", ".overview-exit", "top"),
        footerEnd: aligned(".overview-volume", ".overview-exit", "bottom"),
        sectionLeft: aligned(".overview-dashboard", ".overview-networks", "left"),
        sectionRight: aligned(".overview-dashboard", ".overview-networks", "right"),
        headingInset: aligned(".overview-header h1", ".overview-bandwidth h3", "left"),
      };
    });
    for (const [region, aligned] of Object.entries(layout)) assert.ok(aligned, `${region} is not aligned`);
  });
}

async function verifyCompactOverview(page, messages, record) {
  for (const width of [320, 390]) {
    await record(`overview-${width}px-fits-and-keeps-shortcuts`, async () => {
      await page.setViewportSize({ width, height: 844 });
      const overview = page.locator(".overview-stack");
      const shortcuts = overview.getByTestId("overview-shortcuts");
      await shortcuts.waitFor();
      await overview.evaluate((stack) => stack.ownerDocument.fonts.ready.then(() => undefined));
      for (const key of ["action.create_network", "shortcut.discover_networks", "action.join_network"]) {
        await shortcuts.getByRole("button", { name: messages[key], exact: true }).waitFor();
      }
      const graph = overview.getByTestId("overview-traffic-graph");
      assert.ok((await graph.locator("svg").boundingBox())?.height >= 120, "traffic graph collapsed");
      const overflow = await overview.evaluate((stack) => {
        const elements = [stack, ...stack.querySelectorAll(".overview-dashboard, .overview-bandwidth, .overview-quality, .overview-networks, .overview-shortcuts, .overview-list-row")];
        return elements.filter((element) => element.scrollWidth > element.clientWidth + 1)
          .map((element) => element.className);
      });
      assert.deepEqual(overflow, []);
      if (width === 390) {
        await page.screenshot({ path: join(OUTPUT_ROOT, "overview-390.png"), fullPage: true });
      }
    });
  }
}

async function verifyPreferences(page, messages, record) {
  const sidebar = page.locator('[data-ui-region="sidebar"]');
  await sidebar.getByRole("button", { name: messages["nav.settings"], exact: true }).click();
  await record("settings-persists-language", async () => {
    const language = page.getByRole("combobox", { name: messages["common.language"], exact: true });
    await Promise.all([
      page.waitForResponse((response) => response.url().endsWith("/api/v1/settings/language") && response.request().method() === "PUT"),
      language.selectOption("system"),
    ]);
    await page.reload();
    // Navigation is session-local, while the preference is saved by the backend.
    await sidebar.getByRole("button", { name: messages["nav.settings"], exact: true }).click();
    assert.equal(await language.inputValue(), "system");
  });
  await record("settings-screenshot", () => page.screenshot({ path: join(OUTPUT_ROOT, "settings-1440.png"), fullPage: true }));
  await record("connection-form-shares-json-draft", async () => {
    await page.locator(".settings-content").getByRole("button", { name: messages["nav.configuration"], exact: true }).click();
    const portName = messages["settings.connection.listen_port"];
    const preset = page.getByRole("combobox", { name: portName, exact: true });
    const port = page.getByRole("spinbutton", { name: `${portName} (${messages["form.exact_value"]})`, exact: true });
    const details = preset.locator("..").locator("details");
    assert.equal(await details.getAttribute("open"), null);
    await preset.selectOption("51820");
    assert.equal(await preset.inputValue(), "51820");
    await details.locator("summary").click();
    await port.fill("31000");
    await page.getByRole("button", { name: messages["settings.json_editor"], exact: true }).click();
    const editor = page.getByRole("textbox", { name: messages["configuration.editor.label"], exact: true });
    assert.ok(Object.values(JSON.parse(await editor.inputValue())).some((network) => network.p2p.listen_port === 31000));
    await page.getByRole("button", { name: messages["settings.json_editor"], exact: true }).click();
    assert.equal(await preset.inputValue(), "31000");
    assert.equal(await port.isVisible(), false);
    assert.equal(await page.getByRole("button", { name: messages["settings.save"], exact: true }).isEnabled(), true);
    await page.screenshot({ path: join(OUTPUT_ROOT, "connection-1440.png"), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    try {
      await details.locator("summary").click();
      await port.scrollIntoViewIfNeeded();
      assert.equal(await port.inputValue(), "31000");
      const bounds = await port.boundingBox();
      assert.ok(bounds.x >= 0 && bounds.x + bounds.width <= 391);
      await page.screenshot({ path: join(OUTPUT_ROOT, "connection-390.png"), fullPage: true });
    } finally {
      await page.setViewportSize({ width: 1440, height: 900 });
    }
  });
  await record("network-policy-is-under-the-selected-network", async () => {
    await sidebar.getByRole("button", { name: messages["nav.overview"], exact: true }).click();
    await page.locator(".overview-network-row").first().click();
    const network = page.locator('.app-main[data-page="network_details"]');
    await network.waitFor();
    assert.equal(await network.getByTestId("policy-workspace").count(), 0);
    await network.getByText(messages["network.tab.security"], { exact: true }).click();
    const security = page.locator('.app-main[data-page="network_security"]');
    await security.waitFor();
    await security.getByRole("region", { name: messages["policy.current.title"], exact: true }).getByText(
      messages["policy.current.revision"].replace("{revision}", POLICY_REVISION), { exact: true },
    ).waitFor();
    await security.getByRole("combobox", { name: messages["policy.field.resource_network_id"], exact: true }).waitFor();
    assert.equal(await security.locator("#policy-object-id").isVisible(), false);
    await page.screenshot({ path: join(OUTPUT_ROOT, "network-security-1440.png"), fullPage: true });
  });
}

async function verifyCompactForms(page, messages, record) {
  const sidebar = page.locator('[data-ui-region="sidebar"]');
  const overview = sidebar.getByRole("button", { name: messages["nav.overview"], exact: true });
  await page.setViewportSize({ width: 390, height: 844 });
  try {
    await record("activity-time-ranges-on-mobile", async () => {
      await overview.click();
      await page.getByRole("button", { name: messages["overview.activity.view_all"], exact: true }).click();
      const range = page.getByRole("combobox", { name: messages["form.time_range"], exact: true });
      const from = page.getByLabel(messages["activity.filter.from"], { exact: true });
      await range.waitFor();
      assert.equal(await from.isVisible(), false);
      await range.selectOption("7d");
      assert.equal(await range.inputValue(), "7d");
      await page.getByText(messages["form.custom_range"], { exact: true }).click();
      await from.fill("2026-01-01T00:00");
      assert.equal(await range.inputValue(), "custom");
      const bounds = await from.boundingBox();
      assert.ok(bounds.x >= 0 && bounds.x + bounds.width <= 391);
      await range.selectOption("");
      assert.equal(await from.inputValue(), "");
      await page.screenshot({ path: join(OUTPUT_ROOT, "activity-390.png"), fullPage: true });
    });
    await record("invitation-defaults-to-no-limits-on-mobile", async () => {
      await overview.click();
      await page.locator(".overview-network-row").first().click();
      await page.getByRole("button", { name: messages["action.create_invitation"], exact: true }).click();
      const card = page.getByTestId("action-card-create_invitation");
      const selection = (label) => card.locator("label.form-field").filter({
        has: page.getByText(label, { exact: true }),
      }).locator("select");
      const uses = selection(messages["field.invitation_max_uses"]);
      const expiry = selection(messages["invitations.expiry_duration"]);
      try {
        assert.equal(await uses.count(), 1);
        assert.equal(await expiry.count(), 1);
        assert.equal(await uses.isVisible(), false);
        assert.equal(await expiry.isVisible(), false);
        await card.getByText(messages["common.advanced_options"], { exact: true }).click();
        assert.equal(await uses.inputValue(), "0");
        assert.equal(await expiry.inputValue(), "0");
        await uses.selectOption("3");
        await page.screenshot({ path: join(OUTPUT_ROOT, "invitation-390.png"), fullPage: true });
        await card.getByRole("button", { name: messages["action.create_invitation"], exact: true }).click();
        await page.getByTestId("action-confirmation").getByRole("button", {
          name: messages["common.cancel"], exact: true,
        }).click();
        assert.equal(await card.isVisible(), true);
      } finally {
        await page.keyboard.press("Escape");
        if (await card.isVisible()) await page.keyboard.press("Escape");
      }
    });
  } finally {
    await page.setViewportSize({ width: 1440, height: 900 });
  }
}

async function verifyProfileConfirmation(page, fixture, messages, record) {
  const profile = fixture.snapshot.network_profiles[0];
  const update = messages["action.update_network_profile"];
  await record("profile-confirmation-is-clickable-and-uses-the-loaded-revision", async () => {
    await page.locator('[data-ui-region="sidebar"]').getByRole("button", {
      name: messages["nav.overview"], exact: true,
    }).click();
    await page.locator(".overview-network-row").first().click();
    const opener = page.getByTestId("network-overview").getByRole("button", { name: update, exact: true });
    await opener.click();
    const editor = page.getByTestId("action-card-update_network_profile");
    const submit = editor.getByRole("button", { name: update, exact: true });
    assert.equal(await editor.getByLabel(messages["field.expected_revision"], { exact: true }).count(), 0);
    assert.equal(await editor.getByLabel(messages["field.exit_selection_policy_json"], { exact: true }).count(), 0);
    const overlayColor = await page.locator(".action-workspace-overlay").evaluate((element) =>
      globalThis.getComputedStyle(element).backgroundColor);
    assert.equal(overlayColor, "rgba(31, 28, 23, 0.24)");

    await submit.click();
    const confirm = page.getByTestId("action-confirmation");
    await confirm.getByRole("button", { name: messages["common.cancel"], exact: true }).click();
    await submit.and(page.locator(":focus")).waitFor();

    await submit.click();
    const [request] = await Promise.all([
      page.waitForRequest((entry) => entry.method() === "POST" && entry.url().endsWith("/api/v1/commands")),
      confirm.getByRole("button", { name: messages["common.confirm_action"].replace("{action}", update), exact: true }).click(),
    ]);
    const command = request.postDataJSON().request.command;
    assert.equal(command.command, "update_network_profile");
    assert.equal(command.payload.expected_revision, profile.revision);
    assert.equal(Object.hasOwn(command.payload.update, "exit_selection_policy"), false);
    await editor.getByRole("alert").filter({ hasText: messages["error.network_profile_revision_conflict"] }).waitFor();
    await page.keyboard.press("Escape");
    await editor.waitFor({ state: "detached" });
  });
}

async function main() {
  await mkdir(SHARED_ROOT, { recursive: true });
  const [manifest, fixture, modules, { messages }] = await Promise.all([
    readJson(join(FIXTURE_ROOT, "node-manifest.json")),
    readJson(join(FIXTURE_ROOT, "product-visual-snapshot.json")),
    readJson(join(REPO_ROOT, "webui/src/navigation.json")),
    readJson(join(REPO_ROOT, "crates/common/assets/i18n.json")),
  ]);
  fixture.snapshot.memberships = fixture.snapshot.networks.map(({ name }) => ({
    network_id: name, network_name: name, node_id: fixture.snapshot.identity.node_id,
    role: "owner", state: "active", local_policy_revision: 1,
    created_at_unix_ms: Date.UTC(2026, 0, 1), updated_at_unix_ms: Date.UTC(2026, 0, 1),
  }));
  fixture.snapshot.embedded_services = [];
  const firstNetwork = fixture.snapshot.memberships[0];
  fixture.snapshot.network_profiles = [{
    name: firstNetwork.network_name, network_id: firstNetwork.network_id,
    purpose: "Fixture network", icon: "network", language: "und", region: "ZZ", tags: [],
    capability_declarations: [], visibility: "unlisted", join_mode: "invite_only",
    exit_contribution: "not_required", exit_contribution_scope: "not_applicable",
    exit_contribution_mode: "disabled", revision: 4, policy_revision: 2,
  }];
  const groupNetworkId = fixture.snapshot.memberships[0].network_id;
  fixture.snapshot.recent_activity = [{
    audit_id: "overview-layout-audit", actor: "node-owner", action: "network.create",
    resource: fixture.snapshot.networks[0].name, outcome: "succeeded",
    occurred_at_unix_ms: Date.UTC(2026, 0, 1), summary: "", details: {},
  }];
  const checks = [];
  const failures = [];
  const consoleErrors = [];
  const record = async (name, check) => {
    try {
      await check();
      checks.push({ name, status: "passed", detail: "" });
      return true;
    } catch (error) {
      checks.push({ name, status: "failed", detail: error.message });
      failures.push(`${name}: ${error.message}`);
      return false;
    }
  };
  let server;
  let browser;
  let browserVersion = null;
  try {
    await exec("cargo", ["run", "--quiet", "-p", "fuckipv6-common", "--example", "export-browser-assets", "--", SHARED_ROOT], { cwd: REPO_ROOT });
    server = await startFixtureServer({
      manifest, fixture, distRoot: DIST_ROOT, sharedAssets: SHARED_ROOT,
      commandOutcomes: {
        update_network_profile: {
          status: "rejected",
          data: {
            category: "validation", code: "conflict", message: "Fixture revision conflict",
            message_key: "error.network_profile_revision_conflict", retryable: true,
          },
        },
        start_node: { status: "completed", data: {} },
        get_snapshot: { status: "snapshot", data: fixture.snapshot },
        get_node_diagnostics: {
          status: "diagnostics",
          data: {
            diagnostic_id: "diagnostic-runtime-e2e", lifecycle: fixture.snapshot.lifecycle,
            started_at_unix_ms: 1_700_000_000_000, completed_at_unix_ms: 1_700_000_000_500,
            timed_out: false, checks: [], cleanup_candidate_networks: [], retained_owner_networks: [],
            recovery_actions: [], sanitized_report: "Fixture diagnostics",
            residue: {
              sessions_remaining: 0, listeners_remaining: 0, peers_remaining: 0, embedded_services_remaining: 0,
              configuration_retained: true, residual_networks: [], cleanup_steps: [], issues: [],
            },
          },
        },
        get_configuration: {
          status: "configuration",
          data: {
            schema_version: 1,
            revision: CONFIGURATION_REVISION,
            networks: Object.fromEntries(fixture.snapshot.configuration.networks.map(({ network_name, mtu }) => [network_name, { tun: { mtu }, p2p: { listen_port: 3000, connect_timeout: 30, heartbeat_interval: 15, nat_detection: { enabled: true } }, log: { level: "info" } }])),
          },
        },
        get_configuration_history: { status: "configuration_history", data: [] },
        get_policy: {
          status: "policy",
          data: { revision: POLICY_REVISION, snapshot: { local_policy: null, network_acls: [] } },
        },
        get_policy_history: {
          status: "policy_history",
          data: { current_revision: POLICY_REVISION, entries: [] },
        },
        list_network_groups: {
          status: "network_groups",
          data: {
            catalog: { network_id: groupNetworkId, revision: 1, groups: [] },
            evaluations: [], available_members: [], can_rollback: false,
          },
        },
        preview_network_groups: (payload) => ({
          status: "network_group_preview",
          data: {
            network_id: groupNetworkId,
            changes: {
              base_revision: 1, candidate_revision: 2, applicable: true, identity_changes: 0,
              added_group_ids: [payload.edit.upserts[0].group_id], updated_group_ids: [], removed_group_ids: [],
              member_changes: [], permission_impact: [], blocking_references: [],
            },
            affected_rule_ids: [], acl_impact: [],
          },
        }),
      },
    });
    browser = await chromium.launch(process.env.CHROME_BIN
      ? { executablePath: process.env.CHROME_BIN }
      : {});
    browserVersion = browser.version();
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, locale: "en-US" });
    page.setDefaultTimeout(10_000);
    page.on("pageerror", (error) => consoleErrors.push(error.message));
    page.on("console", (message) => {
      if (message.type() === "error") {
        const { url } = message.location();
        consoleErrors.push(url ? `${url}: ${message.text()}` : message.text());
      }
    });
    await verifyShell(page, server, manifest, modules, messages.en, record);
    await verifyRuntimeActions(page, server, fixture, messages.en, record);
    await verifyPreferences(page, messages.en, record);
    await verifyGroupPreview(page, groupNetworkId, messages.en, record);
    await verifyProfileConfirmation(page, fixture, messages.en, record);
    await verifyCompactForms(page, messages.en, record);
    await page.locator('[data-ui-region="sidebar"]').getByRole("button", { name: messages.en["nav.overview"], exact: true }).click();
    await verifyDesktopOverview(page, record);
    await verifyCompactOverview(page, messages.en, record);
  } catch (error) {
    failures.push(`harness: ${error.message}`);
  } finally {
    const closed = await Promise.allSettled([browser?.close(), server?.close()]);
    for (const result of closed) {
      if (result.status === "rejected") failures.push(`cleanup: ${result.reason}`);
    }
  }
  if (consoleErrors.length) failures.push(`console errors: ${consoleErrors.slice(0, 5).join(" | ")}`);
  const report = {
    schema: "fuckipv6-webui-e2e",
    status: failures.length === 0 ? "passed" : "failed",
    checks,
    console_errors: consoleErrors,
    failures,
    driver: "playwright",
    browser_version: browserVersion,
  };
  await writeFile(join(OUTPUT_ROOT, "report.json"), `${JSON.stringify(report, null, 2)}\n`);
  for (const failure of failures) console.error(`[e2e] ${failure}`);
  console.log(`e2e-workflows: ${report.status} (${checks.length} checks, ${failures.length} failures)`);
  process.exitCode = failures.length ? 1 : 0;
}

async function verifyGroupPreview(page, networkId, messages, record) {
  await record("network-topology-previews-a-dynamic-group-in-the-selected-network", async () => {
    const sidebar = page.locator('[data-ui-region="sidebar"]');
    await sidebar.getByRole("button", { name: messages["nav.overview"], exact: true }).click();
    await page.locator(".overview-network-row").first().click();
    const tab = page.locator('.app-main[data-page="network_details"]');
    await tab.getByText(messages["network.tab.members"], { exact: true }).click();
    const groups = page.getByTestId("network-groups");
    await groups.getByRole("button", { name: messages["action.list_network_groups"], exact: true }).click();
    await groups.getByRole("button", { name: messages["groups.create"], exact: true }).click();
    await groups.getByRole("textbox", { name: messages["groups.name"], exact: true }).fill("File operators");
    await groups.getByRole("combobox", { name: messages["groups.kind"], exact: true }).selectOption("dynamic");
    await groups.getByRole("checkbox", { name: messages["capability.file"], exact: true }).check();
    const [previewCommand] = await Promise.all([
      page.waitForRequest((request) => request.method() === "POST" &&
        request.url().endsWith("/api/v1/commands") &&
        request.postDataJSON()?.request?.command?.command === "preview_network_groups"),
      groups.getByRole("button", { name: messages["groups.preview"], exact: true }).click(),
    ]);
    const { payload } = previewCommand.postDataJSON().request.command;
    assert.equal(payload.network_id, networkId);
    assert.equal(payload.expected_revision, 1);
    assert.equal(payload.edit.upserts[0].name, "File operators");
    assert.equal(payload.edit.upserts[0].definition.kind, "dynamic");
    assert.deepEqual(payload.edit.upserts[0].definition.data.selector.capabilities, ["file"]);
    const preview = groups.getByRole("region", { name: messages["groups.preview"], exact: true });
    await preview.getByText(messages["groups.preview.group_added"].replace("{name}", "File operators"), { exact: true }).waitFor();
    assert.equal(await groups.getByRole("button", { name: messages["groups.apply"], exact: true }).isEnabled(), true);
    await page.screenshot({ path: join(OUTPUT_ROOT, "network-groups-preview-1440.png"), fullPage: true });
  });
}

await main();
