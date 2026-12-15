import { useState, type ReactNode } from "react";
import { Select } from "./select";
import type {
  CapabilityKind, GroupDefinition, NetworkGroup, NetworkGroupEdit, NetworkGroupPreview,
  NetworkGroupState, NetworkRole, NodeSnapshot, NodeUiAction,
} from "../../../contracts/typescript/node-contract-v1";
import { blockReasonText, executionBlockReason, label, problemText } from "../contract/invariants";
import { tr } from "../i18n";
import type { TopologyActionSubmit } from "../topology-actions";

const CAPABILITIES: CapabilityKind[] = ["coordinator", "relay", "exit", "file"];
const ROLES: NetworkRole[] = ["owner", "administrator", "member"];

function newGroupId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return `group_${btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "")}`;
}

function emptyDefinition(kind: GroupDefinition["kind"]): GroupDefinition {
  switch (kind) {
    case "manual": return { kind, data: { members: [] } };
    case "dynamic": return { kind, data: { selector: { roles: [], nodes: [], capabilities: [] } } };
    case "nested": return { kind, data: { members: [] } };
  }
}

function ChoiceList<T extends string>({ title, choices, selected, onChange }: {
  title: string;
  choices: { id: T; name: string }[];
  selected: T[];
  onChange: (selection: T[]) => void;
}) {
  const options = new Map(choices.map(({ id, name }) => [id, name]));
  for (const id of selected) if (!options.has(id)) options.set(id, id);
  return (
    <fieldset className="group-choices">
      <legend>{title}</legend>
      {[...options].map(([id, name]) => (
        <label key={id} className="check-field">
          <input type="checkbox" checked={selected.includes(id)} onChange={(event) =>
            onChange(event.target.checked ? [...selected, id] : selected.filter((current) => current !== id))} />
          <span title={id}>{name}</span>
        </label>
      ))}
      {!options.size && <span>—</span>}
    </fieldset>
  );
}

type Draft = { kind: "edit"; group: NetworkGroup } | { kind: "delete"; group: NetworkGroup } | { kind: "rollback" };

function draftEdit(draft: Draft): NetworkGroupEdit {
  switch (draft.kind) {
    case "edit": return { kind: "change", upserts: [draft.group], deletes: [] };
    case "delete": return { kind: "change", upserts: [], deletes: [{ group_id: draft.group.group_id }] };
    case "rollback": return { kind: "rollback" };
  }
}

function GroupDefinitionFields({ group, catalog, locale, onChange }: {
  group: NetworkGroup;
  catalog: NetworkGroupState;
  locale: Locale;
  onChange: (definition: GroupDefinition) => void;
}) {
  const { definition } = group;
  const memberChoices = catalog.available_members.map(({ node_id, display_name }) => ({ id: node_id, name: display_name || node_id }));
  if (definition.kind === "manual") return (
    <ChoiceList title={label(locale, "groups.members")} choices={memberChoices} selected={definition.data.members}
      onChange={(members) => onChange({ kind: "manual", data: { members } })} />
  );
  if (definition.kind === "nested") return (
    <ChoiceList title={label(locale, "groups.child_groups")} selected={definition.data.members}
      choices={(catalog.catalog.groups ?? []).filter(({ group_id }) => group_id !== group.group_id).map(({ group_id, name }) => ({ id: group_id, name }))}
      onChange={(members) => onChange({ kind: "nested", data: { members } })} />
  );
  const { selector } = definition.data;
  const update = (fields: Partial<typeof selector>) => onChange({ kind: "dynamic", data: { selector: { ...selector, ...fields } } });
  return <>
    <p>{label(locale, "groups.dynamic_match")}</p>
    <div className="group-selector-grid">
      <ChoiceList title={label(locale, "groups.roles")} selected={selector.roles ?? []}
        choices={ROLES.map((id) => ({ id, name: label(locale, `join_request.role.${id}`) }))}
        onChange={(roles) => update({ roles })} />
      <ChoiceList title={label(locale, "groups.capabilities")} selected={selector.capabilities ?? []}
        choices={CAPABILITIES.map((id) => ({ id, name: label(locale, `capability.${id}`) }))}
        onChange={(capabilities) => update({ capabilities })} />
      <ChoiceList title={label(locale, "groups.members")} choices={memberChoices} selected={selector.nodes ?? []}
        onChange={(nodes) => update({ nodes })} />
    </div>
  </>;
}

function GroupPreview({ preview, nameFor, memberName, locale }: {
  preview: NetworkGroupPreview;
  nameFor: (id: string) => string;
  memberName: (id: string) => string;
  locale: Locale;
}) {
  const { changes, affected_rule_ids, acl_impact } = preview;
  return (
    <section className="group-preview" aria-label={label(locale, "groups.preview")}>
      <h3>{label(locale, "groups.preview")}</h3>
      <p>{tr(locale, "groups.preview.revision", { from: changes.base_revision, to: changes.candidate_revision })}</p>
      <ul>
        {changes.added_group_ids.map((id) => <li key={id}>{tr(locale, "groups.preview.group_added", { name: nameFor(id) })}</li>)}
        {changes.updated_group_ids.map((id) => <li key={id}>{tr(locale, "groups.preview.group_updated", { name: nameFor(id) })}</li>)}
        {changes.removed_group_ids.map((id) => <li key={id}>{tr(locale, "groups.preview.group_removed", { name: nameFor(id) })}</li>)}
        {changes.member_changes.map((entry) => (
          <li key={`members-${entry.group_id}`}>
            <strong>{nameFor(entry.group_id)}</strong>
            {entry.added_nodes.length > 0 && <p>{tr(locale, "groups.preview.members_added", { names: entry.added_nodes.map(memberName).join(", ") })}</p>}
            {entry.removed_nodes.length > 0 && <p>{tr(locale, "groups.preview.members_removed", { names: entry.removed_nodes.map(memberName).join(", ") })}</p>}
          </li>
        ))}
      </ul>
      <p>{label(locale, "groups.preview.local_policy_scope")}</p>
      {affected_rule_ids.length > 0 && <>
        <h4>{label(locale, "groups.preview.affected_rules")}</h4>
        <ul>{affected_rule_ids.map((id) => <li key={id}><code>{id}</code></li>)}</ul>
      </>}
      {acl_impact.length > 0 && <>
        <h4>{label(locale, "groups.preview.permissions")}</h4>
        <ul>{acl_impact.map(({ node_id, resource, action, before, after }) => <li key={`${node_id}/${resource}/${action}`}>{tr(locale, "groups.preview.permission", {
          name: memberName(node_id), resource: label(locale, `policy.choice.resource.${resource}`),
          action: label(locale, `policy.choice.action.${action}`),
          before: label(locale, before.allowed ? "groups.access.allowed" : "groups.access.denied"),
          after: label(locale, after.allowed ? "groups.access.allowed" : "groups.access.denied"),
        })}</li>)}</ul>
      </>}
      {changes.blocking_references.length > 0 && <>
        <p role="alert">{label(locale, "groups.error.referenced")}</p>
        <ul>{changes.blocking_references.map(({ group_id, source }) => {
          const reference = "nested_group" in source ? nameFor(source.nested_group.group_id) : source.permission_rule.rule_id;
          return <li key={JSON.stringify([group_id, source])}>{tr(locale, "groups.preview.reference", { name: nameFor(group_id), reference })}</li>;
        })}</ul>
      </>}
    </section>
  );
}

export function NetworkGroups({ networkId, networkName, actions, snapshot, locale, blocked, onSubmit }: {
  networkId: string;
  networkName: string;
  actions: NodeUiAction[];
  snapshot: NodeSnapshot;
  locale: Locale;
  blocked: boolean;
  onSubmit: TopologyActionSubmit;
}) {
  const [state, setState] = useState<NetworkGroupState>();
  const [draft, setDraft] = useState<Draft>();
  const [preview, setPreview] = useState<NetworkGroupPreview>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [needsRefresh, setNeedsRefresh] = useState(false);
  const read = actions.find(({ id }) => id === "list_network_groups");
  const previewAction = actions.find(({ id }) => id === "preview_network_groups");
  const apply = actions.find(({ id }) => id === "apply_network_groups");
  if (!read) return null;

  const reason = (action: NodeUiAction) => executionBlockReason(action, snapshot, networkName);
  const disabled = (action: NodeUiAction) => blocked || busy || Boolean(reason(action));
  const memberName = (id: string) => state?.available_members.find(({ node_id }) => node_id === id)?.display_name || id;
  const nameFor = (id: string) => (draft?.kind === "edit" && draft.group.group_id === id ? draft.group.name : undefined) ||
    (state?.catalog.groups ?? []).find(({ group_id }) => group_id === id)?.name || id;
  function updateDraft(value?: Draft) {
    setDraft(value);
    setPreview(undefined);
    setError("");
  }
  async function request(action: NodeUiAction, edit?: NetworkGroupEdit) {
    if (disabled(action)) return;
    setBusy(true);
    setError("");
    if (action.id !== "apply_network_groups") setPreview(undefined);
    try {
      const { outcome } = await onSubmit(action, {
        network_id: networkId,
        ...(edit && state ? { expected_revision: String(state.catalog.revision), edit_json: JSON.stringify(edit) } : {}),
      }, () => {});
      if (outcome?.status === "rejected") {
        const problem = outcome.data;
        if (problem.message_key === "groups.error.stale" || action.id === "apply_network_groups") {
          setNeedsRefresh(true);
          setPreview(undefined);
        }
        setError(problemText(problem, locale));
      } else if (outcome?.status === "network_groups" && outcome.data.catalog.network_id === networkId &&
          (action.id === "list_network_groups" || (action.id === "apply_network_groups" &&
            outcome.data.catalog.revision === preview?.changes.candidate_revision))) {
        setState(outcome.data);
        setNeedsRefresh(false);
        if (action.id === "apply_network_groups") updateDraft();
      } else if (action.id === "preview_network_groups" && outcome?.status === "network_group_preview" && outcome.data.network_id === networkId &&
          outcome.data.changes.base_revision === state?.catalog.revision) {
        setPreview(outcome.data);
      } else {
        if (action.id === "apply_network_groups") {
          setNeedsRefresh(true);
          setPreview(undefined);
        }
        setError(label(locale, "groups.error.unavailable"));
      }
    } catch (failure) {
      if (action.id === "apply_network_groups") {
        setNeedsRefresh(true);
        setPreview(undefined);
      }
      setError(failure instanceof Error ? failure.message : label(locale, "groups.error.unavailable"));
    } finally {
      setBusy(false);
    }
  }
  function actionButton(action: NodeUiAction, text: string, edit?: NetworkGroupEdit, unavailable = false, primary = false): ReactNode {
    return <button type="button" className={primary ? "primary-button" : "secondary-button"}
      disabled={disabled(action) || unavailable} title={blockReasonText(reason(action), locale) || undefined}
      onClick={() => void request(action, edit)}>{text}</button>;
  }
  const editorLocked = busy || blocked;
  return (
    <section className="surface-card network-groups">
      <div className="card-heading">
        <h2>{label(locale, "groups.title")}</h2>
        <div className="group-buttons">{actionButton(read, label(locale, state ? "groups.refresh" : "action.list_network_groups"))}</div>
      </div>
      {!state && <p>{label(locale, "groups.read_description")}</p>}
      {error && <p className="form-errors" role="alert">{error}</p>}
      {needsRefresh && <p role="status">{label(locale, "groups.refresh_draft")}</p>}
      {state && <>
        <p>{tr(locale, "groups.revision", { revision: state.catalog.revision })}</p>
        {!(state.catalog.groups ?? []).length && <p>{label(locale, "groups.empty")}</p>}
        {(state.catalog.groups ?? []).map((group) => {
          const evaluation = state.evaluations.find(({ group_id }) => group_id === group.group_id);
          const members = evaluation?.resolved_members ?? [];
          return <details key={group.group_id} className="group-row">
            <summary>{group.name} <span>{label(locale, `groups.kind.${group.definition.kind}`)} · {tr(locale, "groups.member_count", { count: members.length })}</span></summary>
            {members.length > 0 && <ul>{members.map((id) => <li key={id} title={id}>{memberName(id)}
              {(evaluation?.via[id]?.length ?? 0) > 0 && <small>{tr(locale, "groups.member_via", { names: evaluation!.via[id].map(nameFor).join(", ") })}</small>}
            </li>)}</ul>}
            {previewAction && apply && <div className="group-buttons">
              <button type="button" className="secondary-button" disabled={editorLocked} onClick={() => updateDraft({ kind: "edit", group })}>{label(locale, "groups.edit")}</button>
              <button type="button" className="danger-button" disabled={editorLocked} onClick={() => updateDraft({ kind: "delete", group })}>{label(locale, "groups.delete")}</button>
            </div>}
          </details>;
        })}
        {previewAction && apply && <div className="group-buttons">
          <button type="button" className="secondary-button" disabled={editorLocked} onClick={() => updateDraft({ kind: "edit", group: {
            network_id: networkId, group_id: newGroupId(), name: "", definition: emptyDefinition("manual"),
          } })}>{label(locale, "groups.create")}</button>
          {state.can_rollback && <button type="button" className="secondary-button" disabled={editorLocked}
            onClick={() => updateDraft({ kind: "rollback" })}>{label(locale, "groups.rollback")}</button>}
        </div>}
        {draft && previewAction && apply && <section className="group-editor" aria-label={label(locale, "groups.definition")}>
          {draft.kind === "edit" ? <fieldset disabled={editorLocked}>
            <legend>{label(locale, "groups.definition")}</legend>
            <label className="form-field"><span>{label(locale, "groups.name")}</span>
              <input maxLength={80} value={draft.group.name} onChange={(event) => updateDraft({ ...draft, group: { ...draft.group, name: event.target.value } })} />
            </label>
            <label className="form-field"><span>{label(locale, "groups.kind")}</span>
              <Select value={draft.group.definition.kind} onChange={(event) => updateDraft({ ...draft, group: {
                ...draft.group, definition: emptyDefinition(event.target.value as GroupDefinition["kind"]),
              } })}>
                {(["manual", "dynamic", "nested"] as const).map((kind) => <option value={kind} key={kind}>{label(locale, `groups.kind.${kind}`)}</option>)}
              </Select>
            </label>
            <GroupDefinitionFields group={draft.group} catalog={state} locale={locale}
              onChange={(definition) => updateDraft({ ...draft, group: { ...draft.group, definition } })} />
          </fieldset> : <h3>{draft.kind === "delete" ? tr(locale, "groups.confirm_delete", { name: draft.group.name }) : label(locale, "groups.rollback")}</h3>}
          {preview && <GroupPreview preview={preview} locale={locale} nameFor={nameFor} memberName={memberName} />}
          <div className="group-buttons">
            {actionButton(previewAction, label(locale, "groups.preview"), draftEdit(draft), needsRefresh || (draft.kind === "edit" && !draft.group.name.trim()))}
            {preview?.changes.applicable && actionButton(apply, label(locale, "groups.apply"), draftEdit(draft), needsRefresh, true)}
            <button type="button" className="secondary-button" disabled={busy} onClick={() => updateDraft()}>{label(locale, "common.cancel")}</button>
          </div>
        </section>}
      </>}
    </section>
  );
}
