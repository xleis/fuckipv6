import { useId, useState } from "react";
import { Select } from "./select";
import type { ConfigurationDocument, NodeValidationIssue } from "../../../contracts/typescript/node-contract-v1";
import { label } from "../contract/invariants";
import { CONNECTION_FIELDS, CONNECTION_FIELD_GROUPS, type ConnectionField } from "../settings";
import { numericOptions, PresetNumber } from "./form-options";

type NetworkConfiguration = Record<string, unknown>;

type Props = {
  networks: ConfigurationDocument["networks"];
  selectedNetwork: string;
  locale: Locale;
  blockedReason: string;
  busy: boolean;
  dirty: boolean;
  onChange(networks: ConfigurationDocument["networks"]): void;
  issues: NodeValidationIssue[];
  onSave(networks: ConfigurationDocument["networks"]): Promise<void>;
};

function readPath(config: NetworkConfiguration, path: string): unknown {
  return path.split(".").reduce<unknown>((current, key) => {
    if (current && typeof current === "object" && !Array.isArray(current)) {
      return (current as Record<string, unknown>)[key];
    }
    return undefined;
  }, config);
}

function writePath(target: NetworkConfiguration, path: string, value: unknown): NetworkConfiguration {
  const [head, ...rest] = path.split(".");
  if (rest.length === 0) return { ...target, [head]: value };
  const child = target[head];
  const next = child && typeof child === "object" && !Array.isArray(child)
    ? writePath(child as NetworkConfiguration, rest.join("."), value)
    : writePath({} as NetworkConfiguration, rest.join("."), value);
  return { ...target, [head]: next };
}

function numberValue(value: unknown): string {
  return value === undefined || value === null ? "" : String(value);
}

export function ConnectionSettings({ networks, selectedNetwork, locale, blockedReason, busy, dirty, issues, onChange, onSave }: Props) {
  const names = Object.keys(networks);
  const fieldId = useId();
  const [selected, setSelected] = useState(selectedNetwork);
  const networkName = names.includes(selected) ? selected : names[0];
  if (!networkName) return <div className="empty-state">{label(locale, "discovery.empty.joined")}</div>;
  const config = (networks[networkName] ?? {}) as NetworkConfiguration;
  const disabled = Boolean(blockedReason) || busy;
  const networkPrefix = `/networks/${networkName.replaceAll("~", "~0").replaceAll("/", "~1")}/`;
  const fieldPath = (field: ConnectionField) => `${networkPrefix}${field.path.split(".").join("/")}`;
  const covered = new Set(CONNECTION_FIELDS.map(fieldPath));
  const unmatchedIssues = issues.filter((issue) => !covered.has(issue.path));
  const natEnabled = Boolean(readPath(config, "p2p.nat_detection.enabled") ?? true);

  function update(field: ConnectionField, value: unknown) {
    onChange({ ...networks, [networkName]: writePath(config, field.path, value) });
  }

  function renderField(field: ConnectionField) {
    const raw = readPath(config, field.path);
    const fieldLabel = label(locale, field.labelKey);
    const fieldIssues = issues.filter((issue) => issue.path === fieldPath(field));
    const issueId = `${fieldId}-${field.id}`;
    const describedBy = fieldIssues.length || field.helpKey ? issueId : undefined;
    const trailing = (
      <>
        {field.helpKey && <span className="field-help">{label(locale, field.helpKey)}</span>}
        {fieldIssues.length > 0 && <p id={issueId} className="form-error">
          {fieldIssues.map((issue) => issue.message).join(" · ")}
        </p>}
      </>
    );
    if (field.kind === "number") {
      return (
        <div className="form-field" key={field.id} role="group" aria-label={fieldLabel} aria-describedby={describedBy}>
          <span>{fieldLabel}</span>
          <PresetNumber
            name={fieldLabel}
            locale={locale}
            min={field.min}
            max={field.max}
            value={numberValue(raw)}
            options={numericOptions(locale, field.presets ?? [])}
            onChange={(next) => update(field, next === "" ? "" : Number(next))}
          />
          {trailing}
        </div>
      );
    }
    if (field.kind === "percent") {
      const ratio = Number(raw);
      return (
        <div className="form-field" key={field.id} role="group" aria-label={fieldLabel} aria-describedby={describedBy}>
          <span>{fieldLabel}</span>
          <PresetNumber
            name={fieldLabel}
            locale={locale}
            min={field.min}
            max={field.max}
            value={Number.isFinite(ratio) ? String(Math.round(ratio * 10000) / 100) : ""}
            options={(field.presets ?? []).map((percent) => ({ value: String(percent), text: `${percent}%` }))}
            onChange={(next) => update(field, next === "" ? "" : Number(next) / 100)}
          />
          {trailing}
        </div>
      );
    }
    if (field.kind === "select") {
      const value = numberValue(raw) || String(field.options?.[0] ?? "");
      return (
        <label className="form-field" key={field.id}>
          <span>{fieldLabel}</span>
          <Select value={value} onChange={(event) => update(field, event.target.value)}>
            {(field.options ?? []).map((option) => (
              <option key={option} value={option}>
                {label(locale, `settings.connection.mode.${option}`)}
              </option>
            ))}
          </Select>
          {trailing}
        </label>
      );
    }
    if (field.kind === "list") {
      const value = Array.isArray(raw) ? (raw as unknown[]).map(String).join("\n") : numberValue(raw);
      return (
        <label className="form-field" key={field.id}>
          <span>{fieldLabel}</span>
          <textarea
            rows={3}
            value={value}
            spellCheck={false}
            onChange={(event) => update(field, event.target.value.split("\n").map((line) => line.trim()).filter(Boolean))}
          />
          {trailing}
        </label>
      );
    }
    return (
      <label className="form-field" key={field.id}>
        <span>{fieldLabel}</span>
        <input
          type="text"
          value={numberValue(raw)}
          spellCheck={false}
          onChange={(event) => update(field, event.target.value)}
        />
        {trailing}
      </label>
    );
  }

  return (
    <section className="surface-card connection-settings">
      <label className="form-field">
        <span>{label(locale, "common.choose_network")}</span>
        <Select value={networkName} disabled={busy} onChange={(event) => setSelected(event.target.value)}>
          {names.map((name) => <option key={name} value={name}>{name}</option>)}
        </Select>
      </label>
      <form onSubmit={(event) => { event.preventDefault(); void onSave(networks); }}>
        <fieldset disabled={disabled} className="connection-fields">
          {CONNECTION_FIELD_GROUPS.map((groupKey) => {
            const fields = CONNECTION_FIELDS.filter((field) => field.group === groupKey);
            if (!fields.length) return null;
            return (
              <div className="connection-field-group" key={groupKey}>
                <h3>{label(locale, groupKey)}</h3>
                <div className="connection-field-grid">
                  {fields.map(renderField)}
                </div>
              </div>
            );
          })}
          <div className="connection-field-group">
            <h3>{label(locale, "settings.connection.group.runtime")}</h3>
            <div className="connection-field-grid">
              <label className="form-field">
                <span>{label(locale, "settings.connection.log_level")}</span>
                <Select
                  value={String(readPath(config, "log.level") ?? "info")}
                  onChange={(event) => onChange({ ...networks, [networkName]: writePath(config, "log.level", event.target.value) })}
                >
                  {[...new Set([String(readPath(config, "log.level") ?? "info"), "error", "warn", "info", "debug", "trace"])]
                    .map((value) => <option key={value} value={value}>{value.toUpperCase()}</option>)}
                </Select>
              </label>
              <label className="form-field connection-toggle">
                <span>{label(locale, "settings.connection.nat_detection")}</span>
                <input
                  type="checkbox"
                  checked={natEnabled}
                  onChange={(event) => onChange({
                    ...networks,
                    [networkName]: writePath(config, "p2p.nat_detection.enabled", event.target.checked),
                  })}
                />
              </label>
            </div>
          </div>
        </fieldset>
        {unmatchedIssues.length > 0 && <ul className="form-error">
          {unmatchedIssues.map((issue) => <li key={`${issue.path}:${issue.code}`}>{issue.message}</li>)}
        </ul>}
        {blockedReason ? <p className="control-reason" role="status">{blockedReason}</p> : null}
        <div className="dialog-actions">
          <button type="submit" className="primary-button" disabled={disabled || !dirty}>
            {label(locale, "settings.save")}
          </button>
        </div>
      </form>
    </section>
  );
}
