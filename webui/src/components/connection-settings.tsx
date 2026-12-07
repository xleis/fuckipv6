import { useState } from "react";
import type { ConfigurationDocument } from "../../../contracts/typescript/node-contract-v1";
import { label } from "../contract/invariants";
import { CONNECTION_FIELDS } from "../settings";
import { numericOptions, PresetNumber } from "./form-options";

type NetworkConfiguration = {
  p2p?: {
    listen_port?: number | string;
    connect_timeout?: number | string;
    heartbeat_interval?: number | string;
    nat_detection?: { enabled?: boolean };
  };
  tun?: { mtu?: number | string };
  log?: { level?: string };
};

type Props = {
  networks: ConfigurationDocument["networks"];
  selectedNetwork: string;
  locale: Locale;
  blockedReason: string;
  busy: boolean;
  dirty: boolean;
  onChange(networks: ConfigurationDocument["networks"]): void;
  onSave(networks: ConfigurationDocument["networks"]): Promise<boolean>;
};

export function ConnectionSettings({ networks, selectedNetwork, locale, blockedReason, busy, dirty, onChange, onSave }: Props) {
  const names = Object.keys(networks);
  const [selected, setSelected] = useState(selectedNetwork);
  const networkName = names.includes(selected) ? selected : names[0];
  if (!networkName) return <div className="empty-state">{label(locale, "discovery.empty.joined")}</div>;
  const config = networks[networkName] as NetworkConfiguration;
  const disabled = Boolean(blockedReason) || busy;

  function update(section: "p2p" | "tun" | "log", values: Record<string, unknown>) {
    onChange({
      ...networks,
      [networkName]: { ...config, [section]: { ...config[section], ...values } },
    });
  }

  return (
    <section className="surface-card connection-settings">
      <label className="form-field">
        <span>{label(locale, "common.choose_network")}</span>
        <select value={networkName} disabled={busy} onChange={(event) => setSelected(event.target.value)}>
          {names.map((name) => <option key={name} value={name}>{name}</option>)}
        </select>
      </label>
      <form onSubmit={(event) => { event.preventDefault(); void onSave(networks); }}>
        <fieldset disabled={disabled} className="connection-fields">
          {CONNECTION_FIELDS.map((field) => {
            const value = field.id === "mtu" ? config.tun?.mtu : config.p2p?.[field.id];
            const fieldLabel = label(locale, field.labelKey);
            return (
              <div className="form-field" key={field.id}>
                <span>{fieldLabel}</span>
                <PresetNumber
                  name={fieldLabel}
                  locale={locale}
                  min={field.min}
                  max={"max" in field ? field.max : undefined}
                  value={String(value ?? "")}
                  options={numericOptions(locale, field.presets)}
                  onChange={(next) => update(field.section, {
                    [field.id]: next === "" ? "" : Number(next),
                  })}
                />
              </div>
            );
          })}
          <label className="form-field">
            <span>{label(locale, "settings.connection.log_level")}</span>
            <select value={config.log?.level ?? "info"} onChange={(event) => update("log", { level: event.target.value })}>
              {[...new Set([config.log?.level ?? "info", "error", "warn", "info", "debug", "trace"])].map((value) => (
                <option key={value} value={value}>{value.toUpperCase()}</option>
              ))}
            </select>
          </label>
          <label className="form-field connection-toggle">
            <span>{label(locale, "settings.connection.nat_detection")}</span>
            <input type="checkbox" checked={config.p2p?.nat_detection?.enabled ?? true}
              onChange={(event) => update("p2p", {
                nat_detection: { ...config.p2p?.nat_detection, enabled: event.target.checked },
              })} />
          </label>
        </fieldset>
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
