import { useState } from "react";
import { Plus, Trash2, Globe2, Split, LockKeyhole } from "lucide-react";
import type { ConfigurationDocument, NodeValidationIssue } from "../../../contracts/typescript/node-contract-v1";
import { label } from "../contract/invariants";

type RecordEntry = { name: string; address: string };
type TlsRoute = { name: string; local_port: number };
type Settings = { tls_routes?: TlsRoute[]; tls_port?: number | null; records?: RecordEntry[]; domains?: string[]; resolver?: string | null };
type Networks = ConfigurationDocument["networks"];
type Props = {
  networks: Networks;
  selectedNetwork: string;
  locale: Locale;
  disabled: boolean;
  dirty: boolean;
  issues?: NodeValidationIssue[];
  onChange(value: Networks): void;
  onSave(value: Networks): void;
};

const hostname = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
function unicastAddress(value: string): boolean {
  if (value.includes(":")) {
    try {
      const address = new URL(`http://[${value}]/`).hostname;
      return address !== "[::]" && address !== "[::1]" && !address.startsWith("[ff");
    } catch { return false; }
  }
  const parts = value.split(".");
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)
    && ![0, 127].includes(Number(parts[0])) && Number(parts[0]) < 224;
}

export function MeshDnsSettings({ networks, selectedNetwork, locale, disabled, dirty, issues = [], onChange, onSave }: Props) {
  const names = Object.keys(networks);
  const name = names.includes(selectedNetwork) ? selectedNetwork : names[0];
  const [error, setError] = useState("");
  const t = (key: string) => label(locale, `mesh_dns.${key}`);
  if (!name) return <p>{label(locale, "discovery.empty.joined")}</p>;
  const config = networks[name] as { routing?: { mesh_dns?: Settings } };
  const dns = config.routing?.mesh_dns ?? {};
  const records = dns.records ?? [];
  const routes = dns.tls_routes ?? [];
  function changed(patch: Settings) {
    setError("");
    onChange({ ...networks, [name]: { ...config, routing: { ...config.routing, mesh_dns: { ...dns, ...patch } } } });
  }
  function save() {
    const normalized = {
      ...dns,
      records: records.map(record => ({ name: record.name.trim().toLowerCase(), address: record.address.trim() })),
      domains: (dns.domains ?? []).map(domain => domain.trim().toLowerCase()).filter(Boolean),
      resolver: dns.resolver?.trim() || null,
      tls_routes: routes.map(route => ({ ...route, name: route.name.trim().toLowerCase() })),
    };
    const hostnames = [...normalized.records.map(record => record.name), ...normalized.domains, ...normalized.tls_routes.map(route => route.name)];
    const addresses = [...normalized.records.map(record => record.address), ...(normalized.resolver ? [normalized.resolver] : [])];
    const recordKeys = normalized.records.map(record => `${record.name}/${record.address.includes(":") ? 6 : 4}`);
    if (hostnames.some(value => !hostname.test(value)) || addresses.some(value => !unicastAddress(value))) {
      setError(t("invalid_record"));
      return;
    }
    if (new Set(recordKeys).size !== recordKeys.length || new Set(normalized.tls_routes.map(route => route.name)).size !== routes.length) {
      setError(t("duplicate_record"));
      return;
    }
    if (Boolean(normalized.resolver) !== Boolean(normalized.domains.length)) {
      setError(t("invalid_split"));
      return;
    }
    const validPort = (port: number | null | undefined) => Number.isInteger(port) && Number(port) >= 1 && Number(port) <= 65535;
    if ((routes.length > 0 && (!validPort(dns.tls_port) || dns.tls_port === 53)) || (!routes.length && dns.tls_port != null) || routes.some(route => !validPort(route.local_port))) {
      setError(t("invalid_tls"));
      return;
    }
    if (records.length > 128 || normalized.domains.length > 32 || routes.length > 32) {
      setError(t("too_many"));
      return;
    }
    onSave({ ...networks, [name]: { ...config, routing: { ...config.routing, mesh_dns: normalized } } });
  }
  return <div className="dns-settings" data-testid="mesh-dns-settings">
    <section className="surface-card dns-editor" aria-labelledby="dns-records-title">
      <div className="card-heading"><h2 id="dns-records-title"><Globe2 size={20} aria-hidden="true" />{t("records")}</h2><span className="count-badge">{records.length}</span></div>
      <p className="muted-copy">{t("publish_help")}</p>
      <fieldset disabled={disabled}>
        {records.length === 0 && <p className="dns-empty">{t("records_empty")}</p>}
        {records.map((record, index) => <div className="dns-entry" key={index}>
          <label className="form-field">{t("host")}<input aria-label={`${t("host")} ${index + 1}`} value={record.name} placeholder="mail.xlei.cc" onChange={event => changed({ records: records.map((entry, row) => row === index ? { ...entry, name: event.target.value } : entry) })} /></label>
          <label className="form-field">{t("address")}<input aria-label={`${t("address")} ${index + 1}`} value={record.address} placeholder="10.73.93.1" onChange={event => changed({ records: records.map((entry, row) => row === index ? { ...entry, address: event.target.value } : entry) })} /></label>
          <button className="icon-button dns-remove" type="button" aria-label={`${t("remove")} ${index + 1}`} onClick={() => changed({ records: records.filter((_, row) => row !== index) })}><Trash2 size={17} /></button>
        </div>)}
        <button className="secondary-button" type="button" disabled={records.length >= 128} onClick={() => changed({ records: [...records, { name: "", address: "" }] })}><Plus size={16} aria-hidden="true" />{t("add")}</button>
      </fieldset>
    </section>
    <div className="dns-settings-grid">
      <section className="surface-card dns-editor" aria-labelledby="dns-split-title">
        <h2 id="dns-split-title"><Split size={20} aria-hidden="true" />{t("split")}</h2>
        <p className="muted-copy">{t("split_help")}</p>
        <fieldset disabled={disabled}>
          <label className="form-field">{t("resolver")}<input value={dns.resolver ?? ""} placeholder="10.73.93.1" onChange={event => changed({ resolver: event.target.value || null })} /></label>
          <label className="form-field">{t("domains")}<textarea rows={4} placeholder="xlei.cc" value={(dns.domains ?? []).join("\n")} onChange={event => changed({ domains: event.target.value.split("\n") })} /></label>
        </fieldset>
      </section>
      <section className="surface-card dns-editor" aria-labelledby="dns-tls-title">
        <h2 id="dns-tls-title"><LockKeyhole size={20} aria-hidden="true" />{t("tls")}</h2>
        <p className="muted-copy">{t("tls_help")}</p>
        <fieldset disabled={disabled}>
          {routes.length > 0 && <label className="form-field">{t("listen")}<input type="number" min="1" max="65535" value={dns.tls_port ?? ""} placeholder="8443" onChange={event => changed({ tls_port: event.target.value ? Number(event.target.value) : null })} /></label>}
          {routes.length === 0 && <p className="dns-empty">{t("tls_empty")}</p>}
          {routes.map((route, index) => <div className="dns-entry dns-tls-entry" key={index}>
            <label className="form-field">{t("host")}<input aria-label={`${t("tls")} ${t("host")} ${index + 1}`} value={route.name} placeholder="mail.xlei.cc" onChange={event => changed({ tls_routes: routes.map((entry, row) => row === index ? { ...entry, name: event.target.value } : entry) })} /></label>
            <label className="form-field">{t("upstream")}<input type="number" min="1" max="65535" value={route.local_port || ""} onChange={event => changed({ tls_routes: routes.map((entry, row) => row === index ? { ...entry, local_port: Number(event.target.value) } : entry) })} /></label>
            <button className="icon-button dns-remove" type="button" aria-label={`${t("remove_tls")} ${index + 1}`} onClick={() => changed({ tls_routes: routes.filter((_, row) => row !== index), tls_port: routes.length === 1 ? null : dns.tls_port })}><Trash2 size={17} /></button>
          </div>)}
          <button className="secondary-button" type="button" disabled={routes.length >= 32} onClick={() => changed({ tls_routes: [...routes, { name: "", local_port: 443 }], tls_port: dns.tls_port ?? 8443 })}><Plus size={16} aria-hidden="true" />{t("add_tls")}</button>
        </fieldset>
      </section>
    </div>
    <div className="dns-save-bar">
      <p className="muted-copy">{t("restart")}</p>
      <button className="primary-button" type="button" disabled={disabled || !dirty} onClick={save}>{label(locale, "settings.save")}</button>
    </div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {issues.map((issue, index) => <p className="form-error" role="alert" key={index}>{issue.path} · {issue.message}</p>)}
  </div>;
}
