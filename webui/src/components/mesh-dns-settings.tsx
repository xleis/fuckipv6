import { useState } from 'react';
import type { ConfigurationDocument } from '../../../contracts/typescript/node-contract-v1';
import { label } from '../contract/invariants';

type RecordEntry = { name: string; address: string };
type TlsRoute = { name: string; local_port: number };
type Settings = { tls_routes?: TlsRoute[]; tls_port?: number | null; records?: RecordEntry[]; domains?: string[]; resolver?: string | null };
type Networks = ConfigurationDocument['networks'];
type Props = {
  networks: Networks; selectedNetwork: string; locale: Locale; disabled: boolean; dirty: boolean;
  onChange(value: Networks): void; onSave(value: Networks): void;
};

export function MeshDnsSettings({ networks, selectedNetwork, locale, disabled, dirty, onChange, onSave }: Props) {
  const [selected, select] = useState(selectedNetwork);
  const names = Object.keys(networks);
  const name = names.includes(selected) ? selected : names[0];
  const t = (key: string) => label(locale, `mesh_dns.${key}`);
  if (!name) return <p>{label(locale, 'discovery.empty.joined')}</p>;
  const config = networks[name] as { routing?: { mesh_dns?: Settings } };
  const dns = config.routing?.mesh_dns ?? {};
  const records = dns.records ?? [];
  const routes = dns.tls_routes ?? [];
  function change(patch: Settings) {
    onChange({ ...networks, [name]: { ...config, routing: { ...config.routing, mesh_dns: { ...dns, ...patch } } } });
  }
  function updateRecord(index: number, patch: Partial<RecordEntry>) {
    change({ records: records.map((r, i) => i === index ? { ...r, ...patch } : r) });
  }
  return <section className="surface-card connection-settings">
    <label className="form-field">{label(locale, 'common.choose_network')}
      <select value={name} disabled={disabled} onChange={e => select(e.target.value)}>{names.map(n => <option key={n}>{n}</option>)}</select>
    </label>
    <fieldset disabled={disabled}><legend>{t('records')}</legend>
      <p>{t('publish_help')}</p>
      {records.map((r, i) => <div className="connection-fields" key={i}>
        <label className="form-field">{t('host')} <input value={r.name} placeholder="mail.example.net" onChange={e => updateRecord(i, { name: e.target.value })} /></label>
        <label className="form-field">{t('address')} <input value={r.address} placeholder="10.73.93.1" onChange={e => updateRecord(i, { address: e.target.value })} /></label>
        <button type="button" onClick={() => change({ records: records.filter((_, j) => j !== i) })}>{t('remove')}</button>
      </div>)}
      <button type="button" onClick={() => change({ records: [...records, { name: '', address: '' }] })}>{t('add')}</button>
    </fieldset>
    <fieldset disabled={disabled}><legend>{t('split')}</legend>
      <p>{t('split_help')}</p>
      <label className="form-field">{t('resolver')} <input value={dns.resolver ?? ''} placeholder="10.73.93.1" onChange={e => change({ resolver: e.target.value || null })} /></label>
      <label className="form-field">{t('domains')} <textarea value={(dns.domains ?? []).join('\n')} onChange={e => change({ domains: e.target.value ? e.target.value.split('\n') : [] })} /></label>
    </fieldset>
    <fieldset disabled={disabled}><legend>{t('tls')}</legend>
      <p>{t('tls_help')}</p>
      <label className="form-field">{t('listen')} <input type="number" min="1" max="65535" placeholder="8443" value={dns.tls_port ?? ''} onChange={e => change({ tls_port: e.target.value ? Number(e.target.value) : null })} /></label>
      {routes.map((r, i) => <div className="connection-fields" key={i}>
        <label className="form-field">{t('host')} <input value={r.name} onChange={e => change({tls_routes: routes.map((v,j) => i === j ? {...v, name:e.target.value} : v)})} /></label>
        <label className="form-field">{t('upstream')} <input type="number" min="1" max="65535" value={r.local_port || ''} onChange={e => change({tls_routes: routes.map((v,j) => i === j ? {...v, local_port:Number(e.target.value)} : v)})} /></label>
        <button type="button" onClick={() => change({tls_routes: routes.filter((_,j) => j !== i), tls_port: routes.length === 1 ? null : dns.tls_port})}>{t('remove')}</button>
      </div>)}
      <button type="button" onClick={() => change({tls_routes: [...routes,{name:'',local_port:443}],tls_port:dns.tls_port ?? 8443})}>{t('add_tls')}</button>
    </fieldset>
    <p>{t('restart')}</p>
    <button className="primary-button" type="button" disabled={disabled || !dirty} onClick={() => onSave(networks)}>{label(locale, 'settings.save')}</button>
    <details><summary>{t('caddy')}</summary><p>{t('caddy_help')}</p><pre>{`mail.example.net {\n    reverse_proxy 127.0.0.1:8080\n}`}</pre></details>
  </section>;
}
