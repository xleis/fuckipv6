import { useEffect, useRef, useState, type FormEvent } from "react";
import { Select } from "./select";
import { Network, RefreshCw } from "lucide-react";
import type { NodeNetworkAllocation, NodeUiAction } from "../../../contracts/typescript/node-contract-v1";
import { blockReasonText, executionBlockReason, label, problemTextWithRecovery } from "../contract/invariants";
import { tr } from "../i18n";
import { pageStateDefinition } from "../state-matrix";
import type { PageContentProps } from "./page-content";

type LoadedAllocation = { network: string; value: NodeNetworkAllocation };
type PageError = { network: string; message: string };

export function DhcpDnsPage(props: PageContentProps) {
  const { snapshot, locale, selectedNetwork } = props;
  const names = snapshot.configuration?.networks.map(network => network.network_name) ?? snapshot.networks.map(network => network.name);
  const name = names.includes(selectedNetwork) ? selectedNetwork : names[0] ?? "";
  if (!name) return <div className="empty-state">{label(locale, "discovery.empty.joined")}</div>;
  return <NetworkAllocation key={name} {...props} name={name} names={names} />;
}

function NetworkAllocation(props: PageContentProps & { name: string; names: string[] }) {
  const { snapshot, locale, onSelectNetwork, page, onSubmitAction, interactionBlocked, name, names } = props;
  const live = snapshot.networks.find(network => network.name === name);
  const read = page.actions.find(action => action.id === "get_network_allocation");
  const update = page.actions.find(action => action.id === "update_network_allocation");
  const restart = page.actions.find(action => action.id === "restart_networks");
  const [loaded, setLoaded] = useState<LoadedAllocation | null>(null);
  const [draft, setDraft] = useState<LoadedAllocation | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<PageError | null>(null);
  const [saved, setSaved] = useState("");
  const [retry, setRetry] = useState(0);
  const [settled, setSettled] = useState("");
  const [confirming, setConfirming] = useState(false);
  const command = useRef({ read, onSubmitAction });
  const mounted = useRef(false);
  useEffect(() => { command.current = { read, onSubmitAction }; }, [read, onSubmitAction]);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const t = (key: string) => label(locale, `mesh_dns.${key}`);
  function reason(action: NodeUiAction | undefined) {
    if (interactionBlocked) return label(locale, pageStateDefinition(interactionBlocked).titleKey);
    return action ? blockReasonText(executionBlockReason(action, snapshot, name), locale) : t("allocation_unavailable");
  }
  const readBlocked = reason(read);
  const updateBlocked = reason(update);

  const canRead = Boolean(read && onSubmitAction && !readBlocked);
  // The pool is owned by whichever node runs the coordinator service for this network.
  // A member has no local coordinator, so the read answers "not found" — that is the
  // expected shape, not a failure worth a red alert.
  const hostsCoordinator = (snapshot.embedded_services ?? []).some(
    service => service.network_name === name && service.status === "running",
  );
  useEffect(() => {
    if (!canRead) return;
    let cancelled = false;
    // Defer until subscription setup completes; StrictMode can tear down this effect immediately.
    const timer = window.setTimeout(async () => {
      const { read, onSubmitAction } = command.current;
      if (!read || !onSubmitAction) return;
      try {
        const { outcome } = await onSubmitAction(read, { network_name: name }, () => {});
        if (cancelled) return;
        if (outcome?.status === "network_allocation" && outcome.data.network_name === name) {
          const value = { network: name, value: outcome.data.allocation };
          setLoaded(value);
          setDraft(current => current ?? value);
          setError(null);
          setSettled(name);
        } else if (outcome?.status === "rejected" && outcome.data.code === "not_found" && !hostsCoordinator) {
          setLoaded(null);
          setDraft(null);
          setError(null);
          setSettled(name);
        } else {
          setError({ network: name, message: outcome?.status === "rejected"
            ? problemTextWithRecovery(outcome.data, locale) : label(locale, "common.operation_failed_generic") });
          setSettled(name);
        }
      } catch {
        if (!cancelled) {
          setError({ network: name, message: label(locale, "common.operation_failed_generic") });
          setSettled(name);
        }
      }
    }, 0);
    return () => { cancelled = true; window.clearTimeout(timer); };
  }, [name, canRead, hostsCoordinator, locale, retry]);

  const currentLoaded = loaded?.network === name ? loaded.value : null;
  const currentDraft = draft?.network === name ? draft.value : null;
  const currentError = error?.network === name ? error.message : "";
  const loading = Boolean(name && read && !readBlocked && !currentLoaded && !currentError && settled !== name);
  const dirty = JSON.stringify(currentDraft) !== JSON.stringify(currentLoaded);

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!update || !onSubmitAction || !currentDraft || saving || updateBlocked) return;
    if (!confirming) { setConfirming(true); return; }
    setConfirming(false);
    setSaving(true);
    setError(null);
    setSaved("");
    try {
      const result = await onSubmitAction(update, { network_name: name, ...currentDraft }, () => {});
      if (!mounted.current) return;
      if (result.outcome?.status === "network_allocation" && result.outcome.data.network_name === name) {
        const value = { network: name, value: result.outcome.data.allocation };
        setLoaded(value);
        setDraft(value);
        setSaved(name);
      } else {
        setError({ network: name, message: result.outcome?.status === "rejected"
          ? problemTextWithRecovery(result.outcome.data, locale)
          : label(locale, "common.operation_failed_generic") });
      }
    } catch {
      if (mounted.current) setError({ network: name, message: label(locale, "common.operation_failed_generic") });
    } finally {
      if (mounted.current) setSaving(false);
    }
  }

  return <div className="dns-overview">
    <div className="dns-network-bar">
      <label className="form-field">{label(locale, "common.choose_network")}
        <Select value={name} onChange={event => onSelectNetwork(event.target.value)}>{names.map(value => <option key={value}>{value}</option>)}</Select>
      </label>
      <div className="dns-assigned-address"><Network size={18} aria-hidden="true" /><span>{t("assigned")}</span><code>{[live?.assigned_ipv4, live?.assigned_ipv6].filter(Boolean).join(" / ") || "—"}</code></div>
      {restart && <button className="secondary-button" disabled={Boolean(reason(restart))} title={reason(restart)} onClick={() => props.onRequestAction(restart.id, { networks: name, all: false })}><RefreshCw size={16} aria-hidden="true" />{t("restart_network")}</button>}
    </div>
    <section className="surface-card dns-allocation" aria-labelledby="allocation-title">
      <h2 id="allocation-title">{t("allocation")}</h2>
      <p className="muted-copy">{t("allocation_help")}</p>
      {currentDraft ? <form onSubmit={save}>
        <fieldset disabled={saving || confirming || Boolean(updateBlocked)} className="dns-allocation-fields">
          <label className="form-field">{t("mode")}<Select value={currentDraft.mode} onChange={event => { setSaved(""); setDraft({ network: name, value: { ...currentDraft, mode: event.target.value as NodeNetworkAllocation["mode"] } }); }}>
            {["dual_stack", "ipv4_only", "ipv6_only"].map(mode => <option key={mode} value={mode}>{label(locale, `choice.network_mode.${mode}`)}</option>)}
          </Select></label>
          <label className="form-field">{t("ipv4_pool")}<input required={currentDraft.mode !== "ipv6_only"} disabled={currentDraft.mode === "ipv6_only"} value={currentDraft.ipv4_pool} placeholder="10.73.93.0/24" onChange={event => { setSaved(""); setDraft({ network: name, value: { ...currentDraft, ipv4_pool: event.target.value } }); }} /></label>
          <label className="form-field">{t("ipv6_pool")}<input required={currentDraft.mode !== "ipv4_only"} disabled={currentDraft.mode === "ipv4_only"} value={currentDraft.ipv6_pool} placeholder="fd73:93::/64" onChange={event => { setSaved(""); setDraft({ network: name, value: { ...currentDraft, ipv6_pool: event.target.value } }); }} /></label>
        </fieldset>
        {confirming && <p role="alert">{label(locale, "confirm.update_network_allocation.consequence")}</p>}
        <button className="primary-button" disabled={saving || Boolean(updateBlocked) || !dirty}>{confirming ? tr(locale, "common.confirm_action", { action: label(locale, "action.update_network_allocation") }) : label(locale, saving ? "common.operation_in_progress" : "settings.save")}</button>
        {confirming && <button type="button" className="secondary-button" onClick={() => setConfirming(false)}>{label(locale, "common.cancel")}</button>}
      </form> : <p role="status">{loading ? label(locale, "common.operation_in_progress") : readBlocked || t("allocation_unavailable")}</p>}
      {updateBlocked && currentDraft && <p className="muted-copy">{updateBlocked}</p>}
      {currentError && <p className="form-error" role="alert">{currentError}<button className="secondary-button" onClick={() => { setError(null); setRetry(value => value + 1); }}>{label(locale, "common.retry")}</button></p>}
      {saved === name && <p className="routing-save-success" role="status">{t("allocation_saved")}</p>}
    </section>
  </div>;
}
