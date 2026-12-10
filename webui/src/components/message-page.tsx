import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { AudioLines, Check, Circle, MonitorUp, Phone, PhoneOff, Send, ShieldCheck, UserRound, Users, X } from "lucide-react";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import { label } from "../contract/invariants";
import { MessageMedia } from "./message-media";
import { useMessageInvitations } from "./message-invitations";

type Call = "idle" | "calling" | "incoming" | "active";
type Peer = NodeSnapshot["peers"][number];
const peerKey = (peer: Peer) => JSON.stringify([peer.network_name, peer.peer_id]);

export function MessagePage({ snapshot, locale }: { snapshot: NodeSnapshot; locale: Locale }) {
  const t = (key: string) => label(locale, `message.${key}`);
  const targets = snapshot.peers.filter(peer => peer.online && snapshot.networks.some(network => network.name === peer.network_name && network.status === "online"));
  const [choice, select] = useState("");
  const [connected, connect] = useState(false);
  const { invitation, listening, dismiss } = useMessageInvitations(targets, connected);
  const accepted = useRef(false);
  const target = targets.find(peer => peerKey(peer) === choice) ?? (connected ? undefined : targets[0]);
  const caller = targets.find(peer => peerKey(peer) === invitation);
  const peerName = (item: Peer) => snapshot.topology?.nodes.find(node =>
    node.node_id === item.peer_id || node.node_id === `node_${item.peer_id}`,
  )?.display_name?.trim() || item.virtual_ipv4 || item.virtual_ipv6;
  const name = target?.network_name;
  const peer = target?.peer_id;
  const [ready, setReady] = useState(false);
  const [error, fail] = useState("");
  const [text, edit] = useState("");
  const [history, log] = useState<{ self: boolean; text: string }[]>([]);
  const [call, setCall] = useState<Call>("idle");
  const state = useRef<Call>("idle");
  const [sharing, share] = useState(false);
  const [image, show] = useState("");
  const channel = useRef<WebSocket | null>(null);
  const media = useRef<MessageMedia | null>(null);
  function transition(next: Call) { state.current = next; setCall(next); }
  function end() { media.current?.stop(); media.current = null; transition("idle"); share(false); show(""); }
  function send(kind: number, bytes: Uint8Array<ArrayBufferLike> = new Uint8Array(0)) {
    const socket = channel.current;
    if (socket?.readyState !== WebSocket.OPEN || (kind >= 6 && socket.bufferedAmount > 256 * 1024)) return;
    const message = new Uint8Array(1 + bytes.length);
    message[0] = kind;
    message.set(bytes, 1);
    socket.send(message);
  }
  function append(self: boolean, message: string) { log(previous => [...previous.slice(-199), { self, text: message }]); }

  useEffect(() => {
    if (!connected) return;
    if (!name || !peer) {
      const disconnected = window.setTimeout(() => { connect(false); fail(t("session_closed")); }, 0);
      return () => window.clearTimeout(disconnected);
    }
    const url = new URL("/api/v1/message/session", location.href);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    url.search = new URLSearchParams({ network: name, peer, notify: String(!accepted.current) }).toString();
    const socket = new WebSocket(url);
    channel.current = socket;
    socket.binaryType = "arraybuffer";
    socket.onmessage = event => {
      if (event.data === "ready") { setReady(true); return; }
      if (!(event.data instanceof ArrayBuffer)) return;
      const frame = new Uint8Array(event.data);
      const data = frame.subarray(1);
      switch (frame[0]) {
        case 1: append(false, new TextDecoder().decode(data)); break;
        case 2:
          if (state.current === "idle") transition("incoming");
          else if (state.current === "calling") { transition("active"); send(3); }
          break;
        case 3: if (state.current === "calling") transition("active"); break;
        case 4: end(); break;
        case 5: show(""); break;
        case 6: if (state.current === "active") media.current?.play(data); break;
        case 7:
          if (state.current === "active") {
            let binary = "";
            for (const byte of data) binary += String.fromCharCode(byte);
            show(`data:image/jpeg;base64,${btoa(binary)}`);
          }
          break;
      }
    };
    socket.onclose = () => {
      setReady(false);
      end();
      connect(false);
      fail(t("session_closed"));
    };
    return () => {
      socket.onmessage = null;
      socket.onclose = null;
      channel.current = null;
      socket.close();
      end();
      setReady(false);
    };
  // The callbacks intentionally close over the live call/media refs for this socket.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [connected, name, peer, locale]);

  async function voice(answer: boolean) {
    if (media.current) return;
    const devices = new MessageMedia((kind, bytes) => { if (state.current === "active") send(kind, bytes); });
    media.current = devices;
    try {
      await devices.microphone();
      if (media.current !== devices) return;
      transition(answer ? "active" : "calling");
      send(answer ? 3 : 2);
    } catch {
      if (media.current === devices) {
        send(4);
        end();
        fail(t("microphone_error"));
      }
    }
  }

  function openSession(accept = false, selectedTarget = target) {
    if (!selectedTarget || connected) return;
    fail("");
    accepted.current = accept;
    select(peerKey(selectedTarget));
    log([]);
    edit("");
    connect(true);
    if (accept) dismiss();
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const message = text.trim();
    const bytes = new TextEncoder().encode(message);
    if (!ready || !message || bytes.length > 4096) return;
    send(1, bytes);
    append(true, message);
    edit("");
  }
  function onComposerKey(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) { event.preventDefault(); event.currentTarget.form?.requestSubmit(); }
  }
  const byteLength = new TextEncoder().encode(text).length;
  const status = ready ? t("connected") : connected ? t("connecting") : listening ? t("listening") : t("offline");

  return <div className="message-workspace">
    <header className="message-heading">
      <div><p>{t("description")}</p></div>
      <span className={`message-status ${ready ? "is-online" : listening ? "is-listening" : ""}`} role="status"><Circle size={9} fill="currentColor" />{status}</span>
    </header>
    {!targets.length ? <section className="surface-card message-no-peers">
      <div className="message-empty-icon"><Users size={25} /></div><h3>{t("no_peers")}</h3><p>{t("no_peers_detail")}</p>
    </section> : <div className="message-layout">
      <aside className="surface-card message-contacts" aria-label={t("contacts")}>
        <div className="message-panel-heading"><h3><Users size={17} />{t("contacts")}</h3><span className="count-badge">{targets.length}</span></div>
        <label className="form-field">{t("network_peer")}
          <select disabled={connected} value={target ? peerKey(target) : ""} onChange={event => { select(event.target.value); log([]); edit(""); fail(""); }}>
            {targets.map(item => <option key={peerKey(item)} value={peerKey(item)}>{peerName(item)} · {item.network_name}</option>)}
          </select>
        </label>
        {target && <div className="message-peer-card"><span className="message-avatar"><UserRound size={20} /></span><div><strong>{peerName(target)}</strong><code>{target.network_name} · {target.virtual_ipv4 ?? target.virtual_ipv6}</code><span>{target.peer_id}</span></div></div>}
        <div className="message-security-note"><ShieldCheck size={17} /><p>{t("encrypted_note")}</p></div>
        {connected ? <button className="secondary-button message-close-session" type="button" onClick={() => { send(4); connect(false); end(); }}><X size={16} />{t("close_session")}</button> : <button className="primary-button message-open-session" type="button" onClick={() => openSession()}><UserRound size={16} />{t("start_chat")}</button>}
      </aside>

      <section className="surface-card message-chat" aria-label={t("conversation")}>
        <div className="message-conversation-heading">
          <div className="message-avatar"><UserRound size={20} /></div>
          <div><h3>{target && peerName(target)}</h3><span>{target?.network_name} · {ready ? t("connected") : t("waiting")}</span></div>
          <div className="message-call-controls">
            {call === "idle" && <button className="icon-button" type="button" aria-label={t("voice_call")} title={t("voice_call")} disabled={!ready || !navigator.mediaDevices?.getUserMedia} onClick={() => void voice(false)}><Phone size={17} /></button>}
            {call === "calling" && <span className="message-call-state"><AudioLines size={16} />{t("ringing")}</span>}
            {call === "incoming" && <button className="secondary-button" type="button" onClick={() => void voice(true)}><Phone size={16} />{t("answer")}</button>}
            {call !== "idle" && <button className="icon-button danger-icon" type="button" aria-label={t("hang_up")} title={t("hang_up")} onClick={() => { send(4); end(); }}><PhoneOff size={17} /></button>}
            {call === "active" && <button className={`icon-button ${sharing ? "is-selected" : ""}`} type="button" aria-label={sharing ? t("stop_share") : t("share_screen")} title={sharing ? t("stop_share") : t("share_screen")} disabled={!navigator.mediaDevices?.getDisplayMedia} onClick={async () => {
              const devices = media.current;
              if (!devices) return;
              if (sharing) { devices.stopShare(); share(false); send(5); return; }
              share(true);
              try { await devices.share(() => { share(false); send(5); }); }
              catch { devices.stopShare(); share(false); fail(t("screen_share_error")); }
            }}><MonitorUp size={17} /></button>}
          </div>
        </div>

        {caller && !connected && <div className="message-incoming" role="alert">
          <span className="message-incoming-icon"><Phone size={17} /></span><div><strong>{t("invitation_title")}</strong><p>{peerName(caller)} · {caller.network_name}</p></div>
          <button className="primary-button" type="button" onClick={() => openSession(true, caller)}>{t("accept")}</button>
          <button className="icon-button" type="button" aria-label={t("dismiss")} onClick={dismiss}><X size={17} /></button>
        </div>}
        {error && <p className="message-error" role="alert">{error}</p>}
        <div role="log" aria-live="polite" className={`message-history ${history.length ? "has-messages" : ""}`}>
          {!history.length && <div className="message-chat-empty"><span className="message-empty-icon"><Check size={23} /></span><h4>{ready ? t("conversation_ready") : t("conversation_empty")}</h4><p>{ready ? t("conversation_ready_detail") : t("conversation_empty_detail")}</p></div>}
          {history.map((item, index) => <article key={`${index}-${item.self ? "out" : "in"}`} className={`message-bubble ${item.self ? "from-self" : "from-peer"}`}><span>{item.self ? t("you") : target?.network_name}</span><p>{item.text}</p></article>)}
        </div>
        {image && <figure className="message-shared-screen"><img src={image} alt={t("shared_screen_alt")} /><figcaption>{t("shared_screen")}</figcaption></figure>}
        <form className="message-composer" onSubmit={submit}>
          <label className="visually-hidden" htmlFor="message-composer">{t("message_label")}</label>
          <textarea id="message-composer" disabled={!ready} rows={2} maxLength={4096} value={text} placeholder={ready ? t("composer_placeholder") : t("connect_to_message")} onChange={event => edit(event.target.value)} onKeyDown={onComposerKey} />
          <div className="message-composer-footer"><span>{t("enter_to_send")} · {byteLength}/4096</span><button className="primary-button" disabled={!ready || !text.trim() || byteLength > 4096}><Send size={15} />{t("send")}</button></div>
        </form>
      </section>
    </div>}
  </div>;
}
