import { useEffect, useMemo, useRef, useState, type CSSProperties, type FormEvent, type KeyboardEvent } from "react";
import { AudioLines, Check, Circle, MonitorUp, Phone, PhoneOff, Send, ShieldCheck, UserRound, Users } from "lucide-react";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import { label } from "../contract/invariants";
import { MessageMedia } from "./message-media";
import { useMessageInvitations } from "./message-invitations";
import { nodeAvatar } from "../node-avatar";

type Call = "idle" | "calling" | "incoming" | "active";
type Mode = "group" | "direct";
type Peer = NodeSnapshot["peers"][number];
type Entry = { self: boolean; author: string; text: string };

const keyOf = (network: string, peer: string) => `${network}\u0000${peer}`;
const GROUP = (network: string) => `group\u0000${network}`;

export function MessagePage({ snapshot, locale }: { snapshot: NodeSnapshot; locale: Locale }) {
  const t = (key: string) => label(locale, `message.${key}`);
  const online = snapshot.networks.filter((network) => network.status === "online");
  const targets = snapshot.peers.filter(
    (peer) => peer.online && online.some((network) => network.name === peer.network_name),
  );
  const [network, setNetwork] = useState(() => online[0]?.name ?? "");
  const [mode, setMode] = useState<Mode>("group");
  const [choice, setChoice] = useState("");
  const members = useMemo(
    () => targets.filter((peer) => peer.network_name === network),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [snapshot, network],
  );
  const direct = mode === "direct"
    ? members.find((peer) => keyOf(peer.network_name, peer.peer_id) === choice) ?? members[0]
    : undefined;
  const conversation = mode === "group" ? GROUP(network) : direct ? keyOf(direct.network_name, direct.peer_id) : "";
  const peerName = (item: Peer) => snapshot.topology?.nodes.find((node) =>
    node.node_id === item.peer_id || node.node_id === `node_${item.peer_id}`,
  )?.display_name?.trim() || item.virtual_ipv4 || item.virtual_ipv6;
  const peerAddress = (item: Peer) => item.virtual_ipv4 ?? item.virtual_ipv6 ?? "—";

  const [history, setHistory] = useState<Record<string, Entry[]>>({});
  const [participants, setParticipants] = useState<string[]>([]);
  const [text, edit] = useState("");
  const [error, fail] = useState("");
  const [call, setCall] = useState<Call>("idle");
  const [voices, setVoices] = useState<string[]>([]);
  const [sharing, share] = useState(false);
  const [image, show] = useState("");
  const state = useRef<Call>("idle");
  const channels = useRef(new Map<string, WebSocket>());
  const media = useRef<MessageMedia | null>(null);
  const { invitation, listening, dismiss } = useMessageInvitations(targets, false);
  const roster = mode === "group" ? members : direct ? [direct] : [];
  const rosterKey = `${conversation}|${roster.map((peer) => peer.peer_id).join(",")}`;
  const ready = participants.length > 0 && roster.length > 0 && roster.every(
    (peer) => participants.includes(keyOf(peer.network_name, peer.peer_id)),
  );

  function transition(next: Call) { state.current = next; setCall(next); }
  function end() {
    media.current?.stop();
    media.current = null;
    transition("idle");
    setVoices([]);
    share(false);
    show("");
  }
  function emit(conversationId: string, entry: Entry) {
    setHistory((previous) => ({
      ...previous,
      [conversationId]: [...(previous[conversationId] ?? []).slice(-199), entry],
    }));
  }
  function write(kind: number, bytes: Uint8Array<ArrayBufferLike> = new Uint8Array(0)) {
    const message = new Uint8Array(1 + bytes.length);
    message[0] = kind;
    message.set(bytes, 1);
    for (const socket of channels.current.values()) {
      if (socket.readyState === WebSocket.OPEN && (kind < 6 || socket.bufferedAmount <= 256 * 1024)) {
        socket.send(message);
      }
    }
  }

  useEffect(() => {
    if (!network) return;
    const wanted = new Map(roster.map((peer) => [keyOf(peer.network_name, peer.peer_id), peer]));
    for (const [key, socket] of channels.current) {
      if (!wanted.has(key)) {
        socket.onclose = null;
        socket.onmessage = null;
        socket.close();
        channels.current.delete(key);
        setParticipants((previous) => previous.filter((item) => item !== key));
      }
    }
    for (const [key, peer] of wanted) {
      if (channels.current.has(key)) continue;
      const url = new URL("/api/v1/message/session", location.href);
      url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
      url.search = new URLSearchParams({
        network: peer.network_name,
        peer: peer.peer_id,
        notify: "1",
      }).toString();
      const socket = new WebSocket(url);
      channels.current.set(key, socket);
      socket.binaryType = "arraybuffer";
      socket.onmessage = (event) => {
        if (event.data === "ready") {
          setParticipants((previous) => (previous.includes(key) ? previous : [...previous, key]));
          return;
        }
        if (!(event.data instanceof ArrayBuffer)) return;
        const frame = new Uint8Array(event.data);
        const data = frame.subarray(1);
        const who = peerName(peer);
        if (frame[0] === 1) {
          emit(GROUP(peer.network_name), { self: false, author: who, text: new TextDecoder().decode(data) });
          emit(keyOf(peer.network_name, peer.peer_id), { self: false, author: who, text: new TextDecoder().decode(data) });
        } else if (frame[0] === 2 || frame[0] === 3) {
          setVoices((previous) => (previous.includes(key) ? previous : [...previous, key]));
          if (wanted.size === 1 && state.current === "calling") transition("active");
        } else if (frame[0] === 4) {
          setVoices((previous) => previous.filter((item) => item !== key));
          if (wanted.size === 1) end();
        } else if (frame[0] === 5) {
          show("");
        } else if (frame[0] === 6) {
          media.current?.play(data);
        } else if (frame[0] === 7 && state.current === "active") {
          let binary = "";
          for (const byte of data) binary += String.fromCharCode(byte);
          show(`data:image/jpeg;base64,${btoa(binary)}`);
        }
      };
      socket.onclose = () => {
        channels.current.delete(key);
        setParticipants((previous) => previous.filter((item) => item !== key));
        setVoices((previous) => previous.filter((item) => item !== key));
      };
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rosterKey, network, mode, locale]);

  useEffect(() => () => {
    for (const socket of channels.current.values()) {
      socket.onclose = null;
      socket.onmessage = null;
      socket.close();
    }
    channels.current.clear();
    media.current?.stop();
    media.current = null;
  }, []);

  // 私聊不需要邀请：对方接入时直接切到该会话，不再要求手动接受。
  useEffect(() => {
    if (!invitation) return;
    const caller = targets.find((peer) => keyOf(peer.network_name, peer.peer_id) === invitation);
    dismiss();
    if (!caller) return;
    setNetwork(caller.network_name);
    setMode("direct");
    setChoice(invitation);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [invitation]);

  async function voice(answer: boolean) {
    if (media.current) return;
    const devices = new MessageMedia((kind, bytes) => {
      if (state.current === "active" || mode === "group") write(kind, bytes);
    });
    media.current = devices;
    try {
      await devices.microphone();
      if (media.current !== devices) return;
      transition("active");
      setVoices((previous) => [...new Set([...previous, ...roster.map((peer) => keyOf(peer.network_name, peer.peer_id))])]);
      write(answer ? 3 : 2);
    } catch {
      if (media.current === devices) {
        write(4);
        end();
        fail(t("microphone_error"));
      }
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const message = text.trim();
    const bytes = new TextEncoder().encode(message);
    if (!conversation || !message || bytes.length > 4096) return;
    write(1, bytes);
    emit(conversation, { self: true, author: t("you"), text: message });
    edit("");
  }
  function onComposerKey(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      event.currentTarget.form?.requestSubmit();
    }
  }
  function selectPeer(peer: Peer) {
    setMode("direct");
    setNetwork(peer.network_name);
    setChoice(keyOf(peer.network_name, peer.peer_id));
    end();
  }
  const byteLength = new TextEncoder().encode(text).length;
  const entries = history[conversation] ?? [];
  const title = mode === "group" ? network : direct ? peerName(direct) : "";
  const subtitle = mode === "group"
    ? t("group_detail")
    : direct ? `${direct.network_name} · ${peerAddress(direct)}` : "";
  const status = ready
    ? mode === "group" ? t("group_connected") : t("connected")
    : channels.current.size ? t("connecting") : listening ? t("listening") : t("offline");

  return <div className="message-workspace">
    <header className="message-heading">
      <div>
        <p>{t("description")}</p>
        <div className="message-switch" role="group" aria-label={t("mode_label")}>
          <button type="button" className={mode === "group" ? "active" : ""} onClick={() => { setMode("group"); end(); }}><Users size={15} />{t("mode.group")}</button>
          <button type="button" className={mode === "direct" ? "active" : ""} onClick={() => { setMode("direct"); end(); }}><UserRound size={15} />{t("mode.direct")}</button>
        </div>
      </div>
      <span className={`message-status ${ready ? "is-online" : listening ? "is-listening" : ""}`} role="status"><Circle size={9} fill="currentColor" />{status}</span>
    </header>

    {!online.length ? <section className="surface-card message-no-peers">
      <div className="message-empty-icon"><Users size={25} /></div><h3>{t("no_network")}</h3><p>{t("no_network_detail")}</p>
    </section> : !members.length ? <section className="surface-card message-no-peers">
      <div className="message-empty-icon"><Users size={25} /></div><h3>{t("no_peers")}</h3><p>{t("no_peers_detail")}</p>
    </section> : <div className="message-layout">
      <aside className="surface-card message-contacts" aria-label={t("contacts")}>
        <div className="message-panel-heading"><h3><Users size={17} />{t("contacts")}</h3><span className="count-badge">{members.length}</span></div>
        <label className="form-field message-network">{t("network")}
          <select value={network} onChange={(event) => { setNetwork(event.target.value); setChoice(""); end(); }}>
            {online.map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}
          </select>
        </label>
        <ul className="message-members">
          {members.map((peer) => {
            const key = keyOf(peer.network_name, peer.peer_id);
            const joined = participants.includes(key);
            const avatar = nodeAvatar(peerName(peer), peer.peer_id);
            return <li key={key}>
              <button type="button" className={`message-member ${mode === "direct" && direct && key === keyOf(direct.network_name, direct.peer_id) ? "is-selected" : ""}`} onClick={() => selectPeer(peer)}>
                <span className="message-avatar has-initials" style={{ "--avatar-hue": avatar.hue } as CSSProperties} aria-hidden="true">{avatar.initials}</span>
                <span className="message-member-copy">
                  <strong>{peerName(peer)}</strong>
                  <code>{peerAddress(peer)}</code>
                </span>
                <span className={`message-member-state ${joined ? "is-online" : ""}`} title={joined ? t("connected") : t("waiting")}><Circle size={8} fill="currentColor" /></span>
              </button>
            </li>;
          })}
        </ul>
        <div className="message-security-note"><ShieldCheck size={17} /><p>{t("encrypted_note")}</p></div>
      </aside>

      <section className="surface-card message-chat" aria-label={t("conversation")}>
        <div className="message-conversation-heading">
          <div className={`message-avatar ${direct ? "has-initials" : ""}`} style={direct ? { "--avatar-hue": nodeAvatar(peerName(direct), direct.peer_id).hue } as CSSProperties : undefined} aria-hidden="true">{mode === "group" || !direct ? <Users size={20} /> : nodeAvatar(peerName(direct), direct.peer_id).initials}</div>
          <div><h3>{title}</h3><span>{subtitle}</span></div>
          <div className="message-call-controls">
            {call === "idle" && <button className="icon-button" type="button" aria-label={mode === "group" ? t("group_voice") : t("voice_call")} title={mode === "group" ? t("group_voice") : t("voice_call")} disabled={!roster.length || !navigator.mediaDevices?.getUserMedia} onClick={() => void voice(mode === "group")}><Phone size={17} /></button>}
            {call === "calling" && <span className="message-call-state"><AudioLines size={16} />{t("ringing")}</span>}
            {call === "active" && <span className="message-call-state"><AudioLines size={16} />{mode === "group" ? t("group_voice") : t("connected")}{voices.length > 1 ? ` · ${voices.length}` : ""}</span>}
            {call !== "idle" && <button className="icon-button danger-icon" type="button" aria-label={t("hang_up")} title={t("hang_up")} onClick={() => { write(4); end(); }}><PhoneOff size={17} /></button>}
            {mode === "direct" && call === "active" && <button className={`icon-button ${sharing ? "is-selected" : ""}`} type="button" aria-label={sharing ? t("stop_share") : t("share_screen")} title={sharing ? t("stop_share") : t("share_screen")} disabled={!navigator.mediaDevices?.getDisplayMedia} onClick={async () => {
              const devices = media.current;
              if (!devices) return;
              if (sharing) { devices.stopShare(); share(false); write(5); return; }
              share(true);
              try { await devices.share(() => { share(false); write(5); }); }
              catch { devices.stopShare(); share(false); fail(t("screen_share_error")); }
            }}><MonitorUp size={17} /></button>}
          </div>
        </div>

        {error && <p className="message-error" role="alert">{error}</p>}
        <div role="log" aria-live="polite" className={`message-history ${entries.length ? "has-messages" : ""}`}>
          {!entries.length && <div className="message-chat-empty"><span className="message-empty-icon"><Check size={23} /></span><h4>{mode === "group" ? t("group_empty") : ready ? t("conversation_ready") : t("conversation_empty")}</h4><p>{mode === "group" ? t("group_empty_detail") : ready ? t("conversation_ready_detail") : t("conversation_empty_detail")}</p></div>}
          {entries.map((item, index) => <article key={`${index}-${item.self ? "out" : "in"}`} className={`message-bubble ${item.self ? "from-self" : "from-peer"}`}><span>{item.author}</span><p>{item.text}</p></article>)}
        </div>
        {image && <figure className="message-shared-screen"><img src={image} alt={t("shared_screen_alt")} /><figcaption>{t("shared_screen")}</figcaption></figure>}
        <form className="message-composer" onSubmit={submit}>
          <label className="visually-hidden" htmlFor="message-composer">{t("message_label")}</label>
          <textarea id="message-composer" disabled={!roster.length} rows={2} maxLength={4096} value={text} placeholder={roster.length ? t("composer_placeholder") : t("connect_to_message")} onChange={(event) => edit(event.target.value)} onKeyDown={onComposerKey} />
          <div className="message-composer-footer"><span>{t("enter_to_send")} · {byteLength}/4096</span><button className="primary-button" disabled={!roster.length || !text.trim() || byteLength > 4096}><Send size={15} />{t("send")}</button></div>
        </form>
      </section>
    </div>}
  </div>;
}
