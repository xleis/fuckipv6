import { useEffect, useMemo, useRef, useState, type CSSProperties, type FormEvent, type KeyboardEvent } from "react";
import { ArrowLeft, AudioLines, Check, Circle, Mic, MicOff, MonitorUp, Phone, PhoneOff, Send, ShieldCheck, UserRound, Users } from "lucide-react";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import { t as translate } from "../i18n";
import { MessageMedia } from "./message-media";
import { useMessageInvitations } from "./message-invitations";
import { nodeAvatar } from "../node-avatar";
import "../message-page.css";

type Call = "idle" | "calling" | "active";
type Mode = "group" | "direct";
type Pane = "list" | "chat";
type Peer = NodeSnapshot["peers"][number];
type Entry = { self: boolean; author: string; text: string };

const keyOf = (network: string, peer: string) => `${network}\u0000${peer}`;
const GROUP = (network: string) => `group\u0000${network}`;
const MAX_BYTES = 4096;

// Keys that are not yet in crates/common/assets/i18n.json (merged separately).
// `t()` returns the raw key for unknown entries, so the page stays readable
// until the catalog lands; the same keys are listed in the delivery report.
const PENDING: Record<Locale, Record<string, string>> = {
  "zh-CN": {
    members_title: "成员",
    members_online: "名在线",
    group_room: "群聊",
    voice_idle: "语音未开启",
    voice_start: "发起语音",
    voice_group_start: "发起群语音",
    voice_join: "加入语音",
    voice_others: "对方正在语音",
    voice_group_live: "群语音进行中",
    voice_direct_live: "语音通话中",
    voice_mute: "静音",
    voice_unmute: "取消静音",
    voice_leave: "离开语音",
    voice_participants: "语音成员",
    voice_shared_by_you: "你正在共享屏幕",
    select_member: "选择私聊节点",
    select_member_detail: "在成员列表点选在线节点即可开始私聊，无需邀请或对方接受。",
    back_to_members: "返回成员列表",
    no_peers_hint: "该网络暂时没有在线节点。切换网络，或等待节点上线后即可收发消息。",
    direct_empty: "发送第一条私聊消息",
    direct_empty_detail: "消息只送达该节点，连接建立在加密虚拟网络之上。",
  },
  en: {
    members_title: "Members",
    members_online: "online",
    group_room: "Group chat",
    voice_idle: "Voice off",
    voice_start: "Start voice",
    voice_group_start: "Start group voice",
    voice_join: "Join voice",
    voice_others: "Others are in voice",
    voice_group_live: "Group voice live",
    voice_direct_live: "Voice call live",
    voice_mute: "Mute",
    voice_unmute: "Unmute",
    voice_leave: "Leave voice",
    voice_participants: "Voice members",
    voice_shared_by_you: "You are sharing your screen",
    select_member: "Choose a node",
    select_member_detail: "Pick an online node in the member list to start a direct chat — no invitation or acceptance needed.",
    back_to_members: "Back to members",
    no_peers_hint: "This network has no online nodes yet. Switch network or wait for nodes to come online.",
    direct_empty: "Start the direct conversation",
    direct_empty_detail: "Messages reach only this node, over the encrypted virtual network.",
  },
};

export function MessagePage({ snapshot, locale }: { snapshot: NodeSnapshot; locale: Locale }) {
  const t = (key: string) => {
    const full = `message.${key}`;
    const text = translate(locale, full);
    return text !== full ? text : PENDING[locale]?.[key] ?? full;
  };
  const online = snapshot.networks.filter((network) => network.status === "online");
  const targets = snapshot.peers.filter(
    (peer) => peer.online && online.some((network) => network.name === peer.network_name),
  );
  const [network, setNetwork] = useState(() => online[0]?.name ?? "");
  const [mode, setMode] = useState<Mode>("group");
  const [choice, setChoice] = useState("");
  const [pane, setPane] = useState<Pane>("chat");
  const members = useMemo(
    () => targets.filter((peer) => peer.network_name === network),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [snapshot, network],
  );
  const byKey = useMemo(
    () => new Map(members.map((peer) => [keyOf(peer.network_name, peer.peer_id), peer])),
    [members],
  );
  // 私聊必须有明确选中的节点，不再悄悄回退到列表第一项。
  const direct = mode === "direct" ? byKey.get(choice) : undefined;
  const conversation = mode === "group" ? GROUP(network) : direct ? keyOf(direct.network_name, direct.peer_id) : "";
  // 名称优先取节点自报的 display_name，其次拓扑与成员表，最后才退回地址，
  // 否则成员列表会把 IP 当成名字铺出来。
  const peerName = (item: Peer) =>
    item.display_name?.trim() ||
    snapshot.topology?.nodes.find(
      (node) =>
        node.node_id === item.peer_id || node.node_id === `node_${item.peer_id}`,
    )?.display_name?.trim() ||
    snapshot.memberships?.find((member) => member.node_id === item.peer_id)
      ?.display_name?.trim() ||
    item.virtual_ipv4 ||
    item.virtual_ipv6 ||
    "—";
  const peerAddress = (item: Peer) => item.virtual_ipv4 ?? item.virtual_ipv6 ?? "—";

  const [history, setHistory] = useState<Record<string, Entry[]>>({});
  const [participants, setParticipants] = useState<string[]>([]);
  const [text, edit] = useState("");
  const [error, fail] = useState("");
  const [call, setCall] = useState<Call>("idle");
  const [voices, setVoices] = useState<string[]>([]);
  const [muted, setMuted] = useState(false);
  const [seconds, setSeconds] = useState(0);
  const [sharing, share] = useState(false);
  const [image, show] = useState("");
  const state = useRef<Call>("idle");
  const since = useRef(0);
  const modeRef = useRef<Mode>(mode);
  modeRef.current = mode;
  const channels = useRef(new Map<string, WebSocket>());
  const media = useRef<MessageMedia | null>(null);
  const box = useRef<HTMLTextAreaElement | null>(null);
  const page = useRef<HTMLDivElement | null>(null);
  const { invitation, listening, dismiss } = useMessageInvitations(targets, false);
  const roster = mode === "group" ? members : direct ? [direct] : [];
  const rosterKey = `${conversation}|${roster.map((peer) => peer.peer_id).join(",")}`;
  const ready = roster.length > 0 && roster.every(
    (peer) => participants.includes(keyOf(peer.network_name, peer.peer_id)),
  );
  const joined = members.filter((peer) => participants.includes(keyOf(peer.network_name, peer.peer_id))).length;
  const voicePeers = voices.map((key) => byKey.get(key)).filter((peer): peer is Peer => Boolean(peer));
  const hasMic = Boolean(typeof navigator !== "undefined" && navigator.mediaDevices?.getUserMedia);
  const hasDisplay = Boolean(typeof navigator !== "undefined" && navigator.mediaDevices?.getDisplayMedia);
  const self = nodeAvatar(snapshot.identity?.display_name?.trim() || t("you"), snapshot.identity?.node_id ?? network);

  // 网络列表变化后保持选中项有效，避免停留在已离线的网络。
  useEffect(() => {
    if (!online.some((item) => item.name === network)) {
      setNetwork(online[0]?.name ?? "");
      setChoice("");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [snapshot]);

  function transition(next: Call) {
    if (next === "active" && state.current !== "active") since.current = Date.now();
    state.current = next;
    setCall(next);
  }
  function end() {
    media.current?.stop();
    media.current = null;
    transition("idle");
    setVoices([]);
    setMuted(false);
    setSeconds(0);
    share(false);
    show("");
  }
  function emit(conversationId: string, entry: Entry) {
    if (!conversationId) return;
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
          // 语音在场状态只来自对端真实帧，不再伪造整张成员表。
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

  useEffect(() => {
    if (call !== "active") return;
    const id = window.setInterval(
      () => setSeconds(Math.max(0, Math.round((Date.now() - since.current) / 1000))),
      1000,
    );
    return () => window.clearInterval(id);
  }, [call]);

  // 让页面在真实滚动容器内恰好填满视口：横幅、标题出现或消失都会改变
  // 可用高度，因此按快照版本与窗口尺寸重新测量。
  useEffect(() => {
    const el = page.current;
    if (!el) return;
    let frame = 0;
    const fit = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const shell = el.closest(".workspace");
        const probe = shell ?? document.documentElement;
        const pad = Number.parseFloat(getComputedStyle(probe).paddingBottom || "0") || 0;
        const top = el.getBoundingClientRect().top - probe.getBoundingClientRect().top + probe.scrollTop;
        const height = Math.round((shell ? shell.clientHeight : window.innerHeight) - top - pad);
        el.style.setProperty("--mp-h", `${Math.max(420, height)}px`);
      });
    };
    fit();
    const timer = window.setTimeout(fit, 400);
    window.addEventListener("resize", fit);
    return () => {
      cancelAnimationFrame(frame);
      window.clearTimeout(timer);
      window.removeEventListener("resize", fit);
    };
  }, [snapshot.revision]);

  // 私聊不需要邀请：对方接入时直接切到该会话，不再要求手动接受。
  useEffect(() => {
    if (!invitation) return;
    const caller = targets.find((peer) => keyOf(peer.network_name, peer.peer_id) === invitation);
    dismiss();
    if (!caller) return;
    setNetwork(caller.network_name);
    setMode("direct");
    setChoice(invitation);
    setPane("chat");
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [invitation]);

  async function startVoice() {
    if (media.current || !roster.length) return;
    fail("");
    const devices = new MessageMedia((kind, bytes) => {
      if (state.current === "active") write(kind, bytes);
    });
    media.current = devices;
    try {
      await devices.microphone();
      if (media.current !== devices) return;
      write(2);
      // 群语音即刻入座；私聊等待对端回帧再计时。
      transition(modeRef.current === "group" ? "active" : "calling");
    } catch {
      if (media.current === devices) {
        write(4);
        end();
        fail(t("microphone_error"));
      }
    }
  }
  function toggleMute() {
    const next = !muted;
    setMuted(next);
    media.current?.setMuted(next);
  }
  function leaveVoice() {
    write(4);
    end();
  }
  async function toggleShare() {
    const devices = media.current;
    if (!devices) return;
    if (sharing) {
      devices.stopShare();
      share(false);
      write(5);
      return;
    }
    fail("");
    share(true);
    try {
      await devices.share(() => { share(false); write(5); });
    } catch {
      devices.stopShare();
      share(false);
      fail(t("screen_share_error"));
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const message = text.trim();
    const bytes = new TextEncoder().encode(message);
    if (!conversation || !message || bytes.length > MAX_BYTES) return;
    write(1, bytes);
    emit(conversation, { self: true, author: t("you"), text: message });
    edit("");
    if (box.current) box.current.style.height = "";
  }
  function onComposerKey(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      event.currentTarget.form?.requestSubmit();
    }
  }
  function onText(value: string) {
    edit(value);
    const el = box.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${el.scrollHeight}px`;
  }
  function openGroup() {
    setMode("group");
    setChoice("");
    setPane("chat");
    end();
  }
  function selectPeer(peer: Peer) {
    setMode("direct");
    setNetwork(peer.network_name);
    setChoice(keyOf(peer.network_name, peer.peer_id));
    setPane("chat");
    end();
  }
  function switchNetwork(next: string) {
    setNetwork(next);
    setChoice("");
    end();
  }
  const byteLength = new TextEncoder().encode(text).length;
  const entries = history[conversation] ?? [];
  const title = mode === "group" ? `${network} ${t("group_room")}` : direct ? peerName(direct) : t("select_member");
  const subtitle = mode === "group"
    ? `${t("group_detail")} · ${joined}/${members.length}`
    : direct ? `${direct.network_name} · ${peerAddress(direct)}` : t("select_member_detail");
  const status = ready
    ? mode === "group" ? t("group_connected") : t("connected")
    : channels.current.size ? t("connecting") : listening ? t("listening") : t("offline");
  const voiceLive = call !== "idle";
  const voiceLabel = call === "calling"
    ? t("ringing")
    : call === "active"
      ? (mode === "group" ? t("voice_group_live") : t("voice_direct_live"))
      : voices.length ? t("voice_others") : t("voice_idle");
  const clock = `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;

  return <div className="mp-page" ref={page}>
    <div className="mp-toolbar">
      <label className="mp-network-field">
        <span>{t("network")}</span>
        <select
          className="mp-network"
          aria-label={t("network")}
          value={network}
          disabled={!online.length}
          onChange={(event) => switchNetwork(event.target.value)}
        >
          {online.map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}
        </select>
      </label>
      <div className="mp-switch" role="group" aria-label={t("mode_label")}>
        <button type="button" aria-pressed={mode === "group"} onClick={openGroup}><Users size={15} />{t("mode.group")}</button>
        <button type="button" aria-pressed={mode === "direct"} onClick={() => { setMode("direct"); setPane("chat"); end(); }}><UserRound size={15} />{t("mode.direct")}</button>
      </div>
      <span className="mp-spacer" />
      <span className={`mp-status ${ready ? "is-online" : listening ? "is-listening" : ""}`} role="status"><Circle size={9} fill="currentColor" />{status}</span>
    </div>

    {!online.length ? <section className="mp-blank">
      <div className="mp-empty-icon"><Users size={25} /></div>
      <h3>{t("no_network")}</h3>
      <p>{t("no_network_detail")}</p>
    </section> : !members.length ? <section className="mp-blank">
      <div className="mp-empty-icon"><Users size={25} /></div>
      <h3>{t("no_peers")}</h3>
      <p>{t("no_peers_hint")}</p>
    </section> : <div className="mp-body" data-pane={pane}>
      <aside className="mp-rail" aria-label={t("members_title")}>
        <div className="mp-rail-head">
          <h3>{t("members_title")}</h3>
          <span className="mp-count">{members.length}</span>
        </div>
        <button type="button" className={`mp-row ${mode === "group" ? "is-selected" : ""}`} data-mp-action="open-group" onClick={openGroup}>
          <span className="mp-avatar has-initials" style={{ "--avatar-hue": 152 } as CSSProperties} aria-hidden="true"><Users size={17} /></span>
          <span className="mp-row-copy">
            <span className="mp-row-name">{t("group_room")}</span>
            <span className="mp-row-meta">{network} · {members.length} {t("members_online")}</span>
          </span>
          <span className={`mp-dot ${ready ? "is-online" : ""}`}><Circle size={8} fill="currentColor" /></span>
        </button>
        <ul className="mp-scroll">
          {members.map((peer) => {
            const key = keyOf(peer.network_name, peer.peer_id);
            const connected = participants.includes(key);
            const speaking = voices.includes(key);
            const avatar = nodeAvatar(peerName(peer), peer.peer_id);
            return <li key={key}>
              <button
                type="button"
                data-mp-action="member"
                data-peer={key}
                className={`mp-row mp-member ${mode === "direct" && choice === key ? "is-selected" : ""}`}
                onClick={() => selectPeer(peer)}
              >
                <span className="mp-avatar has-initials" style={{ "--avatar-hue": avatar.hue } as CSSProperties} aria-hidden="true">{avatar.initials}</span>
                <span className="mp-row-copy">
                  <span className="mp-row-name">{peerName(peer)}</span>
                  <span className="mp-row-meta">{peerAddress(peer)}</span>
                </span>
                <span
                  className={`mp-dot ${speaking ? "is-voice" : connected ? "is-online" : ""}`}
                  title={speaking ? t("group_voice") : connected ? t("connected") : t("waiting")}
                ><Circle size={8} fill="currentColor" /></span>
              </button>
            </li>;
          })}
        </ul>
        <p className="mp-note"><ShieldCheck size={15} />{t("encrypted_note")}</p>
      </aside>

      <section className="mp-chat" aria-label={t("conversation")}>
        <header className="mp-chat-head">
          <button type="button" className="icon-button mp-back" aria-label={t("back_to_members")} title={t("back_to_members")} data-mp-action="back" onClick={() => setPane("list")}><ArrowLeft size={17} /></button>
          {mode === "group" || !direct
            ? <span className="mp-avatar has-initials" style={{ "--avatar-hue": 152 } as CSSProperties} aria-hidden="true"><Users size={19} /></span>
            : <span className="mp-avatar is-lg has-initials" style={{ "--avatar-hue": nodeAvatar(peerName(direct), direct.peer_id).hue } as CSSProperties} aria-hidden="true">{nodeAvatar(peerName(direct), direct.peer_id).initials}</span>}
          <div className="mp-chat-copy">
            <h3 className="mp-chat-title">{title}</h3>
            <span className="mp-chat-sub">{subtitle}</span>
          </div>
        </header>

        <div className={`mp-voice ${voiceLive ? "is-live" : ""}`} role="group" aria-label={mode === "group" ? t("group_voice") : t("voice_call")}>
          <span className="mp-voice-state">
            <AudioLines size={15} />
            {voiceLabel}
            {call === "active" && <span className="mp-voice-timer">{clock}</span>}
          </span>
          {(voiceLive || voicePeers.length > 0) && <span className="mp-voice-peers" aria-label={t("voice_participants")}>
            {voiceLive && <span className={`mp-voice-chip ${muted ? "is-muted" : ""}`}>
              <span className="mp-avatar has-initials" style={{ "--avatar-hue": self.hue } as CSSProperties} aria-hidden="true">{self.initials}</span>
              <span>{t("you")}</span>
            </span>}
            {voicePeers.map((peer) => {
              const avatar = nodeAvatar(peerName(peer), peer.peer_id);
              return <span key={keyOf(peer.network_name, peer.peer_id)} className="mp-voice-chip">
                <span className="mp-avatar has-initials" style={{ "--avatar-hue": avatar.hue } as CSSProperties} aria-hidden="true">{avatar.initials}</span>
                <span>{peerName(peer)}</span>
              </span>;
            })}
          </span>}
          <span className="mp-voice-actions">
            {!voiceLive
              ? <button type="button" className="mp-btn is-primary" data-mp-action="voice-start" disabled={!roster.length || !hasMic} onClick={() => void startVoice()}>
                <Phone size={15} />{voices.length ? t("voice_join") : mode === "group" ? t("voice_group_start") : t("voice_start")}
              </button>
              : <>
                <button type="button" className="mp-btn" aria-pressed={muted} data-mp-action="voice-mute" onClick={toggleMute}>
                  {muted ? <MicOff size={15} /> : <Mic size={15} />}{muted ? t("voice_unmute") : t("voice_mute")}
                </button>
                <button type="button" className={`mp-btn ${sharing ? "is-on" : ""}`} aria-pressed={sharing} data-mp-action="voice-share" disabled={!hasDisplay || call !== "active"} onClick={() => void toggleShare()}>
                  <MonitorUp size={15} />{sharing ? t("stop_share") : t("share_screen")}
                </button>
                <button type="button" className="mp-btn danger-icon" data-mp-action="voice-leave" onClick={leaveVoice}>
                  <PhoneOff size={15} />{t("voice_leave")}
                </button>
              </>}
          </span>
        </div>

        {error && <p className="mp-error" role="alert">{error}</p>}
        <div role="log" aria-live="polite" className="mp-history">
          {!entries.length && <div className="mp-empty">
            <span className="mp-empty-icon"><Check size={23} /></span>
            {mode === "group" ? <>
              <h4>{t("group_empty")}</h4>
              <p>{t("group_empty_detail")}</p>
            </> : direct ? <>
              <h4>{t("direct_empty")}</h4>
              <p>{t("direct_empty_detail")}</p>
            </> : <>
              <h4>{t("select_member")}</h4>
              <p>{t("select_member_detail")}</p>
            </>}
          </div>}
          {entries.map((item, index) => <article key={`${index}-${item.self ? "out" : "in"}`} className={`mp-bubble ${item.self ? "from-self" : "from-peer"}`}>
            {!item.self && <span className="mp-bubble-author">{item.author}</span>}
            <p className="mp-bubble-text">{item.text}</p>
          </article>)}
        </div>
        {image && <figure className="mp-screen">
          <img src={image} alt={t("shared_screen_alt")} />
          <figcaption>{sharing ? t("voice_shared_by_you") : t("shared_screen")}</figcaption>
        </figure>}
        <form className="mp-composer" onSubmit={submit}>
          <label className="visually-hidden" htmlFor="message-composer">{t("message_label")}</label>
          <textarea
            id="message-composer"
            ref={box}
            disabled={!roster.length}
            rows={1}
            maxLength={MAX_BYTES}
            value={text}
            placeholder={roster.length ? t("composer_placeholder") : t("connect_to_message")}
            onChange={(event) => onText(event.target.value)}
            onKeyDown={onComposerKey}
          />
          <button className="mp-send" type="submit" disabled={!roster.length || !text.trim() || byteLength > MAX_BYTES}><Send size={15} />{t("send")}</button>
          <div className="mp-composer-foot">
            <span>{roster.length ? t("enter_to_send") : t("connect_to_message")}</span>
            <span className={`mp-counter ${byteLength > MAX_BYTES ? "is-over" : ""}`}>{byteLength}/{MAX_BYTES}</span>
          </div>
        </form>
      </section>
    </div>}
  </div>;
}
