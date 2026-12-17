import {
  useEffect,
  useEffectEvent,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import {
  ArrowLeft,
  Check,
  CheckCheck,
  ChevronDown,
  Clock3,
  Copy,
  Maximize2,
  MessagesSquare,
  Mic,
  MicOff,
  Minimize2,
  MonitorUp,
  MonitorX,
  Phone,
  PhoneOff,
  Send,
  TriangleAlert,
  Users,
} from "lucide-react";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import { t as translate, tr as translateParams } from "../i18n";
import { nodeAvatar, nodeAvatarEmoji, nodeAvatarImage } from "../node-avatar";
import {
  KIND_AUDIO,
  KIND_SCREEN_FRAME,
  KIND_SCREEN_START,
  ScreenShare,
  VoiceEngine,
  isDesktopShell,
} from "./message-media";
import { Select } from "./select";
import "../message-page.css";

type Peer = NodeSnapshot["peers"][number];
type ChatStatus = "pending" | "sent" | "read" | "failed";
type ChatMessage = { id: string; from: string; text: string; at: number; status: ChatStatus };
const STATUS_RANK: Record<ChatStatus, number> = { pending: 0, failed: 1, sent: 2, read: 3 };
type ScreenState = { from: string; self: boolean; url?: string; stream?: MediaStream };
type Screens = Record<string, Record<string, ScreenState>>;
type CallPhase = "outgoing" | "incoming" | "active";
type CallState = { conv: string; peer: string; group: boolean; phase: CallPhase; muted: boolean; since: number };

const KIND_TEXT = 1;
const KIND_VOICE_JOIN = 2;
const KIND_VOICE_LEAVE = 3;
const KIND_SCREEN_STOP = 7;
const KIND_TYPING = 8;
const KIND_CALL_INVITE = 11;
const KIND_CALL_ACCEPT = 12;
const KIND_CALL_DECLINE = 13;
const KIND_CALL_CANCEL = 14;
const KIND_TEXT_READ = 15;
const MAX_BYTES = 4096;
const MAX_PER_CONV = 300;
const STORAGE_KEY = "fuckipv6.message.history.v1";
const EMPTY = new Uint8Array(0);
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const groupKey = (network: string) => `g:${network}`;
const directKey = (network: string, peer: string) => `d:${network}:${peer}`;
const parseDirect = (key: string): { network: string; peer: string } | null => {
  if (!key.startsWith("d:")) return null;
  const rest = key.slice(2);
  const split = rest.indexOf(":");
  if (split <= 0) return null;
  return { network: rest.slice(0, split), peer: rest.slice(split + 1) };
};
const directOf = (key: string): string => parseDirect(key)?.peer ?? "";

function encodeFrame(kind: number, to: string, payload: Uint8Array): Uint8Array {
  const toBytes = encoder.encode(to);
  const frame = new Uint8Array(2 + toBytes.length + payload.length);
  frame[0] = kind;
  frame[1] = toBytes.length;
  frame.set(toBytes, 2);
  frame.set(payload, 2 + toBytes.length);
  return frame;
}

function decodeFrame(raw: ArrayBuffer): { kind: number; from: string; scope: number; payload: Uint8Array } | null {
  const bytes = new Uint8Array(raw);
  if (bytes.length < 3) return null;
  const kind = bytes[0];
  const fromLen = bytes[1];
  if (bytes.length < 3 + fromLen) return null;
  const from = decoder.decode(bytes.subarray(2, 2 + fromLen));
  const scope = bytes[2 + fromLen];
  const payload = bytes.subarray(3 + fromLen);
  return { kind, from, scope, payload };
}

function randomId(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function isMessage(value: unknown): value is ChatMessage {
  if (!value || typeof value !== "object") return false;
  const m = value as Partial<ChatMessage>;
  return typeof m.id === "string" && typeof m.from === "string" && typeof m.text === "string" && typeof m.at === "number";
}

function loadHistory(): Record<string, ChatMessage[]> {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return {};
    const out: Record<string, ChatMessage[]> = {};
    for (const [key, list] of Object.entries(parsed as Record<string, unknown>)) {
      if (!Array.isArray(list)) continue;
      const cleaned = list.filter(isMessage).map((m) => ({
        ...m,
        status: (m.status === "sent" || m.status === "read" ? m.status : m.from === "self" ? "failed" : "sent") as ChatStatus,
      }));
      if (cleaned.length) out[key] = cleaned.slice(-MAX_PER_CONV);
    }
    return out;
  } catch {
    return {};
  }
}

function startOfDay(at: number): number {
  const d = new Date(at);
  return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
}

function dayKey(at: number): string {
  return String(startOfDay(at));
}

function dayLabel(at: number, locale: Locale, t: (key: string) => string): string {
  const diff = Math.round((startOfDay(Date.now()) - startOfDay(at)) / 86_400_000);
  if (diff === 0) return t("message.today");
  if (diff === 1) return t("message.yesterday");
  const d = new Date(at);
  const options: Intl.DateTimeFormatOptions = { month: "short", day: "numeric" };
  if (d.getFullYear() !== new Date().getFullYear()) options.year = "numeric";
  return d.toLocaleDateString(locale, options);
}

function timeLabel(at: number, locale: Locale): string {
  return new Date(at).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
}

function timestamp(): number {
  return Date.now();
}

function durationLabel(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return hours > 0 ? `${hours}:${pad(minutes)}:${pad(secs)}` : `${pad(minutes)}:${pad(secs)}`;
}

export function MessagePage({ snapshot, locale }: { snapshot: NodeSnapshot; locale: Locale }) {
  const t = (key: string) => translate(locale, key);
  const tr = (key: string, params: Record<string, string | number>) => translateParams(locale, key, params);

  const onlineNetworks = snapshot.networks.filter((n) => n.status === "online");
  const firstNetwork = onlineNetworks[0]?.name ?? "";
  const [network, setNetwork] = useState(firstNetwork);
  const [conversationKey, setConversationKey] = useState(firstNetwork ? groupKey(firstNetwork) : "");
  const [pane, setPane] = useState<"list" | "chat">("chat");
  const [draft, setDraft] = useState("");
  const [voicePeers, setVoicePeers] = useState<Record<string, Record<string, true>>>({});
  const [typing, setTyping] = useState<Record<string, Record<string, true>>>({});
  const [call, setCall] = useState<CallState | null>(null);
  const [voiceSeconds, setVoiceSeconds] = useState(0);
  const [screens, setScreens] = useState<Screens>({});
  const [stageFocus, setStageFocus] = useState("self");
  const [fullscreen, setFullscreen] = useState(false);
  const [notice, setNotice] = useState("");
  const [unread, setUnread] = useState<Record<string, number>>({});
  const [messages, setMessages] = useState<Record<string, ChatMessage[]>>(loadHistory);

  const wsRef = useRef<WebSocket | null>(null);
  const outboxRef = useRef<Uint8Array[]>([]);
  const voiceEngineRef = useRef<VoiceEngine | null>(null);
  const shareRef = useRef<{ share: ScreenShare; conv: string } | null>(null);
  const ringTimerRef = useRef<number | undefined>(undefined);
  const typingTimers = useRef(new Map<string, number>());
  const ackTimers = useRef(new Map<string, number>());
  const pendingRef = useRef(new Map<string, { key: string; to: string }>());
  const onlinePeersRef = useRef(0);
  const lastTypingSent = useRef(0);
  const noticeTimer = useRef<number | undefined>(undefined);
  const nearBottomRef = useRef(true);
  const listRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLTextAreaElement | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const previewRef = useRef<HTMLVideoElement | null>(null);
  const pageRef = useRef<HTMLDivElement | null>(null);
  const callRef = useRef<CallState | null>(null);
  const screensRef = useRef<Screens>({});
  const staleUrlsRef = useRef(new Map<string, string>());
  const readAckedRef = useRef(new Set<string>());
  const [atBottom, setAtBottom] = useState(true);
  const [unseen, setUnseen] = useState(0);
  const [divider, setDivider] = useState<Record<string, string>>({});

  const activeNetwork = onlineNetworks.some((n) => n.name === network) ? network : firstNetwork;
  const activeKey = (() => {
    if (!activeNetwork) return "";
    const directKeyValue = parseDirect(conversationKey);
    const belongs = directKeyValue ? directKeyValue.network === activeNetwork : conversationKey === groupKey(activeNetwork);
    return belongs ? conversationKey : groupKey(activeNetwork);
  })();

  const activeKeyRef = useRef(activeKey);
  useEffect(() => {
    activeKeyRef.current = activeKey;
  });

  const peerName = (peer: Peer): string =>
    peer.display_name?.trim() ||
    snapshot.topology?.nodes.find((node) => node.node_id === peer.peer_id || node.node_id === `node_${peer.peer_id}`)
      ?.display_name?.trim() ||
    snapshot.memberships?.find((member) => member.node_id === peer.peer_id)?.display_name?.trim() ||
    peer.virtual_ipv4 ||
    peer.virtual_ipv6 ||
    "—";

  const nameFor = (peerId: string): string => {
    const peer = snapshot.peers.find((p) => p.peer_id === peerId);
    if (peer) return peerName(peer);
    const topo = snapshot.topology?.nodes.find((n) => n.node_id === peerId || n.node_id === `node_${peerId}`);
    const topoName = topo?.display_name?.trim();
    if (topoName) return topoName;
    const member = snapshot.memberships?.find((m) => m.node_id === peerId);
    const memberName = member?.display_name?.trim();
    if (memberName) return memberName;
    return peerId ? `${peerId.slice(0, 8)}…` : t("message.call_self");
  };

  const selfName = snapshot.identity?.display_name?.trim() || t("message.call_self");
  const selfSeed = snapshot.identity?.node_id ?? activeNetwork;
  const selfId = snapshot.identity?.node_id ?? "";

  const roster = snapshot.peers
    .filter((p) => p.network_name === activeNetwork)
    .sort((a, b) => Number(b.online) - Number(a.online) || peerName(a).localeCompare(peerName(b)));
  const onlineMembers = roster.filter((p) => p.online).length + 1;

  const onlinePeers = roster.filter((p) => p.online).length;
  useEffect(() => {
    onlinePeersRef.current = onlinePeers;
  });

  const direct = parseDirect(activeKey);
  const isGroup = direct === null;
  const directPeerId = direct?.peer ?? "";
  const directPeer = directPeerId ? roster.find((p) => p.peer_id === directPeerId) : undefined;
  const conversationTitle = isGroup ? t("message.group_room") : directPeer ? peerName(directPeer) : nameFor(directPeerId);

  const list = messages[activeKey] ?? [];
  const listLength = list.length;
  const activeScreenMap = screens[activeKey] ?? {};
  const screenList = Object.values(activeScreenMap);
  const activeScreen = activeScreenMap[stageFocus] ?? activeScreenMap.self ?? screenList[0];
  const selfSharing = Boolean(activeScreenMap.self);
  const typingPeers = Object.keys(typing[activeKey] ?? {});
  const inCallHere = Boolean(call && call.conv === activeKey);
  const callElsewhere = Boolean(call && call.conv !== activeKey);
  const voicePeersHere = Object.keys(voicePeers[activeKey] ?? {});
  const supportsMic = typeof navigator !== "undefined" && Boolean(navigator.mediaDevices?.getUserMedia);
  const supportsDisplay =
    (typeof navigator !== "undefined" && Boolean(navigator.mediaDevices?.getDisplayMedia)) || isDesktopShell();

  function notify(text: string) {
    setNotice(text);
    window.clearTimeout(noticeTimer.current);
    noticeTimer.current = window.setTimeout(() => setNotice(""), 4000);
  }

  function sendNow(frame: Uint8Array) {
    const socket = wsRef.current;
    if (socket && socket.readyState === WebSocket.OPEN) socket.send(frame);
  }

  function sendOrQueue(frame: Uint8Array) {
    const socket = wsRef.current;
    if (socket && socket.readyState === WebSocket.OPEN) socket.send(frame);
    else outboxRef.current.push(frame);
  }

  function appendMessage(key: string, message: ChatMessage) {
    setMessages((prev) => {
      const existing = prev[key] ?? [];
      if (existing.some((m) => m.id === message.id)) return prev;
      return { ...prev, [key]: [...existing, message].slice(-MAX_PER_CONV) };
    });
  }

  function markStatus(id: string, status: ChatStatus, force = false) {
    if (status !== "pending") {
      pendingRef.current.delete(id);
      const timer = ackTimers.current.get(id);
      if (timer !== undefined) {
        window.clearTimeout(timer);
        ackTimers.current.delete(id);
      }
    }
    setMessages((prev) => {
      let changed = false;
      const next: Record<string, ChatMessage[]> = {};
      for (const [key, entries] of Object.entries(prev)) {
        let listChanged = false;
        const updated = entries.map((m) => {
          if (m.id === id && m.status !== status && (force || STATUS_RANK[status] > STATUS_RANK[m.status])) {
            listChanged = true;
            return { ...m, status };
          }
          return m;
        });
        next[key] = listChanged ? updated : entries;
        changed = changed || listChanged;
      }
      return changed ? next : prev;
    });
  }

  function commitScreens(next: Screens) {
    screensRef.current = next;
    setScreens(next);
  }

  function screenId(conv: string, from: string): string {
    return `${conv}\u0000${from}`;
  }

  function revokeStale(id: string) {
    const stale = staleUrlsRef.current.get(id);
    if (stale) {
      URL.revokeObjectURL(stale);
      staleUrlsRef.current.delete(id);
    }
  }

  function updateScreen(conv: string, from: string, next: ScreenState | null) {
    const prev = screensRef.current;
    const group = prev[conv] ?? {};
    const old = group[from];
    if (!next) {
      if (!old) return;
      if (old.url) URL.revokeObjectURL(old.url);
      revokeStale(screenId(conv, from));
      const nextGroup = { ...group };
      delete nextGroup[from];
      const nextAll = { ...prev };
      if (Object.keys(nextGroup).length) nextAll[conv] = nextGroup;
      else delete nextAll[conv];
      commitScreens(nextAll);
      return;
    }
    if (old?.url && !next.url) {
      URL.revokeObjectURL(old.url);
      revokeStale(screenId(conv, from));
    }
    commitScreens({ ...prev, [conv]: { ...group, [from]: next } });
  }

  function clearTyping(key: string, from: string) {
    const timerKey = `${key}\u0000${from}`;
    const timer = typingTimers.current.get(timerKey);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      typingTimers.current.delete(timerKey);
    }
    setTyping((prev) => {
      const map = prev[key];
      if (!map || !(from in map)) return prev;
      const nextMap = { ...map };
      delete nextMap[from];
      const next = { ...prev };
      if (Object.keys(nextMap).length) next[key] = nextMap;
      else delete next[key];
      return next;
    });
  }

  function markTyping(key: string, from: string) {
    setTyping((prev) => ({ ...prev, [key]: { ...(prev[key] ?? {}), [from]: true } }));
    const timerKey = `${key}\u0000${from}`;
    const old = typingTimers.current.get(timerKey);
    if (old !== undefined) window.clearTimeout(old);
    typingTimers.current.set(
      timerKey,
      window.setTimeout(() => {
        typingTimers.current.delete(timerKey);
        setTyping((prev) => {
          const map = prev[key];
          if (!map || !(from in map)) return prev;
          const nextMap = { ...map };
          delete nextMap[from];
          const next = { ...prev };
          if (Object.keys(nextMap).length) next[key] = nextMap;
          else delete next[key];
          return next;
        });
      }, 4000),
    );
  }

  function addVoicePeer(key: string, from: string) {
    setVoicePeers((prev) => {
      const map = prev[key] ?? {};
      if (map[from]) return prev;
      return { ...prev, [key]: { ...map, [from]: true } };
    });
  }

  function removeVoicePeer(key: string, from: string) {
    setVoicePeers((prev) => {
      const map = prev[key];
      if (!map || !map[from]) return prev;
      const nextMap = { ...map };
      delete nextMap[from];
      const next = { ...prev };
      if (Object.keys(nextMap).length) next[key] = nextMap;
      else delete next[key];
      return next;
    });
  }

  function setCallState(next: CallState | null) {
    callRef.current = next;
    setCall(next);
  }

  function clearRingTimer() {
    window.clearTimeout(ringTimerRef.current);
    ringTimerRef.current = undefined;
  }

  function endCall(sendKind?: number, note?: string) {
    const current = callRef.current;
    clearRingTimer();
    if (current) {
      if (sendKind !== undefined) {
        sendNow(encodeFrame(sendKind, current.group ? "" : current.peer, EMPTY));
      }
      setCallState(null);
      setVoiceSeconds(0);
    }
    voiceEngineRef.current?.stop();
    voiceEngineRef.current = null;
    if (note) notify(note);
  }

  function hangUp() {
    const current = callRef.current;
    if (!current) return;
    if (current.group) endCall(KIND_VOICE_LEAVE);
    else if (current.phase === "outgoing") endCall(KIND_CALL_CANCEL);
    else if (current.phase === "active") endCall(KIND_VOICE_LEAVE);
    else endCall(KIND_CALL_DECLINE);
  }

  function stopShare() {
    const current = shareRef.current;
    if (!current) return;
    shareRef.current = null;
    current.share.stop();
    sendNow(encodeFrame(KIND_SCREEN_STOP, directOf(current.conv), EMPTY));
    updateScreen(current.conv, "self", null);
  }

  function teardownForSwitch() {
    const current = callRef.current;
    if (current) {
      const kind = current.group
        ? KIND_VOICE_LEAVE
        : current.phase === "outgoing"
          ? KIND_CALL_CANCEL
          : current.phase === "active"
            ? KIND_VOICE_LEAVE
            : KIND_CALL_DECLINE;
      endCall(kind);
    }
    if (shareRef.current) stopShare();
  }

  async function startDirectCall(peerId: string, convKey: string) {
    if (!activeNetwork || callRef.current) return;
    if (!supportsMic) {
      notify(t("message.microphone_error"));
      return;
    }
    const peer = snapshot.peers.find((p) => p.peer_id === peerId);
    if (peer && !peer.online) {
      notify(t("message.peer_offline"));
      return;
    }
    const engine = new VoiceEngine((kind, payload) => {
      sendNow(encodeFrame(kind, peerId, payload));
    });
    try {
      await engine.start();
    } catch {
      engine.stop();
      notify(t("message.microphone_error"));
      return;
    }
    if (callRef.current) {
      engine.stop();
      return;
    }
    voiceEngineRef.current = engine;
    setCallState({ conv: convKey, peer: peerId, group: false, phase: "outgoing", muted: false, since: 0 });
    sendNow(encodeFrame(KIND_CALL_INVITE, peerId, EMPTY));
    clearRingTimer();
    ringTimerRef.current = window.setTimeout(() => {
      const current = callRef.current;
      if (current && current.phase === "outgoing" && current.peer === peerId) {
        endCall(KIND_CALL_CANCEL, t("message.call_no_answer"));
      }
    }, 30_000);
  }

  async function joinGroupVoice(convKey: string) {
    if (!activeNetwork || callRef.current) return;
    if (!supportsMic) {
      notify(t("message.microphone_error"));
      return;
    }
    const engine = new VoiceEngine((kind, payload) => {
      sendNow(encodeFrame(kind, "", payload));
    });
    try {
      await engine.start();
    } catch {
      engine.stop();
      notify(t("message.microphone_error"));
      return;
    }
    if (callRef.current) {
      engine.stop();
      return;
    }
    voiceEngineRef.current = engine;
    setCallState({ conv: convKey, peer: "", group: true, phase: "active", muted: false, since: timestamp() });
    sendNow(encodeFrame(KIND_VOICE_JOIN, "", EMPTY));
  }

  async function acceptCall() {
    const current = callRef.current;
    if (!current || current.phase !== "incoming") return;
    clearRingTimer();
    if (!supportsMic) {
      endCall(KIND_CALL_DECLINE, t("message.microphone_error"));
      return;
    }
    const peer = current.peer;
    const engine = new VoiceEngine((kind, payload) => {
      sendNow(encodeFrame(kind, peer, payload));
    });
    try {
      await engine.start();
    } catch {
      engine.stop();
      endCall(KIND_CALL_DECLINE, t("message.microphone_error"));
      return;
    }
    const now = callRef.current;
    if (!now || now.phase !== "incoming" || now.peer !== peer) {
      engine.stop();
      return;
    }
    voiceEngineRef.current = engine;
    setCallState({ ...now, phase: "active", since: timestamp() });
    sendNow(encodeFrame(KIND_CALL_ACCEPT, peer, EMPTY));
    if (activeKeyRef.current !== now.conv) {
      setConversationKey(now.conv);
      setPane("chat");
    }
  }

  function declineCall() {
    const current = callRef.current;
    if (!current || current.phase !== "incoming") return;
    endCall(KIND_CALL_DECLINE);
  }

  function toggleCall() {
    const current = callRef.current;
    if (current) {
      if (current.conv === activeKey) hangUp();
      return;
    }
    if (!activeNetwork) return;
    if (isGroup) void joinGroupVoice(activeKey);
    else if (directPeerId) void startDirectCall(directPeerId, activeKey);
  }

  function toggleMute() {
    const current = callRef.current;
    const engine = voiceEngineRef.current;
    if (!current || !engine) return;
    const next = { ...current, muted: !current.muted };
    engine.setMuted(next.muted);
    setCallState(next);
  }

  async function toggleShare() {
    if (!activeNetwork) return;
    const key = activeKey;
    if (shareRef.current) {
      stopShare();
      return;
    }
    if (!supportsDisplay) {
      notify(t("message.screen_share_error"));
      return;
    }
    let share: ScreenShare | null = null;
    const preview = (bytes: Uint8Array) => {
      if (!share || shareRef.current?.share !== share) return;
      const blob = new Blob([new Uint8Array(bytes)], { type: "image/jpeg" });
      const url = URL.createObjectURL(blob);
      const id = screenId(key, "self");
      const existing = screensRef.current[key]?.self;
      if (existing?.url) {
        const older = staleUrlsRef.current.get(id);
        if (older) URL.revokeObjectURL(older);
        staleUrlsRef.current.set(id, existing.url);
      }
      updateScreen(key, "self", { from: "self", self: true, url });
    };
    share = new ScreenShare(
      (kind, payload) => sendNow(encodeFrame(kind, directOf(key), payload)),
      () => {
        if (share && shareRef.current?.share === share) {
          const conv = shareRef.current.conv;
          shareRef.current = null;
          sendNow(encodeFrame(KIND_SCREEN_STOP, directOf(conv), EMPTY));
          updateScreen(conv, "self", null);
        }
      },
      preview,
    );
    try {
      await share.start();
    } catch {
      share.stop();
      notify(t("message.screen_share_error"));
      return;
    }
    if (activeKeyRef.current !== key) {
      share.stop();
      sendNow(encodeFrame(KIND_SCREEN_STOP, directOf(key), EMPTY));
      return;
    }
    shareRef.current = { share, conv: key };
    updateScreen(key, "self", { from: "self", self: true, stream: share.media ?? undefined });
  }

  function toggleFullscreen() {
    const el = stageRef.current;
    if (!el) return;
    if (document.fullscreenElement) void document.exitFullscreen();
    else void el.requestFullscreen().catch(() => {});
  }

  function selectConversation(key: string) {
    if (key !== activeKey) {
      const previous = activeKey;
      setConversationKey(key);
      setDraft("");
      lastTypingSent.current = 0;
      setStageFocus("self");
      setDivider((prev) => {
        if (!(previous in prev)) return prev;
        const next = { ...prev };
        delete next[previous];
        return next;
      });
    }
    setPane("chat");
    setUnread((prev) => {
      if (!(key in prev)) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
  }

  function selectNetwork(name: string) {
    if (name === activeNetwork) return;
    outboxRef.current = [];
    setNetwork(name);
    setConversationKey(groupKey(name));
    setDraft("");
    setPane("chat");
  }

  function sendText() {
    if (!activeNetwork || !activeKey) return;
    const text = draft.trim();
    if (!text) return;
    const bytes = encoder.encode(text);
    if (bytes.length > MAX_BYTES) {
      notify(t("message.too_long"));
      return;
    }
    const id = randomId();
    const payload = new Uint8Array(16 + bytes.length);
    payload.set(encoder.encode(id), 0);
    payload.set(bytes, 16);
    nearBottomRef.current = true;
    appendMessage(activeKey, { id, from: "self", text, at: timestamp(), status: "pending" });
    pendingRef.current.set(id, { key: activeKey, to: directOf(activeKey) });
    // The node keeps retransmitting for a while, so give it more time than a
    // single link handshake before showing a failure.
    ackTimers.current.set(
      id,
      window.setTimeout(() => {
        ackTimers.current.delete(id);
        markStatus(id, "failed");
      }, 65_000),
    );
    sendOrQueue(encodeFrame(KIND_TEXT, directOf(activeKey), payload));
    setDraft("");
  }

  function resend(id: string) {
    if (!activeNetwork || !activeKey) return;
    const message = (messages[activeKey] ?? []).find((m) => m.id === id);
    if (!message || message.status === "sent") return;
    const bytes = encoder.encode(message.text);
    if (bytes.length > MAX_BYTES) {
      notify(t("message.too_long"));
      return;
    }
    const payload = new Uint8Array(16 + bytes.length);
    payload.set(encoder.encode(message.id).slice(0, 16), 0);
    payload.set(bytes, 16);
    markStatus(id, "pending", true);
    pendingRef.current.set(id, { key: activeKey, to: directOf(activeKey) });
    ackTimers.current.set(
      id,
      window.setTimeout(() => {
        ackTimers.current.delete(id);
        markStatus(id, "failed");
      }, 65_000),
    );
    sendOrQueue(encodeFrame(KIND_TEXT, directOf(activeKey), payload));
  }

  function notifyTyping() {
    if (!activeKey) return;
    const now = timestamp();
    if (now - lastTypingSent.current < 1500) return;
    lastTypingSent.current = now;
    sendNow(encodeFrame(KIND_TYPING, directOf(activeKey), EMPTY));
  }

  function onComposerKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key !== "Enter" || event.shiftKey) return;
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    event.preventDefault();
    sendText();
  }

  function applyPresence(peers: string[]) {
    const live = new Set(peers);
    setVoicePeers((prev) => {
      let changed = false;
      const next: Record<string, Record<string, true>> = {};
      for (const [key, map] of Object.entries(prev)) {
        const kept: Record<string, true> = {};
        for (const id of Object.keys(map)) {
          if (live.has(id)) kept[id] = true;
          else changed = true;
        }
        if (Object.keys(kept).length) next[key] = kept;
      }
      return changed ? next : prev;
    });
    const current = screensRef.current;
    let removed = false;
    const nextScreens: Screens = {};
    for (const [conv, map] of Object.entries(current)) {
      const kept: Record<string, ScreenState> = {};
      for (const [from, screen] of Object.entries(map)) {
        if (screen.self || live.has(screen.from)) {
          kept[from] = screen;
        } else {
          if (screen.url) URL.revokeObjectURL(screen.url);
          revokeStale(screenId(conv, from));
          removed = true;
        }
      }
      if (Object.keys(kept).length) nextScreens[conv] = kept;
    }
    if (removed) commitScreens(nextScreens);
  }

  // Effect events always see the latest render's state.
  const handleFrame = useEffectEvent((data: string | ArrayBuffer) => {
    if (typeof data === "string") {
      let payload: { type?: string; peers?: unknown; id?: unknown; messages?: unknown };
      try {
        payload = JSON.parse(data) as typeof payload;
      } catch {
        return;
      }
      if (payload.type === "presence" && Array.isArray(payload.peers)) {
        applyPresence(payload.peers.filter((p): p is string => typeof p === "string"));
      } else if (payload.type === "history" && Array.isArray(payload.messages) && activeNetwork) {
        const network = activeNetwork;
        const items = payload.messages.filter(
          (item): item is { id: string; from: string; to: string; text: string; ts: number } =>
            typeof item === "object" &&
            item !== null &&
            typeof (item as { id?: unknown }).id === "string" &&
            typeof (item as { from?: unknown }).from === "string" &&
            typeof (item as { to?: unknown }).to === "string" &&
            typeof (item as { text?: unknown }).text === "string" &&
            typeof (item as { ts?: unknown }).ts === "number",
        );
        if (!items.length) return;
        setMessages((prev) => {
          const next = { ...prev };
          for (const item of items) {
            const key = item.to
              ? directKey(network, item.from || item.to)
              : groupKey(network);
            const list = next[key] ?? [];
            if (list.some((m) => m.id === item.id)) continue;
            next[key] = [
              ...list,
              {
                id: item.id,
                from: item.from || "self",
                text: item.text,
                at: item.ts,
                status: "sent" as ChatStatus,
              },
            ]
              .sort((a, b) => a.at - b.at)
              .slice(-MAX_PER_CONV);
          }
          return next;
        });
      } else if (payload.type === "ack" && typeof payload.id === "string") {
        const delivered = Array.isArray(payload.peers)
          ? payload.peers.filter((p): p is string => typeof p === "string")
          : [];
        markStatus(payload.id, delivered.length ? "sent" : "failed");
      }
      return;
    }
    const frame = decodeFrame(data);
    if (!frame) return;
    if (!activeNetwork) return;
    const key = frame.scope === 0 ? groupKey(activeNetwork) : directKey(activeNetwork, frame.from);
    switch (frame.kind) {
      case KIND_TEXT: {
        if (frame.payload.length <= 16) return;
        const id = decoder.decode(frame.payload.subarray(0, 16));
        const text = decoder.decode(frame.payload.subarray(16));
        const mine = frame.from === selfId;
        appendMessage(key, { id, from: mine ? "self" : frame.from, text, at: timestamp(), status: "sent" });
        clearTyping(key, frame.from);
        if (!mine && (activeKey !== key || document.visibilityState === "hidden")) {
          setUnread((prev) => ({ ...prev, [key]: (prev[key] ?? 0) + 1 }));
          setDivider((prev) => (prev[key] ? prev : { ...prev, [key]: id }));
        } else if (!mine && activeKey === key && !nearBottomRef.current) {
          setUnseen((count) => count + 1);
        }
        break;
      }
      case KIND_TEXT_READ: {
        for (let offset = 0; offset + 16 <= frame.payload.length; offset += 16) {
          const id = decoder.decode(frame.payload.subarray(offset, offset + 16));
          markStatus(id, "read");
        }
        break;
      }
      case KIND_VOICE_JOIN: {
        if (frame.scope !== 0) break;
        addVoicePeer(key, frame.from);
        const current = callRef.current;
        if (frame.payload.length === 0 && current && current.group && current.conv === key) {
          sendNow(encodeFrame(KIND_VOICE_JOIN, "", new Uint8Array([1])));
        }
        break;
      }
      case KIND_VOICE_LEAVE: {
        if (frame.scope === 0) removeVoicePeer(key, frame.from);
        const current = callRef.current;
        if (current && !current.group && current.peer === frame.from) {
          const note = current.phase === "active" ? t("message.call_ended") : undefined;
          endCall(undefined, note);
        }
        break;
      }
      case KIND_CALL_INVITE: {
        if (frame.scope === 0) break;
        if (callRef.current) {
          sendNow(encodeFrame(KIND_CALL_DECLINE, frame.from, EMPTY));
          break;
        }
        const conv = directKey(activeNetwork, frame.from);
        setCallState({ conv, peer: frame.from, group: false, phase: "incoming", muted: false, since: 0 });
        clearRingTimer();
        const caller = frame.from;
        ringTimerRef.current = window.setTimeout(() => {
          const current = callRef.current;
          if (current && current.phase === "incoming" && current.peer === caller) endCall(KIND_CALL_DECLINE);
        }, 30_000);
        break;
      }
      case KIND_CALL_ACCEPT: {
        const current = callRef.current;
        if (current && current.phase === "outgoing" && current.peer === frame.from) {
          clearRingTimer();
          setCallState({ ...current, phase: "active", since: timestamp() });
        }
        break;
      }
      case KIND_CALL_DECLINE: {
        const current = callRef.current;
        if (current && current.phase === "outgoing" && current.peer === frame.from) {
          endCall(undefined, t("message.call_declined"));
        }
        break;
      }
      case KIND_CALL_CANCEL: {
        const current = callRef.current;
        if (current && current.phase === "incoming" && current.peer === frame.from) {
          endCall(undefined, t("message.call_cancelled"));
        }
        break;
      }
      case KIND_AUDIO: {
        const current = callRef.current;
        if (!current || current.phase !== "active" || current.conv !== key) break;
        if (!current.group && current.peer !== frame.from) break;
        voiceEngineRef.current?.play(frame.payload, frame.from);
        break;
      }
      case KIND_SCREEN_START: {
        if (!screensRef.current[key]?.[frame.from]) {
          updateScreen(key, frame.from, { from: frame.from, self: false });
        }
        break;
      }
      case KIND_SCREEN_FRAME: {
        if (frame.payload.length < 2) return;
        const bytes = new Uint8Array(frame.payload);
        const blob = new Blob([bytes], { type: "image/jpeg" });
        const url = URL.createObjectURL(blob);
        const existing = screensRef.current[key]?.[frame.from];
        const id = screenId(key, frame.from);
        if (existing?.url) {
          // Keep the previous frame alive until the next image has decoded,
          // otherwise revoking it immediately aborts the in-flight load.
          const older = staleUrlsRef.current.get(id);
          if (older) URL.revokeObjectURL(older);
          staleUrlsRef.current.set(id, existing.url);
        }
        updateScreen(key, frame.from, { from: frame.from, self: false, url });
        break;
      }
      case KIND_SCREEN_STOP: {
        updateScreen(key, frame.from, null);
        break;
      }
      case KIND_TYPING:
        markTyping(key, frame.from);
        break;
      default:
        break;
    }
  });

  const handleOpen = useEffectEvent(() => {
    const current = callRef.current;
    if (current && current.group) sendNow(encodeFrame(KIND_VOICE_JOIN, "", EMPTY));
    if (shareRef.current) {
      const { conv } = shareRef.current;
      sendNow(encodeFrame(KIND_SCREEN_START, directOf(conv), EMPTY));
    }
  });

  const sendRead = useEffectEvent((key: string) => {
    if (!activeNetwork || document.visibilityState !== "visible") return;
    const entries = messages[key] ?? [];
    const batch = entries.filter((m) => m.from !== "self" && !readAckedRef.current.has(m.id)).slice(0, 64);
    if (!batch.length) return;
    const payload = new Uint8Array(batch.length * 16);
    batch.forEach((message, index) => {
      payload.set(encoder.encode(message.id).slice(0, 16), index * 16);
      readAckedRef.current.add(message.id);
    });
    sendOrQueue(encodeFrame(KIND_TEXT_READ, key.startsWith("g:") ? "" : directOf(key), payload));
  });

  const resetRemote = useEffectEvent(() => {
    setVoicePeers({});
    setTyping({});
    for (const timer of typingTimers.current.values()) window.clearTimeout(timer);
    typingTimers.current.clear();
    let changed = false;
    const next: Screens = {};
    for (const [conv, map] of Object.entries(screensRef.current)) {
      const kept: Record<string, ScreenState> = {};
      for (const [from, screen] of Object.entries(map)) {
        if (screen.self) {
          kept[from] = screen;
        } else {
          if (screen.url) URL.revokeObjectURL(screen.url);
          revokeStale(screenId(conv, from));
          changed = true;
        }
      }
      if (Object.keys(kept).length) next[conv] = kept;
    }
    if (changed) commitScreens(next);
  });

  const teardownEffect = useEffectEvent(() => teardownForSwitch());

  // Network -> single WebSocket stream with exponential backoff.
  useEffect(() => {
    if (!activeNetwork) return;
    let stopped = false;
    let retry = 0;
    let timer: number | undefined;
    let socket: WebSocket | null = null;
    const connect = () => {
      if (stopped) return;
      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const url = `${protocol}//${window.location.host}/api/v1/message/stream?${new URLSearchParams({ network: activeNetwork }).toString()}`;
      socket = new WebSocket(url);
      socket.binaryType = "arraybuffer";
      wsRef.current = socket;
      socket.onopen = () => {
        if (stopped) return;
        retry = 0;
        const queued = outboxRef.current;
        outboxRef.current = [];
        for (const frame of queued) {
          try {
            socket?.send(frame);
          } catch {
            break;
          }
        }
        handleOpen();
      };
      socket.onmessage = (event) => {
        if (stopped) return;
        handleFrame(event.data as string | ArrayBuffer);
      };
      socket.onclose = () => {
        if (wsRef.current === socket) wsRef.current = null;
        if (stopped) return;
        resetRemote();
        const delay = Math.min(5000, 400 * 2 ** retry);
        retry += 1;
        timer = window.setTimeout(connect, delay);
      };
      socket.onerror = () => {
        try {
          socket?.close();
        } catch {
          // ignore
        }
      };
    };
    connect();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      outboxRef.current = [];
      teardownEffect();
      resetRemote();
      if (socket) {
        if (wsRef.current === socket) wsRef.current = null;
        try {
          socket.close();
        } catch {
          // ignore
        }
      }
    };
  }, [activeNetwork]);

  // Persist history locally.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      try {
        const trimmed: Record<string, ChatMessage[]> = {};
        for (const [key, entries] of Object.entries(messages)) trimmed[key] = entries.slice(-MAX_PER_CONV);
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify(trimmed));
      } catch {
        // Storage full or unavailable: keep the history in memory only.
      }
    }, 300);
    return () => window.clearTimeout(timer);
  }, [messages]);

  // Voice call timer.
  useEffect(() => {
    if (!call || call.phase !== "active") return;
    const update = () => setVoiceSeconds(Math.max(0, Math.floor((timestamp() - call.since) / 1000)));
    update();
    const timer = window.setInterval(update, 1000);
    return () => window.clearInterval(timer);
  }, [call]);

  // Fullscreen tracking for the screen stage.
  useEffect(() => {
    const onChange = () => {
      const el = stageRef.current;
      const active = document.fullscreenElement;
      setFullscreen(Boolean(active && el && (active === el || el.contains(active))));
    };
    document.addEventListener("fullscreenchange", onChange);
    return () => document.removeEventListener("fullscreenchange", onChange);
  }, []);

  // Local screen-share preview.
  useEffect(() => {
    const video = previewRef.current;
    if (!video) return;
    if (activeScreen?.self && activeScreen.stream) {
      if (video.srcObject !== activeScreen.stream) video.srcObject = activeScreen.stream;
      void video.play().catch(() => {});
    } else {
      video.srcObject = null;
    }
  }, [activeScreen]);

  // Composer auto-grow.
  useEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(160, el.scrollHeight)}px`;
  }, [draft]);

  // Keep the message list pinned to the newest message.
  useEffect(() => {
    const el = listRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
    nearBottomRef.current = true;
  }, [activeKey]);
  useEffect(() => {
    const el = listRef.current;
    if (!el) return;
    if (nearBottomRef.current) el.scrollTop = el.scrollHeight;
  }, [listLength]);

  // Send read receipts for peer messages that became visible.
  useEffect(() => {
    sendRead(activeKey);
  }, [activeKey, listLength]);

  // Clear unread when the page becomes visible again.
  useEffect(() => {
    const onVisible = () => {
      if (document.visibilityState !== "visible") return;
      setUnread((prev) => {
        if (!(activeKey in prev)) return prev;
        const next = { ...prev };
        delete next[activeKey];
        return next;
      });
      sendRead(activeKey);
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => document.removeEventListener("visibilitychange", onVisible);
  }, [activeKey]);

  // Measure the real scroll shell so the composer stays inside the viewport.
  useEffect(() => {
    const el = pageRef.current;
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
      window.clearTimeout(timer);
      window.removeEventListener("resize", fit);
      cancelAnimationFrame(frame);
    };
  }, []);

  // Revoke any outstanding object URLs on unmount.
  useEffect(
    () => () => {
      voiceEngineRef.current?.stop();
      shareRef.current?.share.stop();
      clearRingTimer();
      for (const map of Object.values(screensRef.current)) {
        for (const screen of Object.values(map)) if (screen.url) URL.revokeObjectURL(screen.url);
      }
      for (const url of staleUrlsRef.current.values()) URL.revokeObjectURL(url);
      staleUrlsRef.current.clear();
      for (const timer of typingTimers.current.values()) window.clearTimeout(timer);
      typingTimers.current.clear();
      for (const timer of ackTimers.current.values()) window.clearTimeout(timer);
      ackTimers.current.clear();
      window.clearTimeout(noticeTimer.current);
    },
    [],
  );

  function avatar(name: string, seed: string, small = false) {
    const { initials, hue } = nodeAvatar(name, seed);
    const image = seed === selfSeed ? nodeAvatarImage(snapshot.identity?.avatar) : null;
    const emoji = seed === selfSeed ? nodeAvatarEmoji(snapshot.identity?.avatar) : null;
    return (
      <span
        className={`mp-avatar has-initials${small ? " is-small" : ""}`}
        style={{ "--avatar-hue": hue } as CSSProperties}
        aria-hidden="true"
      >
        {image ? <img src={image} alt="" /> : emoji ?? initials}
      </span>
    );
  }

  function statusIcon(status: ChatStatus) {
    if (status === "pending") {
      return <Clock3 size={12} className="mp-status is-pending" aria-label={t("message.sending")} />;
    }
    if (status === "failed") {
      return <TriangleAlert size={12} className="mp-status is-failed" aria-label={t("message.failed")} />;
    }
    if (status === "read") {
      return <CheckCheck size={14} className="mp-status is-read" aria-label={t("message.read")} />;
    }
    return <Check size={13} className="mp-status is-sent" aria-label={t("message.sent")} />;
  }

  function copyText(text: string) {
    void navigator.clipboard
      ?.writeText(text)
      .then(() => notify(t("message.copied")))
      .catch(() => {});
  }

  function renderText(text: string): ReactNode {
    const parts = text.split(/(https?:\/\/[^\s<>]+)/g);
    if (parts.length === 1) return text;
    return parts.map((part, index) =>
      /^https?:\/\//.test(part) ? (
        <a
          key={index}
          className="mp-link"
          href={part}
          target="_blank"
          rel="noopener noreferrer"
          onClick={(event) => event.stopPropagation()}
        >
          {part}
        </a>
      ) : (
        part
      ),
    );
  }

  function previewOf(key: string): { text: string; at: number } | null {
    const entries = messages[key];
    const last = entries?.[entries.length - 1];
    if (!last) return null;
    const prefix = last.from !== "self" && key.startsWith("g:") ? `${nameFor(last.from)}: ` : "";
    return { text: `${prefix}${last.text}`, at: last.at };
  }

  const messageItems: ReactNode[] = [];
  {
    let prevDay = "";
    let prevFrom = "";
    let prevAt = 0;
    list.forEach((message, index) => {
      const day = dayKey(message.at);
      if (day !== prevDay) {
        messageItems.push(
          <div key={`day-${day}`} className="mp-day">
            <span>{dayLabel(message.at, locale, t)}</span>
          </div>,
        );
        prevDay = day;
        prevFrom = "";
        prevAt = 0;
      }
      if (divider[activeKey] === message.id) {
        messageItems.push(
          <div key={`unread-${message.id}`} className="mp-unread-divider">
            <span>{t("message.new_messages")}</span>
          </div>,
        );
      }
      const next = list[index + 1];
      const grouped = message.from === prevFrom && message.at - prevAt < 5 * 60_000;
      const lastInGroup =
        !next || next.from !== message.from || next.at - message.at >= 5 * 60_000 || dayKey(next.at) !== day;
      const mine = message.from === "self";
      const author = mine ? selfName : nameFor(message.from);
      messageItems.push(
        <div
          key={`${message.id}-${index}`}
          className={`mp-msg${mine ? " is-self" : " is-peer"}${grouped ? " is-grouped" : ""}`}
        >
          {!mine && (
            <span className="mp-msg-avatar">{lastInGroup ? avatar(author, message.from) : null}</span>
          )}
          <div className="mp-msg-body">
            {!mine && isGroup && !grouped && <span className="mp-msg-author">{author}</span>}
            <div className="mp-bubble">
              <button
                type="button"
                className="mp-bubble-copy"
                onClick={() => copyText(message.text)}
                title={t("message.copied")}
                aria-label={t("message.copied")}
              >
                <Copy size={12} />
              </button>
              <span className="mp-bubble-text">{renderText(message.text)}</span>
              <span className="mp-bubble-meta">
                {lastInGroup && <time className="mp-bubble-time">{timeLabel(message.at, locale)}</time>}
                {mine && lastInGroup && (
                  <span
                    role={message.status === "failed" ? "button" : undefined}
                    tabIndex={message.status === "failed" ? 0 : undefined}
                    onClick={message.status === "failed" ? () => resend(message.id) : undefined}
                    onKeyDown={
                      message.status === "failed"
                        ? (event) => {
                            if (event.key === "Enter" || event.key === " ") resend(message.id);
                          }
                        : undefined
                    }
                  >
                    {statusIcon(message.status)}
                  </span>
                )}
              </span>
            </div>
          </div>
        </div>,
      );
      prevFrom = message.from;
      prevAt = message.at;
    });
  }

  const draftBytes = encoder.encode(draft).length;
  const canSend = draft.trim().length > 0 && draftBytes <= MAX_BYTES && Boolean(activeKey);

  const groupEntries = messages[groupKey(activeNetwork)] ?? [];
  const groupPreview = groupEntries.length ? previewOf(groupKey(activeNetwork)) : null;

  return (
    <div ref={pageRef} className={`mp-page pane-${pane}`}>
      <div className="mp-shell">
        <aside className="mp-sidebar">
          <div className="mp-sidebar-head">
            <label className="mp-network-field">
              <span>{t("message.network")}</span>
              <Select
                className="mp-network"
                value={activeNetwork}
                onChange={(event) => selectNetwork(event.target.value)}
                aria-label={t("message.network")}
              >
                {onlineNetworks.length === 0 && <option value="">{t("message.no_network")}</option>}
                {onlineNetworks.map((item) => (
                  <option key={item.name} value={item.name}>
                    {item.name}
                  </option>
                ))}
              </Select>
            </label>
          </div>
          <div className="mp-rows" role="list">
            {activeNetwork && (
              <button
                type="button"
                className={`mp-row${groupKey(activeNetwork) === activeKey ? " is-active" : ""}`}
                onClick={() => selectConversation(groupKey(activeNetwork))}
              >
                <span className="mp-avatar has-initials is-group" aria-hidden="true">
                  <Users size={16} />
                </span>
                <span className="mp-row-main">
                  <span className="mp-row-top">
                    <span className="mp-row-name">{t("message.group_room")}</span>
                    {groupPreview && <time className="mp-row-time">{timeLabel(groupPreview.at, locale)}</time>}
                  </span>
                  <span className="mp-row-bottom">
                    <span className="mp-row-preview">
                      {groupPreview
                        ? groupPreview.text
                        : tr("message.members_count", { count: onlineMembers })}
                    </span>
                    {(unread[groupKey(activeNetwork)] ?? 0) > 0 && (
                      <span className="mp-badge">
                        {(unread[groupKey(activeNetwork)] ?? 0) > 99 ? "99+" : unread[groupKey(activeNetwork)]}
                      </span>
                    )}
                  </span>
                </span>
              </button>
            )}
            {activeNetwork &&
              roster.map((peer) => {
                const key = directKey(activeNetwork, peer.peer_id);
                const preview = previewOf(key);
                const count = unread[key] ?? 0;
                return (
                  <button
                    key={key}
                    type="button"
                    className={`mp-row${key === activeKey ? " is-active" : ""}`}
                    onClick={() => selectConversation(key)}
                  >
                    {avatar(peerName(peer), peer.peer_id)}
                    <span className="mp-row-main">
                      <span className="mp-row-top">
                        <span className="mp-row-name">{peerName(peer)}</span>
                        {preview && <time className="mp-row-time">{timeLabel(preview.at, locale)}</time>}
                      </span>
                      <span className="mp-row-bottom">
                        <span className="mp-row-preview">
                          {preview
                            ? preview.text
                            : peer.online
                              ? t("message.peer_online")
                              : t("message.peer_offline")}
                        </span>
                        {count > 0 && <span className="mp-badge">{count > 99 ? "99+" : count}</span>}
                      </span>
                    </span>
                  </button>
                );
              })}
            {!activeNetwork && <div className="mp-sidebar-empty">{t("message.no_network")}</div>}
          </div>
        </aside>

        <section className="mp-chat">
          {activeNetwork && (
            <>
              <header className="mp-chat-head">
                <button
                  type="button"
                  className="mp-icon-btn mp-back"
                  onClick={() => setPane("list")}
                  title={t("message.back")}
                  aria-label={t("message.back")}
                >
                  <ArrowLeft size={18} />
                </button>
                {isGroup ? (
                  <span className="mp-avatar has-initials is-group" aria-hidden="true">
                    <Users size={18} />
                  </span>
                ) : (
                  avatar(conversationTitle, directPeerId || activeKey)
                )}
                <div className="mp-chat-title">
                  <h3 className="mp-chat-name">{conversationTitle}</h3>
                  <p className={`mp-chat-sub${typingPeers.length ? " is-typing" : ""}`}>
                    {typingPeers.length ? (
                      isGroup && typingPeers.length === 1
                        ? tr("message.typing_named", { name: nameFor(typingPeers[0]) })
                        : t("message.typing")
                    ) : isGroup ? (
                      tr("message.members_count", { count: onlineMembers })
                    ) : (
                      <>
                        <span className={`mp-dot${directPeer?.online ? " is-online" : ""}`} />
                        {directPeer?.online ? t("message.peer_online") : t("message.peer_offline")}
                      </>
                    )}
                  </p>
                </div>
                <div className="mp-chat-actions">
                  <button
                    type="button"
                    className={`mp-icon-btn${inCallHere ? " is-on" : ""}`}
                    onClick={toggleCall}
                    disabled={callElsewhere || (!supportsMic && !inCallHere)}
                    aria-pressed={inCallHere}
                    title={
                      inCallHere
                        ? t("message.call_hangup")
                        : isGroup
                          ? t("message.voice_group_start")
                          : t("message.voice_call")
                    }
                    aria-label={
                      inCallHere
                        ? t("message.call_hangup")
                        : isGroup
                          ? t("message.voice_group_start")
                          : t("message.voice_call")
                    }
                  >
                    {inCallHere ? <PhoneOff size={17} /> : <Phone size={17} />}
                  </button>
                  <button
                    type="button"
                    className={`mp-icon-btn${selfSharing ? " is-on" : ""}`}
                    onClick={() => void toggleShare()}
                    disabled={!supportsDisplay && !selfSharing}
                    aria-pressed={selfSharing}
                    title={selfSharing ? t("message.stop_share") : t("message.share_screen")}
                    aria-label={selfSharing ? t("message.stop_share") : t("message.share_screen")}
                  >
                    {selfSharing ? <MonitorX size={17} /> : <MonitorUp size={17} />}
                  </button>
                </div>
              </header>

              {callElsewhere && call && (
                <div className="mp-voice is-other">
                  <span className="mp-voice-label">
                    <Phone size={14} />
                    {call.phase === "incoming"
                      ? tr("message.call_incoming", { name: nameFor(call.peer) })
                      : call.phase === "outgoing"
                        ? tr("message.call_calling", { name: nameFor(call.peer) })
                        : `${t("message.call_in_progress")} · ${call.group ? t("message.group_room") : nameFor(call.peer)}`}
                  </span>
                  <span className="mp-voice-actions">
                    {call.phase === "incoming" ? (
                      <>
                        <button type="button" className="mp-btn is-primary" onClick={() => void acceptCall()}>
                          {t("message.call_accept")}
                        </button>
                        <button type="button" className="mp-btn is-danger" onClick={declineCall}>
                          {t("message.call_decline")}
                        </button>
                      </>
                    ) : call.phase === "outgoing" ? (
                      <button type="button" className="mp-btn is-danger" onClick={hangUp}>
                        {t("message.call_cancel")}
                      </button>
                    ) : (
                      <button type="button" className="mp-icon-btn is-danger" onClick={hangUp} title={t("message.call_hangup")} aria-label={t("message.call_hangup")}>
                        <PhoneOff size={16} />
                      </button>
                    )}
                  </span>
                </div>
              )}

              {activeScreen && (
                <div ref={stageRef} className={`mp-stage${fullscreen ? " is-fullscreen" : ""}`}>
                  <div className="mp-stage-bar">
                    <span className="mp-stage-title">
                      <MonitorUp size={14} />
                      {activeScreen.self ? t("message.sharing") : `${nameFor(activeScreen.from)} · ${t("message.sharing")}`}
                    </span>
                    <span className="mp-stage-actions">
                      {screenList.length > 1 &&
                        screenList.map((screen) => (
                          <button
                            key={screen.from}
                            type="button"
                            className={`mp-stage-btn${activeScreen.from === screen.from ? " is-on" : ""}`}
                            onClick={() => setStageFocus(screen.from)}
                            title={screen.self ? t("message.call_self") : nameFor(screen.from)}
                          >
                            {screen.self ? t("message.call_self") : nameFor(screen.from)}
                          </button>
                        ))}
                      {activeScreen.self && (
                        <button type="button" className="mp-stage-btn is-danger" onClick={stopShare}>
                          {t("message.stop_share")}
                        </button>
                      )}
                      <button
                        type="button"
                        className="mp-stage-btn"
                        onClick={toggleFullscreen}
                        title={fullscreen ? t("message.exit_fullscreen") : t("message.fullscreen")}
                        aria-label={fullscreen ? t("message.exit_fullscreen") : t("message.fullscreen")}
                      >
                        {fullscreen ? <Minimize2 size={15} /> : <Maximize2 size={15} />}
                      </button>
                    </span>
                  </div>
                  <div className="mp-stage-body">
                    {activeScreen.self && activeScreen.stream ? (
                      <video ref={previewRef} className="mp-stage-media" autoPlay muted playsInline />
                    ) : activeScreen.url ? (
                      <img
                        className="mp-stage-media"
                        src={activeScreen.url}
                        alt=""
                        draggable={false}
                        onLoad={() => {
                          const id = screenId(activeKey, activeScreen.from);
                          if (staleUrlsRef.current.get(id) === activeScreen.url) return;
                          revokeStale(id);
                        }}
                      />
                    ) : (
                      <div className="mp-stage-wait">{t("message.connecting")}</div>
                    )}
                  </div>
                </div>
              )}

              <div
                ref={listRef}
                className="mp-messages"
                role="log"
                aria-live="polite"
                onScroll={() => {
                  const el = listRef.current;
                  if (!el) return;
                  const bottom = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
                  nearBottomRef.current = bottom;
                  setAtBottom(bottom);
                  if (bottom) setUnseen(0);
                }}
              >
                {messageItems.length === 0 ? (
                  <div className="mp-empty">
                    <MessagesSquare size={26} />
                    <span>{t("message.no_messages")}</span>
                  </div>
                ) : (
                  messageItems
                )}
                {!atBottom && (
                  <button
                    type="button"
                    className="mp-jump"
                    onClick={() => {
                      const el = listRef.current;
                      if (el) el.scrollTop = el.scrollHeight;
                      nearBottomRef.current = true;
                      setAtBottom(true);
                      setUnseen(0);
                    }}
                    title={t("message.jump_to_bottom")}
                    aria-label={t("message.jump_to_bottom")}
                  >
                    <ChevronDown size={16} />
                    {unseen > 0 && <span className="mp-jump-count">{unseen > 99 ? "99+" : unseen}</span>}
                  </button>
                )}
              </div>

              {inCallHere && call && (
                <div className="mp-voice">
                  <span className="mp-voice-label">
                    <Phone size={14} />
                    {call.phase === "incoming"
                      ? tr("message.call_incoming", { name: nameFor(call.peer) })
                      : call.phase === "outgoing"
                        ? tr("message.call_calling", { name: nameFor(call.peer) })
                        : call.group
                          ? t("message.voice_joined")
                          : t("message.voice_call")}
                  </span>
                  {call.phase === "active" && <span className="mp-voice-timer">{durationLabel(voiceSeconds)}</span>}
                  <span className="mp-voice-people">
                    {call.phase === "active" && call.group && avatar(selfName, selfSeed, true)}
                    {call.phase === "active" &&
                      !call.group &&
                      avatar(nameFor(call.peer), call.peer, true)}
                    {call.phase === "active" &&
                      call.group &&
                      voicePeersHere.map((id) => (
                        <span key={id} title={nameFor(id)}>
                          {avatar(nameFor(id), id, true)}
                        </span>
                      ))}
                  </span>
                  <span className="mp-voice-actions">
                    {call.phase === "incoming" ? (
                      <>
                        <button type="button" className="mp-btn is-primary" onClick={() => void acceptCall()}>
                          {t("message.call_accept")}
                        </button>
                        <button type="button" className="mp-btn is-danger" onClick={declineCall}>
                          {t("message.call_decline")}
                        </button>
                      </>
                    ) : call.phase === "outgoing" ? (
                      <button type="button" className="mp-btn is-danger" onClick={hangUp}>
                        {t("message.call_cancel")}
                      </button>
                    ) : (
                      <>
                        <button
                          type="button"
                          className={`mp-icon-btn${call.muted ? " is-danger" : ""}`}
                          onClick={toggleMute}
                          aria-pressed={call.muted}
                          title={call.muted ? t("message.voice_unmute") : t("message.voice_mute")}
                          aria-label={call.muted ? t("message.voice_unmute") : t("message.voice_mute")}
                        >
                          {call.muted ? <MicOff size={16} /> : <Mic size={16} />}
                        </button>
                        <button
                          type="button"
                          className="mp-icon-btn is-danger"
                          onClick={hangUp}
                          title={t("message.call_hangup")}
                          aria-label={t("message.call_hangup")}
                        >
                          <PhoneOff size={16} />
                        </button>
                      </>
                    )}
                  </span>
                </div>
              )}

              {!inCallHere && voicePeersHere.length > 0 && (
                <div className="mp-voice">
                  <span className="mp-voice-label">
                    <Phone size={14} />
                    {tr("message.voice_peers", { count: voicePeersHere.length })}
                  </span>
                  <span className="mp-voice-people">
                    {voicePeersHere.map((id) => (
                      <span key={id} title={nameFor(id)}>
                        {avatar(nameFor(id), id, true)}
                      </span>
                    ))}
                  </span>
                  <span className="mp-voice-actions">
                    <button
                      type="button"
                      className="mp-btn is-primary"
                      onClick={() => void joinGroupVoice(activeKey)}
                      disabled={!supportsMic || callElsewhere}
                    >
                      {t("message.voice_join")}
                    </button>
                  </span>
                </div>
              )}

              {notice && (
                <div className="mp-notice" role="alert">
                  {notice}
                </div>
              )}

              <footer className="mp-composer">
                <textarea
                  ref={inputRef}
                  className="mp-input"
                  value={draft}
                  rows={1}
                  placeholder={t("message.composer_placeholder")}
                  aria-label={t("message.composer_placeholder")}
                  onChange={(event) => {
                    const value = event.target.value;
                    setDraft(value);
                    if (value) notifyTyping();
                  }}
                  onKeyDown={onComposerKeyDown}
                />
                <button
                  type="button"
                  className="mp-send"
                  onClick={sendText}
                  disabled={!canSend}
                  title={t("message.send")}
                  aria-label={t("message.send")}
                >
                  <Send size={17} />
                </button>
              </footer>
            </>
          )}
          {!activeNetwork && (
            <div className="mp-empty">
              <MessagesSquare size={26} />
              <span>{t("message.no_network")}</span>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
