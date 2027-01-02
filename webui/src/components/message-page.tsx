import {
  useEffect,
  useEffectEvent,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { writeClipboardText } from "../clipboard";
import {
  ArrowLeft,
  Ban,
  Camera,
  CameraOff,
  Check,
  CheckCheck,
  ChevronDown,
  Clock3,
  Copy as CopyIcon,
  Maximize2,
  MessagesSquare,
  Mic,
  MicOff,
  Minimize2,
  MonitorUp,
  MonitorX,
  Pencil,
  Phone,
  PhoneOff,
  Plus,
  Reply,
  RotateCcw,
  Send,
  ShieldAlert,
  Trash2,
  TriangleAlert,
  Users,
  Video,
  VideoOff,
  VolumeX,
  X,
} from "lucide-react";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import { t as translate, tr as translateParams } from "../i18n";
import { nodeAvatar, nodeAvatarEmoji, nodeAvatarImage } from "../node-avatar";
import {
  CameraEngine,
  FrameSink,
  KIND_AUDIO,
  KIND_SCREEN_FRAME,
  KIND_SCREEN_START,
  KIND_VIDEO_FRAME,
  KIND_VIDEO_START,
  KIND_VIDEO_STOP,
  ScreenShare,
  VoiceEngine,
  isDesktopShell,
} from "./message-media";
import {
  initMessageAlerts,
  playMessageChime,
  sendSystemNotification,
  startIncomingRing,
  startOutgoingRingback,
  stopRing,
  updateDocumentTitle,
} from "./message-alerts";
import "../message-page.css";

type Peer = NodeSnapshot["peers"][number];
type ChatStatus = "pending" | "sent" | "read" | "failed";
type ChatMessage = { id: string; from: string; text: string; at: number; status: ChatStatus; system?: boolean };
type QuoteRef = { id: string; from: string; text: string };
type IncomingGroupCall = { conv: string; from: string; video: boolean; network: string };
type CustomRoomMeta = {
  id: string;
  network: string;
  name: string;
  avatar: string;
  creator: string;
  isDefault?: boolean;
};
type MuteEntry = {
  untilMs: number | null; // null = permanent
  by: string;
};
type ChatControlEvent =
  | { type: "room_create"; roomId: string; name: string; avatar: string; creator: string }
  | { type: "room_update"; convKey: string; name: string; avatar: string; actor: string }
  | { type: "mute"; scope: "group" | "direct"; convKey: string; target: string; untilMs: number | null; muted: boolean; actor: string }
  | { type: "recall"; convKey: string; msgId: string; actor: string };
type MsgCtxMenu =
  | { kind: "message"; x: number; y: number; message: ChatMessage }
  | { kind: "room"; x: number; y: number; convKey: string }
  | { kind: "peer"; x: number; y: number; peer: Peer };

const QUOTE_PREFIX = "\u2063FKQ:";
const QUOTE_SEP = "\u2063";
const ROOM_PREFIX = "\u2063FKRM:";
const CTRL_PREFIX = "\u2063FKCTRL:";
const ROOMS_STORAGE_KEY = "fuckipv6:msg_rooms:v1";
const MUTES_STORAGE_KEY = "fuckipv6:msg_mutes:v1";

function customRoomKey(network: string, roomId: string): string {
  return `c:${network}:${roomId}`;
}

function customRoomIdOf(convKey: string): string | null {
  if (!convKey.startsWith("c:")) return null;
  const second = convKey.indexOf(":", 2);
  return second > 2 ? convKey.slice(second + 1) : null;
}

function loadStoredRooms(): Record<string, CustomRoomMeta> {
  try {
    const raw = localStorage.getItem(ROOMS_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, CustomRoomMeta>) : {};
  } catch {
    return {};
  }
}

function loadStoredMutes(): Record<string, MuteEntry> {
  try {
    const raw = localStorage.getItem(MUTES_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, MuteEntry>) : {};
  } catch {
    return {};
  }
}

function normNodeId(id: string): string {
  return id === "*" ? "*" : id.replace(/^node_/, "");
}

function muteKey(scope: "group" | "direct", convKey: string, target: string): string {
  return `${scope}|${convKey}|${normNodeId(target)}`;
}

function isMuteActive(entry: MuteEntry | undefined): boolean {
  if (!entry) return false;
  return entry.untilMs === null || entry.untilMs > Date.now();
}

function encodeRoomEnvelope(roomId: string | null, text: string): string {
  return roomId ? `${ROOM_PREFIX}${roomId}${QUOTE_SEP}${text}` : text;
}

function unwrapRoomEnvelope(raw: string): { roomId: string | null; rest: string } {
  if (!raw.startsWith(ROOM_PREFIX)) return { roomId: null, rest: raw };
  const sep = raw.indexOf(QUOTE_SEP, ROOM_PREFIX.length);
  if (sep < 0) return { roomId: null, rest: raw };
  return { roomId: raw.slice(ROOM_PREFIX.length, sep), rest: raw.slice(sep + 1) };
}

function parseControlEvent(raw: string): ChatControlEvent | null {
  const trimmed = raw.trim();
  const idx = trimmed.indexOf("FKCTRL:");
  if (idx < 0 || idx > 4) return null;
  const jsonStart = trimmed.indexOf("{", idx + 7);
  const jsonEnd = trimmed.lastIndexOf("}");
  if (jsonStart < 0 || jsonEnd <= jsonStart) return null;
  try {
    const parsed = JSON.parse(trimmed.slice(jsonStart, jsonEnd + 1)) as Partial<ChatControlEvent>;
    if (
      parsed.type === "room_create" ||
      parsed.type === "room_update" ||
      parsed.type === "mute" ||
      parsed.type === "recall"
    ) {
      return parsed as ChatControlEvent;
    }
    return null;
  } catch {
    return null;
  }
}

function encodeControlEvent(ev: ChatControlEvent): string {
  return `${CTRL_PREFIX}${JSON.stringify(ev)}${QUOTE_SEP}`;
}

function encodeQuotedText(body: string, quote: QuoteRef | null): string {
  if (!quote) return body;
  const snippet = quote.text.replace(/\s+/g, " ").trim().slice(0, 120);
  return `${QUOTE_PREFIX}${JSON.stringify({ id: quote.id, from: quote.from, text: snippet })}${QUOTE_SEP}${body}`;
}

function parseQuotedText(raw: string): { quote: QuoteRef | null; body: string } {
  const { rest } = unwrapRoomEnvelope(raw);
  if (!rest.startsWith(QUOTE_PREFIX)) return { quote: null, body: rest };
  const sepIndex = rest.indexOf(QUOTE_SEP, QUOTE_PREFIX.length);
  if (sepIndex < 0) return { quote: null, body: rest };
  try {
    const parsed = JSON.parse(rest.slice(QUOTE_PREFIX.length, sepIndex)) as Partial<QuoteRef>;
    if (typeof parsed.id === "string" && typeof parsed.from === "string" && typeof parsed.text === "string") {
      return {
        quote: { id: parsed.id, from: parsed.from, text: parsed.text },
        body: rest.slice(sepIndex + 1),
      };
    }
  } catch {
    // Malformed envelope: display raw text
  }
  return { quote: null, body: rest };
}
const STATUS_RANK: Record<ChatStatus, number> = { pending: 0, failed: 1, sent: 2, read: 3 };
type ScreenState = { from: string; self: boolean };
type Screens = Record<string, Record<string, ScreenState>>;
type CallPhase = "outgoing" | "incoming" | "active";
type CallState = {
  conv: string;
  peer: string;
  group: boolean;
  phase: CallPhase;
  muted: boolean;
  video: boolean;
  camera: boolean;
  since: number;
};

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
const MEDIA_BUFFER_LIMIT = 2 * 1024 * 1024;
const PAGE_SIZE = 80;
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
      const cleaned = list
        .filter((m): m is ChatMessage => isMessage(m) && parseControlEvent(m.text) === null)
        .map((m) => ({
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

export function MessagePage({
  snapshot,
  locale,
  active = true,
  selectedNetwork,
  onOpenMessages,
}: {
  snapshot: NodeSnapshot;
  locale: Locale;
  active?: boolean;
  selectedNetwork?: string;
  onOpenMessages?: () => void;
}) {
  const t = (key: string) => translate(locale, key);
  const tr = (key: string, params: Record<string, string | number>) => translateParams(locale, key, params);
  const activeRef = useRef(active);
  activeRef.current = active;
  const isZh = locale.startsWith("zh");

  useEffect(() => initMessageAlerts(), []);
  useEffect(() => () => stopRing(), []);

  function peerLabel(id: string): string {
    const bare = id.startsWith("node_") ? id.slice(5) : id;
    const withPrefix = id.startsWith("node_") ? id : `node_${id}`;
    const topoNode = snapshot.topology?.nodes.find(
      (n) => n.node_id === withPrefix || n.node_id === bare,
    );
    if (topoNode?.display_name?.trim()) return topoNode.display_name.trim();
    const peer = snapshot.peers.find(
      (p) => p.peer_id === bare || p.peer_id === withPrefix,
    );
    if (peer?.display_name?.trim()) return peer.display_name.trim();
    return isZh ? "成员" : "Member";
  }

  const onlineNetworks = snapshot.networks.filter((n) => n.status === "online");
  const firstNetwork = onlineNetworks[0]?.name ?? "";
  const [network, setNetwork] = useState(firstNetwork);
  const [conversationKey, setConversationKey] = useState(firstNetwork ? groupKey(firstNetwork) : "");
  const [pane, setPane] = useState<"list" | "chat">("chat");
  const [draft, setDraft] = useState("");
  const [voicePeers, setVoicePeers] = useState<Record<string, Record<string, true>>>({});
  const [videoPeers, setVideoPeers] = useState<Record<string, Record<string, true>>>({});
  const [typing, setTyping] = useState<Record<string, Record<string, true>>>({});
  const [call, setCall] = useState<CallState | null>(null);
  const [incomingGroupCall, setIncomingGroupCall] = useState<IncomingGroupCall | null>(null);
  const [replyTo, setReplyTo] = useState<QuoteRef | null>(null);
  const [highlightId, setHighlightId] = useState<string | null>(null);
  const [rooms, setRooms] = useState<Record<string, CustomRoomMeta>>(loadStoredRooms);
  const [mutes, setMutes] = useState<Record<string, MuteEntry>>(loadStoredMutes);
  const [ctxMenu, setCtxMenu] = useState<MsgCtxMenu | null>(null);
  const [roomDialog, setRoomDialog] = useState<
    | { mode: "create" }
    | { mode: "edit"; convKey: string }
    | null
  >(null);
  const [roomDraftName, setRoomDraftName] = useState("");
  const [roomDraftAvatar, setRoomDraftAvatar] = useState("");
  const roomAvatarInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (selectedNetwork && selectedNetwork !== network && onlineNetworks.some((n) => n.name === selectedNetwork)) {
      selectNetwork(selectedNetwork);
    }
  }, [selectedNetwork]);

  useEffect(() => {
    try {
      localStorage.setItem(ROOMS_STORAGE_KEY, JSON.stringify(rooms));
    } catch {
      // Ignore storage quota errors
    }
  }, [rooms]);

  useEffect(() => {
    try {
      localStorage.setItem(MUTES_STORAGE_KEY, JSON.stringify(mutes));
    } catch {
      // Ignore storage quota errors
    }
  }, [mutes]);

  useEffect(() => {
    if (!ctxMenu) return;
    const close = () => setCtxMenu(null);
    window.addEventListener("pointerdown", close);
    window.addEventListener("scroll", close, true);
    return () => {
      window.removeEventListener("pointerdown", close);
      window.removeEventListener("scroll", close, true);
    };
  }, [ctxMenu]);
  const [voiceSeconds, setVoiceSeconds] = useState(0);
  const [screens, setScreens] = useState<Screens>({});
  const [stageFocus, setStageFocus] = useState("self");
  const [fullscreen, setFullscreen] = useState(false);
  const [notice, setNotice] = useState("");
  const [unread, setUnread] = useState<Record<string, number>>({});
  useEffect(() => {
    const total = Object.values(unread).reduce((sum, n) => sum + n, 0);
    const incomingCaller =
      call && call.phase === "incoming"
        ? peerLabel(call.peer)
        : incomingGroupCall
          ? `${incomingGroupCall.network} · ${peerLabel(incomingGroupCall.from)}`
          : undefined;
    updateDocumentTitle(total, incomingCaller);
  }, [unread, call, incomingGroupCall, snapshot.peers, snapshot.topology]);
  const [messages, setMessages] = useState<Record<string, ChatMessage[]>>(loadHistory);
  const [visibleCount, setVisibleCount] = useState(PAGE_SIZE);

  const wsRef = useRef<WebSocket | null>(null);
  const outboxRef = useRef<Uint8Array[]>([]);
  const voiceEngineRef = useRef<VoiceEngine | null>(null);
  const shareRef = useRef<{ share: ScreenShare; conv: string } | null>(null);
  const cameraRef = useRef<{ camera: CameraEngine; conv: string } | null>(null);
  const sinksRef = useRef(new Map<string, FrameSink>());
  const canvasesRef = useRef(new Map<string, HTMLCanvasElement>());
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
  const pageRef = useRef<HTMLDivElement | null>(null);
  const callRef = useRef<CallState | null>(null);
  const screensRef = useRef<Screens>({});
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

  const bareNodeId = (id: string | null | undefined): string =>
    (id ?? "").replace(/^node_/, "");

  const sameNodeId = (
    left: string | null | undefined,
    right: string | null | undefined,
  ): boolean => {
    const a = bareNodeId(left);
    const b = bareNodeId(right);
    return Boolean(a && b && a === b);
  };

  const selfName = snapshot.identity?.display_name?.trim() || t("message.call_self");
  const selfSeed = snapshot.identity?.node_id ?? activeNetwork;
  const selfId = snapshot.identity?.node_id ?? "";

  const peerName = (peer: Peer): string =>
    peer.display_name?.trim() ||
    snapshot.topology?.nodes.find((node) => sameNodeId(node.node_id, peer.peer_id))
      ?.display_name?.trim() ||
    snapshot.memberships?.find((member) => sameNodeId(member.node_id, peer.peer_id))
      ?.display_name?.trim() ||
    t("topology.node.unnamed");

  const nameFor = (peerId: string): string => {
    if (!peerId || sameNodeId(peerId, selfId)) return selfName;
    const peer = snapshot.peers.find((p) => sameNodeId(p.peer_id, peerId));
    if (peer) return peerName(peer);
    const topo = snapshot.topology?.nodes.find((n) => sameNodeId(n.node_id, peerId));
    const topoName = topo?.display_name?.trim();
    if (topoName) return topoName;
    const member = snapshot.memberships?.find((m) => sameNodeId(m.node_id, peerId));
    const memberName = member?.display_name?.trim();
    if (memberName) return memberName;
    return t("topology.node.unnamed");
  };

  const avatarTokenFor = (seed: string): string | null | undefined => {
    if (!seed || seed === selfSeed || sameNodeId(seed, selfId)) {
      return snapshot.identity?.avatar;
    }
    const topo = snapshot.topology?.nodes.find((n) => sameNodeId(n.node_id, seed));
    return topo?.avatar ?? null;
  };

  const roster = snapshot.peers
    .filter((p) => p.network_name === activeNetwork)
    .sort((a, b) => Number(b.online) - Number(a.online) || peerName(a).localeCompare(peerName(b)));
  const onlineMembers = roster.filter((p) => p.online).length + 1;

  const onlinePeers = roster.filter((p) => p.online).length;
  useEffect(() => {
    onlinePeersRef.current = onlinePeers;
  });

  const activeMembership = snapshot.memberships?.find((m) => m.network_name === activeNetwork);
  const activeBoundary = snapshot.topology?.boundaries.find((b) => b.name === activeNetwork);
  const viewerRole = activeMembership?.role ?? activeBoundary?.viewer_role ?? "member";
  const isNetworkAdmin = viewerRole === "owner" || viewerRole === "administrator";

  const direct = parseDirect(activeKey);
  const isGroup = direct === null;
  const directPeerId = direct?.peer ?? "";
  const directPeer = directPeerId ? roster.find((p) => p.peer_id === directPeerId) : undefined;
  const activeRoomMeta = isGroup ? rooms[activeKey] : undefined;
  const defaultGroupName = rooms[groupKey(activeNetwork)]?.name?.trim() || activeNetwork || t("message.group_room");
  const conversationTitle = isGroup
    ? activeRoomMeta?.name?.trim() || (activeKey === groupKey(activeNetwork) ? defaultGroupName : t("message.group_room"))
    : directPeer
      ? peerName(directPeer)
      : nameFor(directPeerId);

  const networkCustomRooms = Object.values(rooms).filter(
    (r) => r.network === activeNetwork && !r.isDefault,
  );

  // Check whether the current user is muted in the active conversation
  const activeMuteEntry: MuteEntry | undefined = (() => {
    const myNorm = normNodeId(selfId);
    if (isGroup) {
      const selfMute = mutes[muteKey("group", activeKey, myNorm)];
      if (isMuteActive(selfMute)) return selfMute;
      if (!isNetworkAdmin) {
        const allMute = mutes[muteKey("group", activeKey, "*")];
        if (isMuteActive(allMute)) return allMute;
      }
      return undefined;
    }
    const dmMute =
      mutes[muteKey("direct", activeKey, myNorm)] ??
      mutes[muteKey("direct", directKey(activeNetwork, normNodeId(directPeerId)), myNorm)] ??
      mutes[muteKey("direct", `dm:${activeNetwork}`, myNorm)];
    return isMuteActive(dmMute) ? dmMute : undefined;
  })();
  const isSelfMutedHere = Boolean(activeMuteEntry);
  const isAllMutedHere = isGroup && isMuteActive(mutes[muteKey("group", activeKey, "*")]);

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
  const videoPeersHere = Object.keys(videoPeers[activeKey] ?? {});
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

  // Media frames are dropped under backpressure instead of queuing stale
  // audio/video in the socket, so a slow link degrades smoothly.
  function sendMedia(kind: number, payload: Uint8Array, to: string) {
    const socket = wsRef.current;
    if (!socket || socket.readyState !== WebSocket.OPEN) return;
    if (socket.bufferedAmount > MEDIA_BUFFER_LIMIT) return;
    socket.send(encodeFrame(kind, to, payload));
  }

  function sinkFor(id: string): FrameSink {
    let sink = sinksRef.current.get(id);
    if (!sink) {
      sink = new FrameSink("contain");
      sinksRef.current.set(id, sink);
      const canvas = canvasesRef.current.get(id);
      if (canvas) sink.attach(canvas);
    }
    return sink;
  }

  function attachCanvas(id: string, canvas: HTMLCanvasElement | null) {
    if (!canvas) return;
    canvasesRef.current.set(id, canvas);
    sinksRef.current.get(id)?.attach(canvas);
  }

  function dropSink(id: string) {
    const sink = sinksRef.current.get(id);
    if (sink) {
      sink.close();
      sinksRef.current.delete(id);
    }
    canvasesRef.current.delete(id);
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

  function screenSinkId(conv: string, from: string): string {
    return `${conv}\u0000s\u0000${from}`;
  }

  function videoSinkId(conv: string, from: string): string {
    return `${conv}\u0000v\u0000${from}`;
  }

  function updateScreen(conv: string, from: string, next: ScreenState | null) {
    const prev = screensRef.current;
    const group = prev[conv] ?? {};
    if (!next) {
      if (!group[from]) return;
      dropSink(screenSinkId(conv, from));
      const nextGroup = { ...group };
      delete nextGroup[from];
      const nextAll = { ...prev };
      if (Object.keys(nextGroup).length) nextAll[conv] = nextGroup;
      else delete nextAll[conv];
      commitScreens(nextAll);
      return;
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

  function addVideoPeer(key: string, from: string) {
    setVideoPeers((prev) => {
      const map = prev[key] ?? {};
      if (map[from]) return prev;
      return { ...prev, [key]: { ...map, [from]: true } };
    });
  }

  function removeVideoPeer(key: string, from: string) {
    dropSink(videoSinkId(key, from));
    setVideoPeers((prev) => {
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

  function setCallState(next: CallState | null | ((prev: CallState | null) => CallState | null)) {
    const value = typeof next === "function" ? next(callRef.current) : next;
    callRef.current = value;
    setCall(value);
  }

  function clearRingTimer() {
    window.clearTimeout(ringTimerRef.current);
    ringTimerRef.current = undefined;
    stopRing();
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
    const camera = cameraRef.current;
    if (camera) {
      cameraRef.current = null;
      camera.camera.stop();
      dropSink(videoSinkId(camera.conv, "self"));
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
    dropSink(screenSinkId(current.conv, "self"));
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

  async function startDirectCall(peerId: string, convKey: string, video = false) {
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
      sendMedia(kind, payload, peerId);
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
    setCallState({
      conv: convKey,
      peer: peerId,
      group: false,
      phase: "outgoing",
      muted: false,
      video,
      camera: false,
      since: 0,
    });
    sendNow(encodeFrame(KIND_CALL_INVITE, peerId, video ? new Uint8Array([1]) : EMPTY));
    clearRingTimer();
    startOutgoingRingback();
    ringTimerRef.current = window.setTimeout(() => {
      const current = callRef.current;
      if (current && current.phase === "outgoing" && current.peer === peerId) {
        endCall(KIND_CALL_CANCEL, t("message.call_no_answer"));
      }
    }, 30_000);
  }

  async function joinGroupVoice(convKey: string, video = false) {
    if (!activeNetwork || callRef.current) return;
    if (!supportsMic) {
      notify(t("message.microphone_error"));
      return;
    }
    const engine = new VoiceEngine((kind, payload) => {
      sendMedia(kind, payload, "");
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
    setCallState({
      conv: convKey,
      peer: "",
      group: true,
      phase: "active",
      muted: false,
      video,
      camera: false,
      since: timestamp(),
    });
    sendNow(encodeFrame(KIND_VOICE_JOIN, "", video ? new Uint8Array([1]) : EMPTY));
    if (video) void startCamera(convKey, "", true);
  }

  async function startCamera(conv: string, peer: string, group: boolean) {
    if (cameraRef.current) return;
    const current = callRef.current;
    if (!current || current.phase !== "active" || current.conv !== conv) return;
    const camera = new CameraEngine(
      (kind, payload) => sendMedia(kind, payload, group ? "" : peer),
      () => {
        if (cameraRef.current?.camera !== camera) return;
        cameraRef.current = null;
        dropSink(videoSinkId(conv, "self"));
        setCallState((prev) => (prev && prev.conv === conv ? { ...prev, camera: false } : prev));
      },
      (bytes) => sinkFor(videoSinkId(conv, "self")).push(bytes),
    );
    try {
      await camera.start();
    } catch {
      camera.stop();
      notify(t("message.camera_error"));
      return;
    }
    if (!callRef.current || callRef.current.conv !== conv || callRef.current.phase !== "active") {
      camera.stop();
      return;
    }
    cameraRef.current = { camera, conv };
    const count = 1 + Object.keys(voicePeers[conv] ?? {}).length;
    camera.setParticipants(count);
    setCallState((prev) => (prev && prev.conv === conv ? { ...prev, camera: true } : prev));
  }

  function toggleCamera() {
    const current = callRef.current;
    if (!current || current.phase !== "active") return;
    if (cameraRef.current) {
      const { camera, conv } = cameraRef.current;
      cameraRef.current = null;
      camera.stop();
      dropSink(videoSinkId(conv, "self"));
      setCallState((prev) => (prev && prev.conv === conv ? { ...prev, camera: false } : prev));
      return;
    }
    void startCamera(current.conv, current.peer, current.group);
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
    sendNow(encodeFrame(KIND_CALL_ACCEPT, peer, now.video ? new Uint8Array([1]) : EMPTY));
    if (activeKeyRef.current !== now.conv) {
      setConversationKey(now.conv);
      setPane("chat");
    }
    if (now.video) void startCamera(now.conv, peer, false);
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

  function toggleVideoCall() {
    const current = callRef.current;
    if (current) {
      if (current.conv === activeKey && current.phase === "active") toggleCamera();
      return;
    }
    if (!activeNetwork) return;
    if (isGroup) void joinGroupVoice(activeKey, true);
    else if (directPeerId) void startDirectCall(directPeerId, activeKey, true);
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
      sinkFor(screenSinkId(key, "self")).push(bytes);
    };
    share = new ScreenShare(
      (kind, payload) => sendMedia(kind, payload, directOf(key)),
      () => {
        if (share && shareRef.current?.share === share) {
          const conv = shareRef.current.conv;
          shareRef.current = null;
          sendNow(encodeFrame(KIND_SCREEN_STOP, directOf(conv), EMPTY));
          updateScreen(conv, "self", null);
          dropSink(screenSinkId(conv, "self"));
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
    const count = 1 + Object.keys(voicePeers[key] ?? {}).length;
    share.setParticipants(count);
    updateScreen(key, "self", { from: "self", self: true });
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
      setVisibleCount(PAGE_SIZE);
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
    setVisibleCount(PAGE_SIZE);
  }

  function sendControlEvent(ev: ChatControlEvent, targetPeer = "") {
    const id = randomId();
    const bytes = encoder.encode(encodeControlEvent(ev));
    const payload = new Uint8Array(16 + bytes.length);
    payload.set(encoder.encode(id), 0);
    payload.set(bytes, 16);
    sendOrQueue(encodeFrame(KIND_TEXT, targetPeer, payload));
  }

  function appendSystemNotice(convKey: string, text: string, pushOsNotif = true) {
    appendMessage(convKey, {
      id: randomId(),
      from: "system",
      text,
      at: timestamp(),
      status: "sent",
      system: true,
    });
    if (pushOsNotif) {
      sendSystemNotification({
        title: activeNetwork ? `${activeNetwork} · ${isZh ? "系统通知" : "System"}` : "fuckipv6",
        body: text,
        tag: `fuckipv6-sys-${convKey}`,
        onClick: () => {
          onOpenMessages?.();
          selectConversation(convKey);
        },
      });
    }
  }

  function applyControlEvent(ev: ChatControlEvent, senderId: string, isLocalEcho: boolean) {
    const actorName = isLocalEcho ? selfName : nameFor(senderId);
    if (ev.type === "room_create") {
      const ck = customRoomKey(activeNetwork, ev.roomId);
      setRooms((prev) => ({
        ...prev,
        [ck]: {
          id: ev.roomId,
          network: activeNetwork,
          name: ev.name,
          avatar: ev.avatar || "🌐",
          creator: ev.creator,
        },
      }));
      const msg = isZh ? `${actorName} 创建了群聊「${ev.name}」` : `${actorName} created group "${ev.name}"`;
      appendSystemNotice(ck, msg, !isLocalEcho);
      appendSystemNotice(groupKey(activeNetwork), msg, false);
    } else if (ev.type === "room_update") {
      setRooms((prev) => {
        const existing = prev[ev.convKey];
        return {
          ...prev,
          [ev.convKey]: {
            id: existing?.id ?? customRoomIdOf(ev.convKey) ?? "default",
            network: activeNetwork,
            name: ev.name,
            avatar: ev.avatar,
            creator: existing?.creator ?? ev.actor,
            isDefault: ev.convKey === groupKey(activeNetwork),
          },
        };
      });
      const msg = isZh
        ? `${actorName} 更新了群聊资料：${ev.name}`
        : `${actorName} updated group profile: ${ev.name}`;
      appendSystemNotice(ev.convKey, msg, !isLocalEcho);
    } else if (ev.type === "mute") {
      const evConv = ev.scope === "direct" ? `dm:${activeNetwork}` : ev.convKey;
      const mk = muteKey(ev.scope, evConv, ev.target);
      setMutes((prev) => {
        const next = { ...prev };
        if (ev.muted) {
          next[mk] = { untilMs: ev.untilMs, by: ev.actor };
        } else {
          delete next[mk];
        }
        return next;
      });
      const targetName =
        ev.target === "*"
          ? isZh
            ? "全体成员"
            : "everyone"
          : sameNodeId(ev.target, selfId)
            ? selfName
            : nameFor(ev.target);
      const durText =
        ev.untilMs === null
          ? isZh
            ? "永久"
            : "permanently"
          : isZh
            ? `${Math.max(1, Math.round((ev.untilMs - Date.now()) / 60_000))} 分钟`
            : `${Math.max(1, Math.round((ev.untilMs - Date.now()) / 60_000))} min`;
      const scopeLabel = ev.scope === "direct" ? (isZh ? "私聊" : "DM") : (isZh ? "群聊" : "group");
      const msg = ev.muted
        ? isZh
          ? `${actorName} 已将 ${targetName} ${scopeLabel}禁言（${durText}）`
          : `${actorName} muted ${targetName} in ${scopeLabel} (${durText})`
        : isZh
          ? `${actorName} 已解除 ${targetName} 的${scopeLabel}禁言`
          : `${actorName} unmuted ${targetName} in ${scopeLabel}`;
      const noticeKey =
        ev.scope === "direct"
          ? sameNodeId(ev.target, selfId)
            ? directKey(activeNetwork, ev.actor)
            : directKey(activeNetwork, ev.target)
          : ev.convKey;
      appendSystemNotice(noticeKey, msg, !isLocalEcho);
    } else if (ev.type === "recall") {
      setMessages((prev) => {
        const current = prev[ev.convKey];
        if (!current) return prev;
        return {
          ...prev,
          [ev.convKey]: current.map((m) =>
            m.id === ev.msgId
              ? {
                  ...m,
                  system: true,
                  text: isZh ? `${actorName} 撤回了一条消息` : `${actorName} recalled a message`,
                }
              : m,
          ),
        };
      });
    }
  }

  function toggleMuteAction(
    scope: "group" | "direct",
    convKey: string,
    target: string,
    muted: boolean,
    durationMs: number | null = null,
  ) {
    if (!isNetworkAdmin) return;
    const ev: ChatControlEvent = {
      type: "mute",
      scope,
      convKey: scope === "direct" ? `dm:${activeNetwork}` : convKey,
      target: normNodeId(target),
      untilMs: muted && durationMs !== null ? Date.now() + durationMs : null,
      muted,
      actor: normNodeId(selfId),
    };
    sendControlEvent(ev, scope === "direct" ? target : "");
    applyControlEvent(ev, selfId, true);
  }

  function recallMessage(convKey: string, msgId: string) {
    const ev: ChatControlEvent = {
      type: "recall",
      convKey,
      msgId,
      actor: selfId,
    };
    sendControlEvent(ev, directOf(convKey));
    applyControlEvent(ev, selfId, true);
  }

  function deleteLocalMessage(convKey: string, msgId: string) {
    setMessages((prev) => {
      const current = prev[convKey];
      if (!current) return prev;
      return { ...prev, [convKey]: current.filter((m) => m.id !== msgId) };
    });
  }

  function openCreateRoomDialog() {
    setRoomDraftName("");
    setRoomDraftAvatar("");
    setRoomDialog({ mode: "create" });
  }

  function openEditRoomDialog(convKey: string) {
    const meta = rooms[convKey];
    setRoomDraftName(meta?.name || (convKey === groupKey(activeNetwork) ? defaultGroupName : ""));
    setRoomDraftAvatar(meta?.avatar?.startsWith("data:image/") ? meta.avatar : "");
    setRoomDialog({ mode: "edit", convKey });
  }

  function submitRoomDialog() {
    if (!roomDialog || !activeNetwork) return;
    const name = roomDraftName.trim();
    if (!name) return;
    const avatarVal = roomDraftAvatar.startsWith("data:image/") ? roomDraftAvatar : "";
    if (roomDialog.mode === "create") {
      const roomId = randomId().slice(0, 10);
      const ev: ChatControlEvent = {
        type: "room_create",
        roomId,
        name,
        avatar: avatarVal,
        creator: selfId,
      };
      sendControlEvent(ev, "");
      applyControlEvent(ev, selfId, true);
      selectConversation(customRoomKey(activeNetwork, roomId));
    } else {
      const ev: ChatControlEvent = {
        type: "room_update",
        convKey: roomDialog.convKey,
        name,
        avatar: avatarVal,
        actor: selfId,
      };
      sendControlEvent(ev, "");
      applyControlEvent(ev, selfId, true);
    }
    setRoomDialog(null);
  }

  function handleRoomAvatarUpload(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        // Compress adaptively so the full room_update control frame stays strictly
        // below MAX_BYTES (4096) and syncs reliably over P2P KIND_TEXT to every peer.
        const attempts: Array<[number, number]> = [
          [56, 0.68],
          [48, 0.58],
          [40, 0.5],
          [32, 0.45],
        ];
        const side = Math.min(img.width, img.height);
        const sx = (img.width - side) / 2;
        const sy = (img.height - side) / 2;
        for (const [dim, q] of attempts) {
          const canvas = document.createElement("canvas");
          canvas.width = dim;
          canvas.height = dim;
          const ctx = canvas.getContext("2d");
          if (!ctx) continue;
          ctx.drawImage(img, sx, sy, side, side, 0, 0, dim, dim);
          const url = canvas.toDataURL("image/jpeg", q);
          if (encoder.encode(url).length <= 2600) {
            setRoomDraftAvatar(url);
            return;
          }
        }
        const canvas = document.createElement("canvas");
        canvas.width = 28;
        canvas.height = 28;
        const ctx = canvas.getContext("2d");
        if (ctx) {
          ctx.drawImage(img, sx, sy, side, side, 0, 0, 28, 28);
          setRoomDraftAvatar(canvas.toDataURL("image/jpeg", 0.4));
        }
      };
      if (typeof reader.result === "string") img.src = reader.result;
    };
    reader.readAsDataURL(file);
    event.target.value = "";
  }

  function renderRoomAvatar(avatarVal?: string, size = 16): ReactNode {
    if (avatarVal && avatarVal.startsWith("data:image/")) {
      return (
        <span className="mp-avatar has-image is-group" aria-hidden="true">
          <img src={avatarVal} alt="" className="mp-avatar-img" />
        </span>
      );
    }
    // WeChat-style composite group avatar from the first 3 members (self + up to 2 peers)
    const members: Array<{ seed: string; name: string }> = [
      { seed: selfId || selfSeed, name: selfName },
      ...roster.slice(0, 2).map((p) => ({ seed: p.peer_id, name: peerName(p) })),
    ].slice(0, 3);
    if (members.length === 0) {
      return (
        <span className="mp-avatar has-initials is-group" aria-hidden="true">
          <Users size={size} />
        </span>
      );
    }
    return (
      <span className={`mp-avatar mp-avatar-collage count-${members.length}`} aria-hidden="true">
        {members.map((m, idx) => {
          const tok = avatarTokenFor(m.seed);
          const img = nodeAvatarImage(tok);
          const initials = m.name.trim().slice(0, 1).toUpperCase() || "?";
          return img ? (
            <img key={`${m.seed}-${idx}`} src={img} alt="" className="mp-collage-tile" />
          ) : (
            <span key={`${m.seed}-${idx}`} className="mp-collage-tile is-text">
              {initials}
            </span>
          );
        })}
      </span>
    );
  }

  function sendText() {
    if (!activeNetwork || !activeKey) return;
    const text = draft.trim();
    if (!text) return;
    if (isSelfMutedHere) {
      notify(isZh ? "你当前已被管理员禁言，无法发送消息" : "You are muted by an administrator");
      return;
    }
    const roomId = customRoomIdOf(activeKey);
    const rawText = encodeRoomEnvelope(roomId, encodeQuotedText(text, replyTo));
    const bytes = encoder.encode(rawText);
    if (bytes.length > MAX_BYTES) {
      notify(t("message.too_long"));
      return;
    }
    const id = randomId();
    const payload = new Uint8Array(16 + bytes.length);
    payload.set(encoder.encode(id), 0);
    payload.set(bytes, 16);
    nearBottomRef.current = true;
    appendMessage(activeKey, { id, from: "self", text: rawText, at: timestamp(), status: "pending" });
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
    setReplyTo(null);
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
    setVideoPeers((prev) => {
      let changed = false;
      const next: Record<string, Record<string, true>> = {};
      for (const [key, map] of Object.entries(prev)) {
        const kept: Record<string, true> = {};
        for (const id of Object.keys(map)) {
          if (live.has(id)) kept[id] = true;
          else {
            changed = true;
            dropSink(videoSinkId(key, id));
          }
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
          dropSink(screenSinkId(conv, from));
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
        const ctrl = parseControlEvent(text);
        if (ctrl) {
          if (!mine) applyControlEvent(ctrl, frame.from, false);
          break;
        }
        const { roomId } = unwrapRoomEnvelope(text);
        const targetKey =
          frame.scope === 0 && roomId ? customRoomKey(activeNetwork, roomId) : key;
        appendMessage(targetKey, { id, from: mine ? "self" : frame.from, text, at: timestamp(), status: "sent" });
        clearTyping(targetKey, frame.from);
        const hiddenOrOther = !activeRef.current || activeKey !== targetKey || document.visibilityState === "hidden";
        if (!mine && hiddenOrOther) {
          setUnread((prev) => ({ ...prev, [targetKey]: (prev[targetKey] ?? 0) + 1 }));
          setDivider((prev) => (prev[targetKey] ? prev : { ...prev, [targetKey]: id }));
          playMessageChime();
          const sender = peerLabel(frame.from);
          const cleanBody = parseQuotedText(text).body;
          const preview = cleanBody.length > 80 ? `${cleanBody.slice(0, 80)}…` : cleanBody;
          sendSystemNotification({
            title: frame.scope === 0 ? `${rooms[targetKey]?.name || activeNetwork} · ${sender}` : sender,
            body: preview,
            tag: `fuckipv6-msg-${targetKey}`,
            onClick: () => {
              onOpenMessages?.();
              selectConversation(targetKey);
            },
          });
        } else if (!mine && activeKey === targetKey && !nearBottomRef.current) {
          setUnseen((count) => count + 1);
          playMessageChime();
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
        // Ring and notify when another member initiates a group voice/video call
        if (frame.from !== selfId && !current && frame.payload.length === 0) {
          const caller = frame.from;
          const callerName = peerLabel(caller);
          const isVideo = false;
          setIncomingGroupCall({
            conv: key,
            from: caller,
            video: isVideo,
            network: activeNetwork,
          });
          clearRingTimer();
          startIncomingRing();
          sendSystemNotification({
            title: isZh
              ? `${activeNetwork} · ${callerName} 发起了群组通话`
              : `${activeNetwork} · ${callerName} started a group call`,
            body: isZh ? "点击返回 fuckipv6 加入通话" : "Click to join in fuckipv6",
            tag: `fuckipv6-group-call-${key}`,
            urgent: true,
            onClick: () => {
              onOpenMessages?.();
              selectConversation(key);
            },
          });
          ringTimerRef.current = window.setTimeout(() => {
            setIncomingGroupCall((prev) => {
              if (prev && prev.conv === key) {
                stopRing();
                return null;
              }
              return prev;
            });
          }, 30_000);
        }
        break;
      }
      case KIND_VOICE_LEAVE: {
        if (frame.scope === 0) {
          removeVoicePeer(key, frame.from);
          removeVideoPeer(key, frame.from);
          setIncomingGroupCall((prev) => {
            if (prev && prev.conv === key && prev.from === frame.from) {
              stopRing();
              return null;
            }
            return prev;
          });
        }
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
        const video = frame.payload.length > 0 && frame.payload[0] === 1;
        setCallState({
          conv,
          peer: frame.from,
          group: false,
          phase: "incoming",
          muted: false,
          video,
          camera: false,
          since: 0,
        });
        clearRingTimer();
        startIncomingRing();
        const caller = frame.from;
        const callerName = peerLabel(caller);
        sendSystemNotification({
          title: isZh
            ? `${callerName} ${video ? "视频通话来电" : "语音通话来电"}`
            : `${callerName} (${video ? "Incoming video call" : "Incoming voice call"})`,
          body: isZh ? "点击返回 fuckipv6 接听或挂断" : "Click to answer or decline in fuckipv6",
          tag: `fuckipv6-call-${caller}`,
          urgent: true,
          onClick: () => {
            onOpenMessages?.();
            selectConversation(conv);
          },
        });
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
          const video = current.video || (frame.payload.length > 0 && frame.payload[0] === 1);
          setCallState({ ...current, phase: "active", video, since: timestamp() });
          if (video) void startCamera(current.conv, frame.from, false);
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
        if (!screensRef.current[key]?.[frame.from]) {
          updateScreen(key, frame.from, { from: frame.from, self: false });
        }
        sinkFor(screenSinkId(key, frame.from)).push(new Uint8Array(frame.payload));
        break;
      }
      case KIND_SCREEN_STOP: {
        updateScreen(key, frame.from, null);
        break;
      }
      case KIND_VIDEO_START: {
        addVideoPeer(key, frame.from);
        break;
      }
      case KIND_VIDEO_FRAME: {
        if (frame.payload.length < 2) return;
        sinkFor(videoSinkId(key, frame.from)).push(new Uint8Array(frame.payload));
        break;
      }
      case KIND_VIDEO_STOP: {
        removeVideoPeer(key, frame.from);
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
    if (current && current.group) {
      sendNow(encodeFrame(KIND_VOICE_JOIN, "", current.video ? new Uint8Array([1]) : EMPTY));
    }
    if (cameraRef.current) {
      const { camera, conv } = cameraRef.current;
      const peer = parseDirect(conv)?.peer ?? "";
      sendNow(encodeFrame(KIND_VIDEO_START, peer, EMPTY));
      camera.setParticipants(1 + Object.keys(voicePeers[conv] ?? {}).length);
    }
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
    setVideoPeers({});
    setTyping({});
    for (const timer of typingTimers.current.values()) window.clearTimeout(timer);
    typingTimers.current.clear();
    for (const id of [...sinksRef.current.keys()]) {
      if (id.includes("\u0000v\u0000") && !id.endsWith("\u0000self")) dropSink(id);
      if (id.includes("\u0000s\u0000") && !id.endsWith("\u0000self")) dropSink(id);
    }
    let changed = false;
    const next: Screens = {};
    for (const [conv, map] of Object.entries(screensRef.current)) {
      const kept: Record<string, ScreenState> = {};
      for (const [from, screen] of Object.entries(map)) {
        if (screen.self) {
          kept[from] = screen;
        } else {
          dropSink(screenSinkId(conv, from));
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

  // Adaptive media budget follows the number of participants in the room.
  useEffect(() => {
    const count = 1 + Object.keys(voicePeers[activeKey] ?? {}).length;
    cameraRef.current?.camera.setParticipants(count);
    shareRef.current?.share.setParticipants(count);
  }, [voicePeers, activeKey]);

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
      cameraRef.current?.camera.stop();
      clearRingTimer();
      for (const sink of sinksRef.current.values()) sink.close();
      sinksRef.current.clear();
      canvasesRef.current.clear();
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
    const token = avatarTokenFor(seed);
    const image = nodeAvatarImage(token);
    const emoji = nodeAvatarEmoji(token);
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

  function startQuote(message: ChatMessage) {
    const { body } = parseQuotedText(message.text);
    setReplyTo({
      id: message.id,
      from: message.from === "self" ? selfName : nameFor(message.from),
      text: body,
    });
    inputRef.current?.focus();
  }

  function jumpToMessage(id: string) {
    const el = pageRef.current?.querySelector(`[data-msg-id="${CSS.escape(id)}"]`);
    if (el instanceof HTMLElement) {
      el.scrollIntoView({ behavior: "smooth", block: "center" });
      setHighlightId(id);
      window.setTimeout(() => {
        setHighlightId((prev) => (prev === id ? null : prev));
      }, 1500);
    }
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
    if (!entries?.length) return null;
    for (let i = entries.length - 1; i >= 0; i--) {
      const last = entries[i];
      if (parseControlEvent(last.text) !== null) continue;
      const prefix = last.from !== "self" && !last.system && key.startsWith("g:") ? `${nameFor(last.from)}: ` : "";
      const { body } = parseQuotedText(last.text);
      return { text: `${prefix}${body}`, at: last.at };
    }
    return null;
  }

  const startIndex = Math.max(0, list.length - visibleCount);
  const messageItems: ReactNode[] = [];
  {
    let prevDay = "";
    let prevFrom = "";
    let prevAt = 0;
    if (startIndex > 0) {
      const prev = list[startIndex - 1];
      prevDay = dayKey(prev.at);
      prevFrom = prev.from;
      prevAt = prev.at;
    }
    list.slice(startIndex).forEach((message, offset) => {
      const index = startIndex + offset;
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
      if (parseControlEvent(message.text) !== null) return;
      if (message.system || message.from === "system") {
        messageItems.push(
          <div key={`${message.id}-${index}`} className="mp-system-notice">
            <span>{message.text}</span>
          </div>,
        );
        prevFrom = "";
        prevAt = 0;
        return;
      }
      const mine = message.from === "self";
      const author = mine ? selfName : nameFor(message.from);
      const { quote, body } = parseQuotedText(message.text);
      messageItems.push(
        <div
          key={`${message.id}-${index}`}
          data-msg-id={message.id}
          className={`mp-msg${mine ? " is-self" : " is-peer"}${grouped ? " is-grouped" : ""}${highlightId === message.id ? " is-highlight" : ""}`}
        >
          {!mine && (
            <span className="mp-msg-avatar">{lastInGroup ? avatar(author, message.from) : null}</span>
          )}
          <div className="mp-msg-body">
            {!mine && isGroup && !grouped && <span className="mp-msg-author">{author}</span>}
            <div
              className="mp-bubble"
              onDoubleClick={() => startQuote(message)}
              onContextMenu={(event) => {
                event.preventDefault();
                event.stopPropagation();
                setCtxMenu({ kind: "message", x: event.clientX, y: event.clientY, message });
              }}
            >
              {quote && (
                <button
                  type="button"
                  className="mp-quote-block"
                  onClick={() => jumpToMessage(quote.id)}
                  title={isZh ? "跳转到原消息" : "Jump to quoted message"}
                >
                  <span className="mp-quote-author">{quote.from}</span>
                  <span className="mp-quote-text">{quote.text}</span>
                </button>
              )}
              <span className="mp-bubble-text">{renderText(body)}</span>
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
  const canSend = !isSelfMutedHere && draft.trim().length > 0 && draftBytes <= MAX_BYTES && Boolean(activeKey);

  const groupEntries = messages[groupKey(activeNetwork)] ?? [];
  const groupPreview = groupEntries.length ? previewOf(groupKey(activeNetwork)) : null;

  return (
    <div ref={pageRef} className={`mp-page pane-${pane}`}>
      <div className="mp-shell">
        <aside className="mp-sidebar">
          <div className="mp-sidebar-head">
            <span className="mp-sidebar-title">
              {activeNetwork || t("message.no_network")}
            </span>
            {activeNetwork && (
              <button
                type="button"
                className="mp-icon-btn mp-new-room-btn"
                onClick={openCreateRoomDialog}
                title={isZh ? "新建群聊" : "New group"}
                aria-label={isZh ? "新建群聊" : "New group"}
              >
                <Plus size={16} />
              </button>
            )}
          </div>
          <div className="mp-rows" role="list">
            {activeNetwork && (
              <button
                type="button"
                className={`mp-row${groupKey(activeNetwork) === activeKey ? " is-active" : ""}`}
                onClick={() => selectConversation(groupKey(activeNetwork))}
                onContextMenu={(event) => {
                  event.preventDefault();
                  event.stopPropagation();
                  setCtxMenu({ kind: "room", x: event.clientX, y: event.clientY, convKey: groupKey(activeNetwork) });
                }}
              >
                {renderRoomAvatar(rooms[groupKey(activeNetwork)]?.avatar, 16)}
                <span className="mp-row-main">
                  <span className="mp-row-top">
                    <span className="mp-row-name">{defaultGroupName}</span>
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
              networkCustomRooms.map((room) => {
                const rk = customRoomKey(activeNetwork, room.id);
                const preview = previewOf(rk);
                const count = unread[rk] ?? 0;
                return (
                  <button
                    key={rk}
                    type="button"
                    className={`mp-row${rk === activeKey ? " is-active" : ""}`}
                    onClick={() => selectConversation(rk)}
                    onContextMenu={(event) => {
                      event.preventDefault();
                      event.stopPropagation();
                      setCtxMenu({ kind: "room", x: event.clientX, y: event.clientY, convKey: rk });
                    }}
                  >
                    {renderRoomAvatar(room.avatar, 16)}
                    <span className="mp-row-main">
                      <span className="mp-row-top">
                        <span className="mp-row-name">{room.name}</span>
                        {preview && <time className="mp-row-time">{timeLabel(preview.at, locale)}</time>}
                      </span>
                      <span className="mp-row-bottom">
                        <span className="mp-row-preview">
                          {preview ? preview.text : isZh ? "自定义群聊" : "Group chat"}
                        </span>
                        {count > 0 && <span className="mp-badge">{count > 99 ? "99+" : count}</span>}
                      </span>
                    </span>
                  </button>
                );
              })}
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
                    onContextMenu={(event) => {
                      event.preventDefault();
                      event.stopPropagation();
                      setCtxMenu({ kind: "peer", x: event.clientX, y: event.clientY, peer });
                    }}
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
                  renderRoomAvatar(activeRoomMeta?.avatar, 18)
                ) : (
                  avatar(conversationTitle, directPeerId || activeKey)
                )}
                <div className="mp-chat-title">
                  <h3 className="mp-chat-name">
                    {conversationTitle}
                    {isAllMutedHere && (
                      <span className="mp-mute-pill" title={isZh ? "已开启全员禁言" : "All members muted"}>
                        <VolumeX size={11} />
                        {isZh ? "全员禁言" : "Muted"}
                      </span>
                    )}
                  </h3>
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
                  {isGroup && (isNetworkAdmin || activeRoomMeta?.creator === selfId) && (
                    <button
                      type="button"
                      className="mp-icon-btn"
                      onClick={() => openEditRoomDialog(activeKey)}
                      title={isZh ? "修改群名称与头像" : "Edit group profile"}
                      aria-label={isZh ? "修改群名称与头像" : "Edit group profile"}
                    >
                      <Pencil size={16} />
                    </button>
                  )}
                  {isGroup && isNetworkAdmin && (
                    <button
                      type="button"
                      className={`mp-icon-btn${isAllMutedHere ? " is-danger" : ""}`}
                      onClick={() => toggleMuteAction("group", activeKey, "*", !isAllMutedHere, null)}
                      title={isAllMutedHere ? (isZh ? "解除全员禁言" : "Unmute all") : (isZh ? "开启全员禁言" : "Mute all")}
                      aria-label={isAllMutedHere ? (isZh ? "解除全员禁言" : "Unmute all") : (isZh ? "开启全员禁言" : "Mute all")}
                    >
                      <ShieldAlert size={16} />
                    </button>
                  )}
                  <button
                    type="button"
                    className={`mp-icon-btn${inCallHere && call?.video ? " is-on" : ""}`}
                    onClick={toggleVideoCall}
                    disabled={callElsewhere || (!supportsMic && !inCallHere)}
                    aria-pressed={inCallHere && Boolean(call?.video)}
                    title={
                      inCallHere && call?.phase === "active"
                        ? call.camera
                          ? t("message.camera_off")
                          : t("message.camera_on")
                        : isGroup
                          ? t("message.video_conference")
                          : t("message.video_call")
                    }
                    aria-label={
                      inCallHere && call?.phase === "active"
                        ? call.camera
                          ? t("message.camera_off")
                          : t("message.camera_on")
                        : isGroup
                          ? t("message.video_conference")
                          : t("message.video_call")
                    }
                  >
                    {inCallHere && call?.camera ? <VideoOff size={17} /> : <Video size={17} />}
                  </button>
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
                    <canvas
                      className="mp-stage-media"
                      ref={(el) => attachCanvas(screenSinkId(activeKey, activeScreen.from), el)}
                    />
                  </div>
                </div>
              )}

              {inCallHere && call && call.phase === "active" && (call.camera || videoPeersHere.length > 0) && (
                <div className="mp-conference">
                  {call.camera && (
                    <div className="mp-tile">
                      <canvas
                        className="mp-tile-media"
                        ref={(el) => attachCanvas(videoSinkId(activeKey, "self"), el)}
                      />
                      <span className="mp-tile-name">
                        {selfName}
                        {call.muted && <MicOff size={11} />}
                      </span>
                    </div>
                  )}
                  {videoPeersHere.map((id) => (
                    <div key={id} className="mp-tile">
                      <canvas
                        className="mp-tile-media"
                        ref={(el) => attachCanvas(videoSinkId(activeKey, id), el)}
                      />
                      <span className="mp-tile-name">{nameFor(id)}</span>
                    </div>
                  ))}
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
                {startIndex > 0 && (
                  <button
                    type="button"
                    className="mp-earlier"
                    onClick={() => setVisibleCount((count) => count + PAGE_SIZE)}
                  >
                    {t("message.load_earlier")}
                  </button>
                )}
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
                          className={`mp-icon-btn${call.camera ? " is-on" : ""}`}
                          onClick={toggleCamera}
                          aria-pressed={call.camera}
                          title={call.camera ? t("message.camera_off") : t("message.camera_on")}
                          aria-label={call.camera ? t("message.camera_off") : t("message.camera_on")}
                        >
                          {call.camera ? <Camera size={16} /> : <CameraOff size={16} />}
                        </button>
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

              {replyTo && (
                <div className="mp-reply-bar">
                  <Reply size={13} className="mp-reply-bar-icon" />
                  <div className="mp-reply-bar-copy">
                    <span className="mp-reply-bar-author">
                      {isZh ? `引用 ${replyTo.from}` : `Replying to ${replyTo.from}`}
                    </span>
                    <span className="mp-reply-bar-text">{replyTo.text}</span>
                  </div>
                  <button
                    type="button"
                    className="mp-reply-bar-close"
                    onClick={() => setReplyTo(null)}
                    aria-label={isZh ? "取消引用" : "Cancel reply"}
                  >
                    <X size={14} />
                  </button>
                </div>
              )}

              {isSelfMutedHere && (
                <div className="mp-muted-banner" role="status">
                  <VolumeX size={14} />
                  <span>
                    {isZh
                      ? `你已被管理员禁言${activeMuteEntry?.untilMs ? `（剩余约 ${Math.max(1, Math.ceil((activeMuteEntry.untilMs - Date.now()) / 60_000))} 分钟）` : "（永久）"}`
                      : "You are currently muted in this conversation"}
                  </span>
                </div>
              )}

              <footer className="mp-composer">
                <textarea
                  ref={inputRef}
                  className="mp-input"
                  value={draft}
                  rows={1}
                  disabled={isSelfMutedHere}
                  placeholder={isSelfMutedHere ? (isZh ? "当前处于禁言状态…" : "Muted…") : t("message.composer_placeholder")}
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
      {ctxMenu &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            className="mp-ctx-menu"
            style={{
              left: Math.min(ctxMenu.x, window.innerWidth - 210),
              top: Math.min(ctxMenu.y, window.innerHeight - 280),
            }}
            onPointerDown={(e) => e.stopPropagation()}
          >
            {ctxMenu.kind === "message" && (() => {
              const msg = ctxMenu.message;
              const { body } = parseQuotedText(msg.text);
              const mine = msg.from === "self";
              const targetMuted = !mine && isMuteActive(mutes[muteKey(isGroup ? "group" : "direct", activeKey, msg.from)]);
              return (
                <>
                  <button type="button" onClick={() => { setCtxMenu(null); startQuote(msg); }}>
                    <Reply size={14} />
                    <span>{isZh ? "引用回复" : "Reply"}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setCtxMenu(null);
                      void writeClipboardText(body).then(() => notify(t("message.copied"))).catch(() => {});
                    }}
                  >
                    <CopyIcon size={14} />
                    <span>{isZh ? "复制文本" : "Copy text"}</span>
                  </button>
                  {(mine || isNetworkAdmin) && (
                    <button type="button" onClick={() => { setCtxMenu(null); recallMessage(activeKey, msg.id); }}>
                      <RotateCcw size={14} />
                      <span>{isZh ? "撤回消息" : "Recall"}</span>
                    </button>
                  )}
                  <button type="button" onClick={() => { setCtxMenu(null); deleteLocalMessage(activeKey, msg.id); }}>
                    <Trash2 size={14} />
                    <span>{isZh ? "删除本地记录" : "Delete locally"}</span>
                  </button>
                  {isNetworkAdmin && !mine && (
                    <>
                      <div className="mp-ctx-sep" />
                      {targetMuted ? (
                        <button
                          type="button"
                          onClick={() => {
                            setCtxMenu(null);
                            toggleMuteAction(isGroup ? "group" : "direct", activeKey, msg.from, false);
                          }}
                        >
                          <ShieldAlert size={14} />
                          <span>{isZh ? "解除禁言" : "Unmute"}</span>
                        </button>
                      ) : (
                        <>
                          <button
                            type="button"
                            className="is-danger"
                            onClick={() => {
                              setCtxMenu(null);
                              toggleMuteAction(isGroup ? "group" : "direct", activeKey, msg.from, true, 10 * 60_000);
                            }}
                          >
                            <Ban size={14} />
                            <span>{isZh ? "禁言 10 分钟" : "Mute 10 min"}</span>
                          </button>
                          <button
                            type="button"
                            className="is-danger"
                            onClick={() => {
                              setCtxMenu(null);
                              toggleMuteAction(isGroup ? "group" : "direct", activeKey, msg.from, true, 60 * 60_000);
                            }}
                          >
                            <Ban size={14} />
                            <span>{isZh ? "禁言 1 小时" : "Mute 1 hour"}</span>
                          </button>
                          <button
                            type="button"
                            className="is-danger"
                            onClick={() => {
                              setCtxMenu(null);
                              toggleMuteAction(isGroup ? "group" : "direct", activeKey, msg.from, true, null);
                            }}
                          >
                            <VolumeX size={14} />
                            <span>{isZh ? "永久禁言" : "Mute permanently"}</span>
                          </button>
                        </>
                      )}
                    </>
                  )}
                </>
              );
            })()}
            {ctxMenu.kind === "room" && (() => {
              const rk = ctxMenu.convKey;
              const allMuted = isMuteActive(mutes[muteKey("group", rk, "*")]);
              const canEdit = isNetworkAdmin || rooms[rk]?.creator === selfId;
              return (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      setCtxMenu(null);
                      selectConversation(rk);
                      void joinGroupVoice(rk);
                    }}
                  >
                    <Phone size={14} />
                    <span>{isZh ? "发起群语音通话" : "Start group voice"}</span>
                  </button>
                  {canEdit && (
                    <button type="button" onClick={() => { setCtxMenu(null); openEditRoomDialog(rk); }}>
                      <Pencil size={14} />
                      <span>{isZh ? "修改群名称与头像" : "Edit group profile"}</span>
                    </button>
                  )}
                  {isNetworkAdmin && (
                    <>
                      <div className="mp-ctx-sep" />
                      <button
                        type="button"
                        className={allMuted ? undefined : "is-danger"}
                        onClick={() => {
                          setCtxMenu(null);
                          toggleMuteAction("group", rk, "*", !allMuted, null);
                        }}
                      >
                        <ShieldAlert size={14} />
                        <span>{allMuted ? (isZh ? "解除全员禁言" : "Unmute all") : (isZh ? "开启全员禁言" : "Mute all")}</span>
                      </button>
                    </>
                  )}
                </>
              );
            })()}
            {ctxMenu.kind === "peer" && (() => {
              const p = ctxMenu.peer;
              const dk = directKey(activeNetwork, p.peer_id);
              const gk = groupKey(activeNetwork);
              const groupMuted = isMuteActive(mutes[muteKey("group", gk, p.peer_id)]);
              const dmMuted = isMuteActive(mutes[muteKey("direct", `dm:${activeNetwork}`, p.peer_id)]);
              return (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      setCtxMenu(null);
                      selectConversation(dk);
                      void startDirectCall(dk, p.peer_id, false);
                    }}
                  >
                    <Phone size={14} />
                    <span>{isZh ? "语音通话" : "Voice call"}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setCtxMenu(null);
                      selectConversation(dk);
                      void startDirectCall(dk, p.peer_id, true);
                    }}
                  >
                    <Video size={14} />
                    <span>{isZh ? "视频通话" : "Video call"}</span>
                  </button>
                  {isNetworkAdmin && (
                    <>
                      <div className="mp-ctx-sep" />
                      <button
                        type="button"
                        className={groupMuted ? undefined : "is-danger"}
                        onClick={() => {
                          setCtxMenu(null);
                          toggleMuteAction("group", gk, p.peer_id, !groupMuted, groupMuted ? null : 60 * 60_000);
                        }}
                      >
                        <Ban size={14} />
                        <span>{groupMuted ? (isZh ? "解除群聊禁言" : "Unmute in group") : (isZh ? "群聊禁言 (1小时)" : "Mute in group (1h)")}</span>
                      </button>
                      <button
                        type="button"
                        className={dmMuted ? undefined : "is-danger"}
                        onClick={() => {
                          setCtxMenu(null);
                          toggleMuteAction("direct", dk, p.peer_id, !dmMuted, dmMuted ? null : 60 * 60_000);
                        }}
                      >
                        <VolumeX size={14} />
                        <span>{dmMuted ? (isZh ? "解除私聊禁言" : "Unmute DM") : (isZh ? "私聊禁言 (1小时)" : "Mute DM (1h)")}</span>
                      </button>
                    </>
                  )}
                </>
              );
            })()}
          </div>,
          document.body,
        )}

      {roomDialog &&
        typeof document !== "undefined" &&
        createPortal(
          <div className="mp-modal-backdrop" onPointerDown={() => setRoomDialog(null)}>
            <div className="mp-modal" onPointerDown={(e) => e.stopPropagation()}>
              <div className="mp-modal-head">
                <h4>
                  {roomDialog.mode === "create"
                    ? isZh ? "新建群聊" : "Create group"
                    : isZh ? "修改群名称与头像" : "Edit group profile"}
                </h4>
                <button type="button" className="mp-icon-btn" onClick={() => setRoomDialog(null)}>
                  <X size={16} />
                </button>
              </div>
              <div className="mp-modal-body">
                <div className="mp-modal-avatar-preview">
                  {renderRoomAvatar(roomDraftAvatar, 22)}
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={() => roomAvatarInputRef.current?.click()}
                  >
                    {isZh ? "上传自定义头像" : "Upload custom avatar"}
                  </button>
                  {roomDraftAvatar && (
                    <button
                      type="button"
                      className="secondary-button"
                      onClick={() => setRoomDraftAvatar("")}
                    >
                      {isZh ? "使用成员拼接头像" : "Use member collage"}
                    </button>
                  )}
                  <input
                    ref={roomAvatarInputRef}
                    type="file"
                    accept="image/*"
                    hidden
                    onChange={handleRoomAvatarUpload}
                  />
                </div>
                <label className="mp-modal-field">
                  <span>{isZh ? "群聊名称" : "Group name"}</span>
                  <input
                    type="text"
                    value={roomDraftName}
                    maxLength={40}
                    autoFocus
                    placeholder={isZh ? "输入群聊名称…" : "Enter group name…"}
                    onChange={(e) => setRoomDraftName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") submitRoomDialog();
                    }}
                  />
                </label>
              </div>
              <div className="mp-modal-foot">
                <button type="button" className="secondary-button" onClick={() => setRoomDialog(null)}>
                  {isZh ? "取消" : "Cancel"}
                </button>
                <button
                  type="button"
                  className="primary-button"
                  disabled={!roomDraftName.trim()}
                  onClick={submitRoomDialog}
                >
                  {roomDialog.mode === "create" ? (isZh ? "创建群聊" : "Create") : (isZh ? "保存修改" : "Save")}
                </button>
              </div>
            </div>
          </div>,
          document.body,
        )}

      {((call && call.phase === "incoming" && !active) || (incomingGroupCall && !call)) &&
      typeof document !== "undefined"
        ? createPortal(
            <div className="mp-incoming-toast" role="alertdialog" aria-live="assertive">
              <div className="mp-incoming-toast-pulse">
                <Phone size={20} />
              </div>
              <div className="mp-incoming-toast-copy">
                <strong>
                  {call && call.phase === "incoming"
                    ? peerLabel(call.peer)
                    : `${incomingGroupCall!.network} · ${peerLabel(incomingGroupCall!.from)}`}
                </strong>
                <span>
                  {call && call.phase === "incoming"
                    ? isZh
                      ? call.video
                        ? "视频通话来电中…"
                        : "语音通话来电中…"
                      : call.video
                        ? "Incoming video call…"
                        : "Incoming voice call…"
                    : isZh
                      ? "发起了群组语音通话…"
                      : "Started a group voice call…"}
                </span>
              </div>
              <div className="mp-incoming-toast-actions">
                <button
                  type="button"
                  className="mp-incoming-toast-accept"
                  onClick={() => {
                    if (call && call.phase === "incoming") {
                      onOpenMessages?.();
                      selectConversation(call.conv);
                      void acceptCall();
                    } else if (incomingGroupCall) {
                      const targetConv = incomingGroupCall.conv;
                      stopRing();
                      setIncomingGroupCall(null);
                      onOpenMessages?.();
                      selectConversation(targetConv);
                      void joinGroupVoice(targetConv);
                    }
                  }}
                >
                  <Phone size={16} />
                  <span>{isZh ? "接听" : "Answer"}</span>
                </button>
                <button
                  type="button"
                  className="mp-incoming-toast-decline"
                  onClick={() => {
                    if (call && call.phase === "incoming") {
                      endCall(KIND_CALL_DECLINE);
                    } else {
                      stopRing();
                      setIncomingGroupCall(null);
                    }
                  }}
                >
                  <PhoneOff size={16} />
                  <span>{isZh ? "挂断" : "Decline"}</span>
                </button>
              </div>
            </div>,
            document.body,
          )
        : null}
    </div>
  );
}
