import * as Dialog from "@radix-ui/react-dialog";
import { Select } from "./select";
import { writeClipboardText } from "../clipboard";
import {
  AlertTriangle,
  Archive,
  ArrowDownToLine,
  ArrowLeft,
  ArrowLeftRight,
  ArrowRight,
  ArrowUp,
  ArrowUpDown,
  ArrowUpFromLine,
  Check,
  Copy,
  Eye,
  File as FileIcon,
  FileCode,
  FileImage,
  FileText,
  Film,
  Folder,
  FolderPlus,
  FolderOpen,
  HardDrive,
  Info,
  LayoutGrid,
  List,
  LoaderCircle,
  Music,
  Pause,
  Pencil,
  Play,
  RefreshCw,
  Search,
  Server,
  Trash2,
  Upload,
  Users,
  X,
  Zap,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type JSX,
} from "react";
import type { NodeSnapshot } from "../../../contracts/typescript/node-contract-v1";
import {
  AuthenticationError,
  HttpError,
  apiRequest,
  requestJson,
} from "../api/client";
import { label } from "../contract/invariants";
import { tr } from "../i18n";
import "../files-page.css";

const FILE_TARGETS_PATH = "/api/v1/file/targets";
const FILE_DIRECTORY_PATH = "/api/v1/file/directory";
const FILE_TRANSFERS_PATH = "/api/v1/file/transfers";
const FILE_UPLOADS_PATH = "/api/v1/file/uploads";
const FILE_DOWNLOADS_PATH = "/api/v1/file/downloads";
const FILE_OPERATIONS_PATH = "/api/v1/file/operations";
const DIRECTORY_PAGE_LIMIT = 100;
const MAX_WEB_FILE_BYTES = 1024 * 1024 * 1024;
const ACTIVE_TRANSFER_POLL_MS = 750;
const IDLE_TRANSFER_POLL_MS = 2_000;

type FilePeerTarget = {
  peer: string;
  network_id: string;
  network_name: string;
  share_id: string;
};

type FileDirectoryEntry = {
  path: string;
  is_directory: boolean;
  size: number;
  modified_at_unix_ms?: number | null;
};

type FileVersion = {
  content_hash: string;
  size: number;
  revision: number;
};

type FileOperation =
  | { kind: "read_version"; path: string }
  | { kind: "create_directory"; path: string }
  | { kind: "rename"; source: string; destination: string }
  | { kind: "delete"; path: string; is_directory: boolean; expected_version: FileVersion };

type FileOperationResult =
  | { kind: "version"; version: FileVersion }
  | { kind: "completed" };

type FileOperationDialog =
  | { kind: "create_directory" }
  | { kind: "rename"; entry: FileDirectoryEntry; target: FilePeerTarget }
  | { kind: "delete"; entry: FileDirectoryEntry; target: FilePeerTarget };

type FileDirectoryListing = {
  entries: FileDirectoryEntry[];
  next_cursor?: string | null;
  truncated: boolean;
};

type FileTransferDirection = "upload" | "download";
type FileTransferState =
  | "queued"
  | "active"
  | "paused"
  | "verifying"
  | "completed"
  | "failed"
  | "cancelled"
  | "expired";

type FileTransferStatus = {
  transfer_id: string;
  operation_id: string;
  direction: FileTransferDirection;
  state: FileTransferState;
  transferred_bytes: number;
  total_bytes: number;
  received_chunks: number;
  total_chunks: number;
  error_code?: string | null;
  failure_kind?: string | null;
  updated_at_unix_ms: number;
};

type StartedFileTransfer = {
  transfer_id: string;
  operation_id: string;
  size_bytes: number;
};

type PendingDownload = {
  token: string;
  transfer_id: string;
  operation_id: string;
  expires_at_unix_ms: number;
};

type FileCategory = "all" | "folder" | "image" | "doc" | "media" | "archive";
type FileViewMode = "list" | "grid";
type FileSortBy = "name" | "size" | "modified";
type FileSortDir = "asc" | "desc";
type FileContextMenuState = {
  x: number;
  y: number;
  row: MergedFileRow | null;
};
type FilePreviewState = {
  row: MergedFileRow;
  kind: "image" | "text" | "video" | "audio";
  loading: boolean;
  url?: string;
  text?: string;
  error?: string;
};

const IMAGE_EXTS = new Set(["png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico", "avif"]);
const VIDEO_EXTS = new Set(["mp4", "webm", "mov", "mkv", "avi", "m4v"]);
const AUDIO_EXTS = new Set(["mp3", "wav", "ogg", "flac", "aac", "m4a", "opus"]);
const CODE_EXTS = new Set(["ts", "tsx", "js", "jsx", "rs", "py", "go", "c", "cpp", "h", "java", "sh", "bash", "zsh", "json", "yaml", "yml", "toml", "xml", "html", "css", "sql", "rs"]);
const DOC_EXTS = new Set(["txt", "md", "markdown", "log", "csv", "ini", "conf", "cfg", "env", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx"]);
const ARCHIVE_EXTS = new Set(["zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar", "zst"]);

function fileExt(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

function classifyFile(row: MergedFileRow): Exclude<FileCategory, "all"> | "other" {
  if (row.isDirectory) return "folder";
  const ext = fileExt(row.name);
  if (IMAGE_EXTS.has(ext)) return "image";
  if (VIDEO_EXTS.has(ext) || AUDIO_EXTS.has(ext)) return "media";
  if (CODE_EXTS.has(ext) || DOC_EXTS.has(ext)) return "doc";
  if (ARCHIVE_EXTS.has(ext)) return "archive";
  return "other";
}

function previewKindOf(name: string): FilePreviewState["kind"] | null {
  const ext = fileExt(name);
  if (IMAGE_EXTS.has(ext)) return "image";
  if (VIDEO_EXTS.has(ext)) return "video";
  if (AUDIO_EXTS.has(ext)) return "audio";
  if (CODE_EXTS.has(ext) || ["txt", "md", "markdown", "log", "csv", "ini", "conf", "cfg", "env"].includes(ext)) {
    return "text";
  }
  return null;
}

function renderFileTypeIcon(row: MergedFileRow, size = 16): JSX.Element {
  if (row.isDirectory) return <Folder size={size} className="fp-ico is-folder" />;
  const ext = fileExt(row.name);
  if (IMAGE_EXTS.has(ext)) return <FileImage size={size} className="fp-ico is-image" />;
  if (VIDEO_EXTS.has(ext)) return <Film size={size} className="fp-ico is-video" />;
  if (AUDIO_EXTS.has(ext)) return <Music size={size} className="fp-ico is-audio" />;
  if (CODE_EXTS.has(ext)) return <FileCode size={size} className="fp-ico is-code" />;
  if (DOC_EXTS.has(ext)) return <FileText size={size} className="fp-ico is-doc" />;
  if (ARCHIVE_EXTS.has(ext)) return <Archive size={size} className="fp-ico is-archive" />;
  return <FileIcon size={size} className="fp-ico is-other" />;
}

type FileError = {
  titleKey: string;
  detail: string;
};

type LoadState = "idle" | "loading" | "ready" | "error";

type TargetDirectoryState = {
  listing: FileDirectoryListing | null;
  error: FileError | null;
};

/** Unified row across every shared directory in the selected network. */
type MergedFileRow = {
  key: string;
  path: string;
  name: string;
  isDirectory: boolean;
  size: number;
  modifiedAt: number | null;
  sources: FilePeerTarget[];
};

/** Locally remembered origin for a transfer, keyed by operation_id. */
type TransferOrigin = {
  direction: FileTransferDirection;
  path: string;
  peer: string;
};

export type FilesPageProps = {
  snapshot: NodeSnapshot;
  locale: Locale;
  selectedNetwork: string;
  networkScope?: string | { name: string };
};

function targetKey(target: FilePeerTarget): string {
  return `${target.network_id}\u0000${target.peer}\u0000${target.share_id}`;
}

function entryName(path: string): string {
  return path.split("/").at(-1) ?? path;
}

function childPath(directory: string, name: string): string | null {
  if (
    !name ||
    name === "." ||
    name === ".." ||
    /[\\/:]/.test(name) ||
    name.endsWith(".") ||
    name.endsWith(" ") ||
    [...name].some((character) => {
      const code = character.codePointAt(0) ?? 0;
      return code < 0x20 || code === 0x7f;
    })
  ) {
    return null;
  }
  return directory ? `${directory}/${name}` : name;
}

function pathSegments(path: string): Array<{ name: string; path: string }> {
  const segments: Array<{ name: string; path: string }> = [];
  let current = "";
  for (const name of path.split("/").filter(Boolean)) {
    current = current ? `${current}/${name}` : name;
    segments.push({ name, path: current });
  }
  return segments;
}

function formatBytes(locale: Locale, value: number): string {
  try {
    return window.FuckIPV6I18n?.formatBytes(locale, value) ?? `${value} B`;
  } catch {
    return `${value} B`;
  }
}

function shortTime(unixMs: number): string {
  const d = new Date(unixMs);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  const sameYear = d.getFullYear() === new Date().getFullYear();
  return `${sameYear ? "" : `${d.getFullYear()}-`}${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function formatTimestamp(locale: Locale, unixMs: number): string {
  try {
    return (
      window.FuckIPV6I18n?.formatTimestamp(locale, unixMs) ??
      new Date(unixMs).toISOString()
    );
  } catch {
    return new Date(unixMs).toISOString();
  }
}

function transferStateKey(state: FileTransferState): string {
  return `file.page.transfer.state.${state}`;
}

function transferStateTone(state: FileTransferState): string {
  if (state === "completed") return "good";
  if (state === "failed" || state === "expired") return "bad";
  if (state === "active" || state === "queued" || state === "verifying") {
    return "warn";
  }
  return "neutral";
}

function transferProgress(status: FileTransferStatus): number {
  if (status.total_bytes > 0) {
    return Math.min(100, (status.transferred_bytes / status.total_bytes) * 100);
  }
  return status.state === "completed" ? 100 : 0;
}

function isActiveTransfer(status: FileTransferStatus): boolean {
  return !["completed", "failed", "cancelled", "expired"].includes(
    status.state,
  );
}

/** Two-letter avatar initials for a node display name. */
function initialsOf(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) return "?";
  if (/[㐀-䶿一-鿿぀-ヿ]/.test(trimmed)) {
    return [...trimmed].slice(0, 2).join("");
  }
  const words = trimmed.split(/[\s._\-/]+/).filter(Boolean);
  if (words.length >= 2) {
    return (words[0][0] + words[1][0]).toUpperCase();
  }
  return trimmed.slice(0, 2).toUpperCase();
}

function fileError(locale: Locale, error: unknown): FileError {
  if (
    error instanceof AuthenticationError ||
    (error instanceof HttpError && error.status === 401)
  ) {
    return {
      titleKey: "file.page.error.permission",
      detail: label(locale, "file.page.error.permission_detail"),
    };
  }
  if (error instanceof HttpError) {
    const fileErrorCode = error.payload?.problem?.params?.file_error_code;
    if (["file_version_mismatch", "file_delete_version_mismatch"].includes(fileErrorCode ?? "")) {
      return {
        titleKey: "file.page.error.version_mismatch",
        detail: label(locale, "file.page.error.version_mismatch_detail"),
      };
    }
    if (fileErrorCode === "file_directory_not_empty") {
      return {
        titleKey: "file.page.error.directory_not_empty",
        detail: label(locale, "file.page.error.directory_not_empty_detail"),
      };
    }
    if (fileErrorCode === "file_target_exists") {
      return {
        titleKey: "file.page.error.target_exists",
        detail: label(locale, "file.page.error.target_exists_detail"),
      };
    }
    if (error.status === 409) {
      return {
        titleKey: "file.page.error.conflict",
        detail: label(locale, "file.page.error.conflict_detail"),
      };
    }
    if (error.status === 403) {
      return {
        titleKey: "file.page.error.permission",
        detail: label(locale, "file.page.error.permission_detail"),
      };
    }
    if (error.status === 422) {
      return {
        titleKey: "file.page.error.unsupported",
        detail: label(locale, "file.page.error.unsupported_detail"),
      };
    }
    if (error.status === 429) {
      return {
        titleKey: "file.page.error.rate_limited",
        detail: label(locale, "file.page.error.rate_limited_detail"),
      };
    }
    if (error.status === 503 || error.status === 504) {
      return {
        titleKey: "file.page.error.unavailable",
        detail: label(locale, "file.page.error.unavailable_detail"),
      };
    }
  }
  return {
    titleKey: "file.page.error.generic",
    detail: label(locale, "common.operation_failed_generic"),
  };
}

function parseTargets(payload: unknown): FilePeerTarget[] {
  if (!Array.isArray(payload))
    throw new Error("File targets response is not an array");
  return payload.map((value) => {
    if (typeof value !== "object" || value === null) {
      throw new Error("File target is invalid");
    }
    const target = value as Record<string, unknown>;
    if (
      typeof target.peer !== "string" ||
      typeof target.network_id !== "string" ||
      typeof target.network_name !== "string" ||
      typeof target.share_id !== "string"
    ) {
      throw new Error("File target fields are invalid");
    }
    return {
      peer: target.peer,
      network_id: target.network_id,
      network_name: target.network_name,
      share_id: target.share_id,
    };
  });
}

function parseDirectory(payload: unknown): FileDirectoryListing {
  if (typeof payload !== "object" || payload === null) {
    throw new Error("File directory response is invalid");
  }
  const value = payload as Record<string, unknown>;
  if (!Array.isArray(value.entries) || typeof value.truncated !== "boolean") {
    throw new Error("File directory fields are invalid");
  }
  const entries = value.entries.map((entry) => {
    if (typeof entry !== "object" || entry === null) {
      throw new Error("File directory entry is invalid");
    }
    const item = entry as Record<string, unknown>;
    if (
      typeof item.path !== "string" ||
      typeof item.is_directory !== "boolean" ||
      typeof item.size !== "number"
    ) {
      throw new Error("File directory entry fields are invalid");
    }
    return {
      path: item.path,
      is_directory: item.is_directory,
      size: item.size,
      modified_at_unix_ms:
        typeof item.modified_at_unix_ms === "number"
          ? item.modified_at_unix_ms
          : null,
    };
  });
  return {
    entries,
    next_cursor:
      typeof value.next_cursor === "string" ? value.next_cursor : null,
    truncated: value.truncated,
  };
}

function parseFileVersion(payload: unknown): FileVersion {
  if (typeof payload !== "object" || payload === null) {
    throw new Error("File version response is invalid");
  }
  const value = payload as Record<string, unknown>;
  if (
    typeof value.content_hash !== "string" ||
    typeof value.size !== "number" ||
    typeof value.revision !== "number"
  ) {
    throw new Error("File version fields are invalid");
  }
  return {
    content_hash: value.content_hash,
    size: value.size,
    revision: value.revision,
  };
}

function parseFileOperationResult(payload: unknown): FileOperationResult {
  if (typeof payload !== "object" || payload === null) {
    throw new Error("File operation response is invalid");
  }
  const value = payload as Record<string, unknown>;
  if (value.kind === "completed") return { kind: "completed" };
  if (value.kind === "version") {
    return { kind: "version", version: parseFileVersion(value.version) };
  }
  throw new Error("File operation response kind is invalid");
}

function parseTransfers(payload: unknown): FileTransferStatus[] {
  if (!Array.isArray(payload))
    throw new Error("File transfers response is not an array");
  return payload.map((entry) => {
    if (typeof entry !== "object" || entry === null) {
      throw new Error("File transfer is invalid");
    }
    const value = entry as Record<string, unknown>;
    if (
      typeof value.transfer_id !== "string" ||
      typeof value.operation_id !== "string" ||
      !["upload", "download"].includes(String(value.direction)) ||
      typeof value.state !== "string" ||
      typeof value.transferred_bytes !== "number" ||
      typeof value.total_bytes !== "number" ||
      typeof value.received_chunks !== "number" ||
      typeof value.total_chunks !== "number" ||
      typeof value.updated_at_unix_ms !== "number"
    ) {
      throw new Error("File transfer fields are invalid");
    }
    return {
      transfer_id: value.transfer_id,
      operation_id: value.operation_id,
      direction: value.direction as FileTransferDirection,
      state: value.state as FileTransferState,
      transferred_bytes: value.transferred_bytes,
      total_bytes: value.total_bytes,
      received_chunks: value.received_chunks,
      total_chunks: value.total_chunks,
      error_code:
        typeof value.error_code === "string" ? value.error_code : null,
      failure_kind:
        typeof value.failure_kind === "string" ? value.failure_kind : null,
      updated_at_unix_ms: value.updated_at_unix_ms,
    };
  });
}

function targetQuery(target: FilePeerTarget): URLSearchParams {
  return new URLSearchParams({
    peer: target.peer,
    network_id: target.network_id,
    share_id: target.share_id,
  });
}

function newDownloadAnchor(url: string, filename: string): HTMLAnchorElement {
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  anchor.hidden = true;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  return anchor;
}

export function FilesPage({
  snapshot,
  locale,
  selectedNetwork,
  networkScope,
}: FilesPageProps): JSX.Element {
  const networkScopeId = typeof networkScope === "string" ? networkScope : undefined;
  const networkScopeName = typeof networkScope === "object" ? networkScope.name : undefined;
  const restricted = Boolean(networkScopeId || networkScopeName);
  const [targets, setTargets] = useState<FilePeerTarget[]>([]);
  const [targetsState, setTargetsState] = useState<LoadState>("loading");
  const [targetsError, setTargetsError] = useState<FileError | null>(null);
  const [activeNetwork, setActiveNetwork] = useState("");
  const [directoryPath, setDirectoryPath] = useState("");
  const [directoryFilter, setDirectoryFilter] = useState("");
  const [dirMap, setDirMap] = useState<Record<string, TargetDirectoryState>>({});
  const [directoryState, setDirectoryState] = useState<LoadState>("idle");
  const [directoryError, setDirectoryError] = useState<FileError | null>(null);
  const [directoryRefresh, setDirectoryRefresh] = useState(0);
  const [loadingMore, setLoadingMore] = useState(false);
  const pagination = useRef<AbortController | null>(null);
  const [transfers, setTransfers] = useState<FileTransferStatus[]>([]);
  const [transfersState, setTransfersState] = useState<LoadState>("idle");
  const [transfersError, setTransfersError] = useState<FileError | null>(null);
  const [transferRefresh, setTransferRefresh] = useState(0);
  const [controlBusy, setControlBusy] = useState<string | null>(null);
  const [transfersOpen, setTransfersOpen] = useState(false);
  const [uploadTargetKeyState, setUploadTargetKeyState] = useState("");
  const [uploading, setUploading] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<FileError | null>(null);
  const [downloadingPath, setDownloadingPath] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<FileError | null>(null);
  const [operationDialog, setOperationDialog] = useState<FileOperationDialog | null>(null);
  const [operationName, setOperationName] = useState("");
  const [operationBusy, setOperationBusy] = useState(false);
  const [operationError, setOperationError] = useState<FileError | null>(null);
  const [operationNotice, setOperationNotice] = useState<string | null>(null);
  const uploadInputRef = useRef<HTMLInputElement>(null);
  const speedRef = useRef(new Map<string, { bytes: number; at: number; speed: number | null }>());
  const transferOriginRef = useRef(new Map<string, TransferOrigin>());

  const localFileState =
    snapshot.file_capability?.state ??
    snapshot.capabilities?.capabilities.find(
      (capability) => capability.kind === "file",
    )?.state ??
    "unknown";

  const loadTargets = useCallback(
    async (signal: AbortSignal) => {
      setTargetsState("loading");
      setTargetsError(null);
      try {
        const payload = await apiRequest<unknown>(FILE_TARGETS_PATH, {
          signal,
        });
        if (signal.aborted) return;
        const nextTargets = parseTargets(payload).filter((target) => networkScopeId
          ? target.network_id === networkScopeId : !networkScopeName || target.network_name === networkScopeName);
        setTargets(nextTargets);
        setActiveNetwork((current) => {
          const names = new Set(nextTargets.map((target) => target.network_name));
          if (names.has(current)) return current;
          const preferred = nextTargets.find(
            (target) =>
              target.network_name === selectedNetwork ||
              target.network_id === selectedNetwork,
          );
          return (preferred ?? nextTargets[0])?.network_name ?? "";
        });
        setTargetsState("ready");
      } catch (error) {
        if (signal.aborted) return;
        setTargets([]);
        setActiveNetwork("");
        setTargetsError(fileError(locale, error));
        setTargetsState("error");
      }
    },
    [locale, networkScopeId, networkScopeName, selectedNetwork],
  );

  useEffect(() => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void loadTargets(controller.signal);
    }, 0);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [loadTargets]);

  const networkNames = useMemo(
    () => [...new Set(targets.map((target) => target.network_name))],
    [targets],
  );
  const effectiveNetwork =
    activeNetwork && networkNames.includes(activeNetwork)
      ? activeNetwork
      : networkNames[0] ?? "";
  const networkTargets = useMemo(
    () => targets.filter((target) => target.network_name === effectiveNetwork),
    [targets, effectiveNetwork],
  );
  const networkIdForDisplay = useMemo(() => {
    const first = targets.find(
      (target) => target.network_name === effectiveNetwork,
    );
    return first?.network_id ?? "";
  }, [targets, effectiveNetwork]);

  const peerLabel = useCallback(
    (target: FilePeerTarget) => {
      // 名称优先：拓扑自报名 → peer 自报名 → 成员表报名，最后才退回地址，
      // 避免文件列表把 IP 当成节点名铺出来。
      const named =
        snapshot.topology?.nodes.find(
          (node) =>
            node.node_id === target.peer || node.node_id === `node_${target.peer}`,
        )?.display_name?.trim() ||
        snapshot.peers.find((peer) => peer.peer_id === target.peer)?.display_name?.trim() ||
        snapshot.memberships?.find(
          (member) => member.node_id === target.peer,
        )?.display_name?.trim();
      if (named) return named;
      const peer = snapshot.peers.find((item) => item.peer_id === target.peer);
      return (
        peer?.virtual_ipv4 ||
        peer?.virtual_ipv6 ||
        label(locale, "file.page.target.unknown_peer")
      );
    },
    [locale, snapshot],
  );

  const shareSuffix = useCallback(
    (target: FilePeerTarget) =>
      networkTargets.filter((item) => item.peer === target.peer).length > 1
        ? ` · ${label(locale, "file.page.target.share_short")} ${target.share_id.slice(0, 8)}`
        : "",
    [locale, networkTargets],
  );

  useEffect(() => {
    if (selectedNetwork && networkNames.includes(selectedNetwork) && selectedNetwork !== activeNetwork) {
      switchNetwork(selectedNetwork);
    }
  }, [selectedNetwork, networkNames]);

  /* Fetch the same directory from every share in the network, then merge. */
  useEffect(() => {
    if (!networkTargets.length) {
      setDirMap({});
      setDirectoryState(targetsState === "loading" ? "loading" : "idle");
      setDirectoryError(null);
      return;
    }
    const controller = new AbortController();
    setDirectoryState("loading");
    setDirectoryError(null);
    const results: Record<string, TargetDirectoryState> = {};
    let settled = 0;
    for (const target of networkTargets) {
      const query = targetQuery(target);
      query.set("path", directoryPath);
      query.set("limit", String(DIRECTORY_PAGE_LIMIT));
      const fetchWithRetry = async (attempt = 0): Promise<unknown> => {
        try {
          return await apiRequest<unknown>(`${FILE_DIRECTORY_PATH}?${query}`, {
            signal: controller.signal,
          });
        } catch (error: unknown) {
          const errObj = error as { payload?: { problem?: { params?: { file_error_code?: string } } } } | null;
          const errCode =
            error instanceof HttpError
              ? errObj?.payload?.problem?.params?.file_error_code
              : undefined;
          // First browse after a reconnect triggers a Secure Session v2 handshake (~200-500ms);
          // retry automatically so the user never sees a transient send failure.
          if (errCode === "file_browse_send_failed" && attempt < 2 && !controller.signal.aborted) {
            await new Promise((resolve) => window.setTimeout(resolve, 900));
            if (!controller.signal.aborted) {
              return fetchWithRetry(attempt + 1);
            }
          }
          throw error;
        }
      };
      fetchWithRetry()
        .then((payload) => {
          results[targetKey(target)] = { listing: parseDirectory(payload), error: null };
        })
        .catch((error: unknown) => {
          if (controller.signal.aborted) return;
          const errObj = error as { payload?: { problem?: { params?: { file_error_code?: string } } } } | null;
          const errCode =
            error instanceof HttpError
              ? errObj?.payload?.problem?.params?.file_error_code
              : undefined;
          if (errCode === "file_capability_disabled") {
            results[targetKey(target)] = {
              listing: { entries: [], next_cursor: null, truncated: false },
              error: null,
            };
          } else {
            results[targetKey(target)] = { listing: null, error: fileError(locale, error) };
          }
        })
        .finally(() => {
          if (controller.signal.aborted) return;
          settled += 1;
          if (settled < networkTargets.length) return;
          const states = Object.values(results);
          const failed = states.filter((state) => state.error !== null);
          setDirMap(results);
          if (states.length > 0 && failed.length === states.length) {
            setDirectoryError(failed[0].error);
            setDirectoryState("error");
          } else {
            setDirectoryError(null);
            setDirectoryState("ready");
          }
        });
    }
    return () => {
      controller.abort();
      pagination.current?.abort();
      pagination.current = null;
    };
  }, [directoryPath, directoryRefresh, locale, networkTargets, targetsState]);

  const loadTransfers = useCallback(
    async (signal: AbortSignal) => {
      try {
        const payload = await apiRequest<unknown>(FILE_TRANSFERS_PATH, {
          signal,
        });
        const next = parseTransfers(payload);
        setTransfers(next);
        setTransfersState("ready");
        setTransfersError(null);
        return next;
      } catch (error) {
        if (signal.aborted) throw error;
        setTransfersError(fileError(locale, error));
        setTransfersState("error");
        throw error;
      }
    },
    [locale],
  );

  useEffect(() => {
    if (restricted) return;
    const controller = new AbortController();
    let timer: number | null = null;
    let stopped = false;
    const poll = async () => {
      let next: FileTransferStatus[] | null = null;
      try {
        next = await loadTransfers(controller.signal);
      } catch {
        // Keep the stable error state visible and retry without spamming.
      }
      if (stopped) return;
      const delay = next?.some(isActiveTransfer)
        ? ACTIVE_TRANSFER_POLL_MS
        : IDLE_TRANSFER_POLL_MS;
      timer = window.setTimeout(() => void poll(), delay);
    };
    void poll();
    return () => {
      stopped = true;
      controller.abort();
      if (timer !== null) window.clearTimeout(timer);
    };
  }, [loadTransfers, restricted, transferRefresh]);

  /* Sample-based speed estimate; resets when transfers disappear. */
  useEffect(() => {
    const now = Date.now();
    const samples = speedRef.current;
    const live = new Set<string>();
    for (const status of transfers) {
      const id = `${status.transfer_id}\u0000${status.operation_id}`;
      live.add(id);
      const previous = samples.get(id);
      if (previous && now > previous.at && isActiveTransfer(status)) {
        const elapsed = (now - previous.at) / 1000;
        const delta = status.transferred_bytes - previous.bytes;
        const speed =
          elapsed > 0 && delta >= 0 ? delta / elapsed : previous.speed;
        samples.set(id, { bytes: status.transferred_bytes, at: now, speed });
      } else if (!previous) {
        samples.set(id, { bytes: status.transferred_bytes, at: now, speed: null });
      }
    }
    for (const id of [...samples.keys()]) {
      if (!live.has(id)) samples.delete(id);
    }
  }, [transfers]);

  const [viewMode, setViewMode] = useState<FileViewMode>("list");
  const [sortBy, setSortBy] = useState<FileSortBy>("name");
  const [sortDir, setSortDir] = useState<FileSortDir>("asc");
  const [categoryFilter, setCategoryFilter] = useState<FileCategory>("all");
  const [nodeFilterKey, setNodeFilterKey] = useState<string>("all");
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [ctxMenu, setCtxMenu] = useState<FileContextMenuState | null>(null);
  const [preview, setPreview] = useState<FilePreviewState | null>(null);
  const [propsRow, setPropsRow] = useState<MergedFileRow | null>(null);
  const historyRef = useRef<{ stack: string[]; index: number }>({ stack: [""], index: 0 });
  const isZh = locale.startsWith("zh");

  const rows = useMemo<MergedFileRow[]>(() => {
    const merged = new Map<string, MergedFileRow>();
    const activeTargets =
      nodeFilterKey === "all"
        ? networkTargets
        : networkTargets.filter((t) => targetKey(t) === nodeFilterKey);
    for (const target of activeTargets) {
      const listing = dirMap[targetKey(target)]?.listing;
      if (!listing) continue;
      for (const entry of listing.entries) {
        const groupKey = `${entry.is_directory ? "d" : "f"}\u0000${entry.path}\u0000${entry.is_directory ? "" : entry.size}`;
        const existing = merged.get(groupKey);
        if (existing) {
          if (!existing.sources.some(
            (source) =>
              source.peer === target.peer && source.share_id === target.share_id,
          )) {
            existing.sources.push(target);
          }
          continue;
        }
        merged.set(groupKey, {
          key: groupKey,
          path: entry.path,
          name: entryName(entry.path),
          isDirectory: entry.is_directory,
          size: entry.size,
          modifiedAt: entry.modified_at_unix_ms ?? null,
          sources: [target],
        });
      }
    }
    let list = [...merged.values()];
    if (categoryFilter !== "all") {
      list = list.filter((row) => classifyFile(row) === categoryFilter);
    }
    const dirMult = sortDir === "asc" ? 1 : -1;
    list.sort((a, b) => {
      if (a.isDirectory !== b.isDirectory) return a.isDirectory ? -1 : 1;
      if (sortBy === "size") return (a.size - b.size) * dirMult;
      if (sortBy === "modified") return ((a.modifiedAt ?? 0) - (b.modifiedAt ?? 0)) * dirMult;
      return a.name.localeCompare(b.name, locale) * dirMult;
    });
    return list;
  }, [dirMap, locale, networkTargets, nodeFilterKey, categoryFilter, sortBy, sortDir]);

  const navigateDirectory = useCallback((path: string, recordHistory = true) => {
    if (recordHistory) {
      const h = historyRef.current;
      if (h.stack[h.index] !== path) {
        h.stack = h.stack.slice(0, h.index + 1);
        h.stack.push(path);
        h.index = h.stack.length - 1;
      }
    }
    setDirectoryPath(path);
    setDirectoryFilter("");
    setSelectedKeys(new Set());
    setCtxMenu(null);
    setUploadNotice(null);
    setUploadError(null);
    setDownloadError(null);
  }, []);

  const historyBack = () => {
    const h = historyRef.current;
    if (h.index > 0) {
      h.index -= 1;
      navigateDirectory(h.stack[h.index], false);
    }
  };

  const historyForward = () => {
    const h = historyRef.current;
    if (h.index < h.stack.length - 1) {
      h.index += 1;
      navigateDirectory(h.stack[h.index], false);
    }
  };

  const toggleSelect = (key: string) => {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const openPreview = async (row: MergedFileRow) => {
    if (row.isDirectory) {
      navigateDirectory(row.path);
      return;
    }
    const kind = previewKindOf(row.name);
    if (!kind) {
      void downloadRow(row);
      return;
    }
    const target = row.sources[0];
    if (!target) return;
    setPreview({ row, kind, loading: true });
    try {
      const { response, payload } = await requestJson<PendingDownload>(FILE_DOWNLOADS_PATH, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          peer: target.peer,
          network_id: target.network_id,
          share_id: target.share_id,
          path: row.path,
        }),
      });
      if (!response.ok || !payload?.token) {
        throw new HttpError(response.status, null);
      }
      const res = await fetch(`${FILE_DOWNLOADS_PATH}/${encodeURIComponent(payload.token)}`);
      if (!res.ok) throw new HttpError(res.status, null);
      if (kind === "text") {
        const txt = await res.text();
        setPreview({ row, kind, loading: false, text: txt.slice(0, 512 * 1024) });
      } else {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        setPreview({ row, kind, loading: false, url });
      }
    } catch (error) {
      setPreview({
        row,
        kind,
        loading: false,
        error: fileError(locale, error).detail,
      });
    }
  };

  const closePreview = () => {
    if (preview?.url) URL.revokeObjectURL(preview.url);
    setPreview(null);
  };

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

  const switchNetwork = (name: string) => {
    setActiveNetwork(name);
    setNodeFilterKey("all");
    setCategoryFilter("all");
    historyRef.current = { stack: [""], index: 0 };
    setDirectoryPath("");
    setDirectoryFilter("");
    setSelectedKeys(new Set());
    setUploadTargetKeyState("");
    setUploadNotice(null);
    setUploadError(null);
    setDownloadError(null);
  };

  const hasMore = networkTargets.some(
    (target) => dirMap[targetKey(target)]?.listing?.next_cursor,
  );
  const anyTruncated = networkTargets.some(
    (target) => dirMap[targetKey(target)]?.listing?.truncated,
  );

  const loadMore = async () => {
    const pending = networkTargets.filter(
      (target) => dirMap[targetKey(target)]?.listing?.next_cursor,
    );
    if (!pending.length || pagination.current) return;
    const controller = new AbortController();
    pagination.current = controller;
    setLoadingMore(true);
    try {
      const pages = await Promise.all(
        pending.map(async (target) => {
          const query = targetQuery(target);
          query.set("path", directoryPath);
          query.set("limit", String(DIRECTORY_PAGE_LIMIT));
          query.set("cursor", dirMap[targetKey(target)].listing!.next_cursor!);
          const payload = await apiRequest<unknown>(
            `${FILE_DIRECTORY_PATH}?${query}`,
            { signal: controller.signal },
          );
          return [targetKey(target), parseDirectory(payload)] as const;
        }),
      );
      if (controller.signal.aborted) return;
      setDirMap((current) => {
        const next = { ...current };
        for (const [key, page] of pages) {
          const previous = next[key];
          if (!previous?.listing) continue;
          next[key] = {
            ...previous,
            listing: {
              ...page,
              entries: [...previous.listing.entries, ...page.entries],
            },
          };
        }
        return next;
      });
    } catch (error) {
      if (!controller.signal.aborted) {
        setDirectoryError(fileError(locale, error));
      }
    } finally {
      if (pagination.current === controller) {
        pagination.current = null;
        setLoadingMore(false);
      }
    }
  };

  const refreshDirectory = () => {
    setDirectoryRefresh((value) => value + 1);
  };

  const refreshTransfers = () => {
    setTransferRefresh((value) => value + 1);
  };

  const uploadTarget: FilePeerTarget | null =
    networkTargets.find((target) => targetKey(target) === uploadTargetKeyState) ??
    networkTargets[0] ??
    null;

  const uploadFileToNetwork = async (file: File) => {
    const target = uploadTarget;
    if (!target || uploading) return;
    if (file.size > MAX_WEB_FILE_BYTES) {
      setUploadError({
        titleKey: "file.page.error.upload_too_large",
        detail: tr(locale, "file.page.error.upload_too_large_detail", {
          limit: formatBytes(locale, MAX_WEB_FILE_BYTES),
        }),
      });
      return;
    }
    const path = childPath(directoryPath, file.name);
    if (!path) {
      setUploadError({
        titleKey: "file.page.error.invalid_filename",
        detail: label(locale, "file.page.error.invalid_filename_detail"),
      });
      return;
    }
    const query = targetQuery(target);
    query.set("path", path);
    setUploading(true);
    setUploadError(null);
    setUploadNotice(null);
    try {
      const { response, payload } = await requestJson<StartedFileTransfer>(
        `${FILE_UPLOADS_PATH}?${query}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream" },
          body: file,
        },
      );
      if (!response.ok || payload === null) {
        throw new HttpError(response.status, null);
      }
      transferOriginRef.current.set(payload.operation_id, {
        direction: "upload",
        path,
        peer: target.peer,
      });
      setUploadNotice(
        tr(locale, "file.page.upload_started", { name: entryName(path) }),
      );
      if (uploadInputRef.current) uploadInputRef.current.value = "";
      refreshDirectory();
      refreshTransfers();
    } catch (error) {
      setUploadError(fileError(locale, error));
    } finally {
      setUploading(false);
    }
  };

  const onUploadInputChange = (event: ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(event.target.files ?? []);
    setUploadNotice(null);
    setUploadError(null);
    if (files.length > 0) {
      void (async () => {
        for (const file of files) {
          await uploadFileToNetwork(file);
        }
      })();
      if (uploadInputRef.current) uploadInputRef.current.value = "";
    }
  };

  const onTableDrop = (event: DragEvent) => {
    event.preventDefault();
    setDragging(false);
    const files = Array.from(event.dataTransfer.files ?? []);
    if (files.length > 0) {
      void (async () => {
        for (const file of files) {
          await uploadFileToNetwork(file);
        }
      })();
    }
  };

  const sendFileOperation = async (
    target: FilePeerTarget,
    operation: FileOperation,
  ): Promise<FileOperationResult> => {
    const result = await apiRequest<unknown>(FILE_OPERATIONS_PATH, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        peer: target.peer,
        network_id: target.network_id,
        share_id: target.share_id,
        operation,
      }),
    });
    return parseFileOperationResult(result);
  };

  const openOperationDialog = (dialog: FileOperationDialog) => {
    setOperationDialog(dialog);
    setOperationName(dialog.kind === "rename" ? entryName(dialog.entry.path) : "");
    setOperationError(null);
    setOperationNotice(null);
  };

  const deleteEntry = async (entry: FileDirectoryEntry, target: FilePeerTarget) => {
    if (operationBusy) return;
    setOperationBusy(true);
    setOperationError(null);
    setOperationNotice(null);
    try {
      const result = await sendFileOperation(target, { kind: "read_version", path: entry.path });
      if (result.kind !== "version") throw new Error("File version is missing");
      await sendFileOperation(target, {
        kind: "delete",
        path: entry.path,
        is_directory: entry.is_directory,
        expected_version: result.version,
      });
      setOperationNotice(tr(locale, "file.page.operation.deleted", { name: entryName(entry.path) }));
      refreshDirectory();
    } catch (error) {
      const failure = fileError(locale, error);
      setOperationNotice(failure.detail);
    } finally {
      setOperationBusy(false);
    }
  };

  const submitFileOperation = async () => {
    if (!operationDialog || operationBusy) return;
    const target = operationDialog.kind === "create_directory" ? uploadTarget : operationDialog.target;
    if (!target) return;
    setOperationBusy(true);
    setOperationError(null);
    setOperationNotice(null);
    try {
      if (operationDialog.kind === "create_directory") {
        const path = childPath(directoryPath, operationName.trim());
        if (!path) throw new Error("invalid_file_name");
        await sendFileOperation(target, { kind: "create_directory", path });
        setOperationNotice(tr(locale, "file.page.operation.created", { name: entryName(path) }));
      } else if (operationDialog.kind === "rename") {
        const name = operationName.trim();
        const destination = childPath(directoryPath, name);
        if (!destination) throw new Error("invalid_file_name");
        if (destination === operationDialog.entry.path) {
          setOperationDialog(null);
          return;
        }
        await sendFileOperation(target, {
          kind: "rename",
          source: operationDialog.entry.path,
          destination,
        });
        setOperationNotice(tr(locale, "file.page.operation.renamed", {
          from: entryName(operationDialog.entry.path),
          to: entryName(destination),
        }));
      } else {
        const result = await sendFileOperation(target, {
          kind: "read_version",
          path: operationDialog.entry.path,
        });
        if (result.kind !== "version") throw new Error("File version is missing");
        await sendFileOperation(target, {
          kind: "delete",
          path: operationDialog.entry.path,
          is_directory: operationDialog.entry.is_directory,
          expected_version: result.version,
        });
        setOperationNotice(tr(locale, "file.page.operation.deleted", {
          name: entryName(operationDialog.entry.path),
        }));
      }
      setOperationDialog(null);
      setOperationName("");
      refreshDirectory();
    } catch (error) {
      if (error instanceof Error && error.message === "invalid_file_name") {
        setOperationError({
          titleKey: "file.page.error.invalid_filename",
          detail: label(locale, "file.page.error.invalid_filename_detail"),
        });
      } else {
        setOperationError(fileError(locale, error));
      }
    } finally {
      setOperationBusy(false);
    }
  };

  const downloadRow = async (row: MergedFileRow) => {
    const target = row.sources[0];
    if (!target || row.isDirectory || downloadingPath) return;
    if (row.size > MAX_WEB_FILE_BYTES) {
      setDownloadError({
        titleKey: "file.page.error.download_too_large",
        detail: tr(locale, "file.page.error.download_too_large_detail", {
          limit: formatBytes(locale, MAX_WEB_FILE_BYTES),
        }),
      });
      return;
    }
    setDownloadingPath(row.path);
    setDownloadError(null);
    try {
      const pending = await apiRequest<PendingDownload>(FILE_DOWNLOADS_PATH, {
        method: "POST",
        body: JSON.stringify({
          peer: target.peer,
          network_id: target.network_id,
          share_id: target.share_id,
          path: row.path,
        }),
      });
      transferOriginRef.current.set(pending.operation_id, {
        direction: "download",
        path: row.path,
        peer: target.peer,
      });
      newDownloadAnchor(
        `${FILE_DOWNLOADS_PATH}/${encodeURIComponent(pending.token)}`,
        row.name,
      );
      refreshTransfers();
    } catch (error) {
      setDownloadError(fileError(locale, error));
    } finally {
      setDownloadingPath(null);
    }
  };

  const controlTransfer = async (
    status: FileTransferStatus,
    operation: "pause" | "resume" | "cancel",
  ) => {
    const key = `${status.transfer_id}\u0000${status.operation_id}\u0000${operation}`;
    if (controlBusy) return;
    setControlBusy(key);
    setTransfersError(null);
    try {
      const suffix = operation === "cancel" ? "" : `/${operation}`;
      await apiRequest<{ status: string }>(
        `${FILE_TRANSFERS_PATH}/${encodeURIComponent(status.transfer_id)}/${encodeURIComponent(status.operation_id)}${suffix}`,
        { method: operation === "cancel" ? "DELETE" : "POST" },
      );
      refreshTransfers();
    } catch (error) {
      setTransfersError(fileError(locale, error));
    } finally {
      setControlBusy(null);
    }
  };

  const segments = pathSegments(directoryPath);
  const filter = directoryFilter.trim().toLocaleLowerCase(locale);
  const visibleRows = filter
    ? rows.filter((row) => row.name.toLocaleLowerCase(locale).includes(filter))
    : rows;
  const activeTransfers = transfers.filter(isActiveTransfer).length;
  const targetsLoading = targetsState === "loading";
  const tableBusy =
    targetsLoading ||
    (directoryState === "loading" && Object.keys(dirMap).length === 0);
  const singlePeerShares =
    networkTargets.length > 0 &&
    new Set(networkTargets.map((target) => target.peer)).size === 1;

  const nodeChip = (target: FilePeerTarget, compact = false): JSX.Element => {
    const name = peerLabel(target);
    const title = singlePeerShares
      ? `${name} · node ${target.peer}${target.share_id ? ` · ${label(locale, "file.page.target.share_short")} ${target.share_id}` : ""}`
      : `${name} · node ${target.peer}`;
    return (
      <span className="fp-node-chip" title={title}>
        <span className="fp-node-avatar" aria-hidden="true">
          {initialsOf(name)}
        </span>
        {!compact && <span>{name}</span>}
      </span>
    );
  };

  const transferDisplayName = (status: FileTransferStatus): string => {
    const origin = transferOriginRef.current.get(status.operation_id);
    return origin ? entryName(origin.path) : status.operation_id.slice(0, 10);
  };

  const transferPeerLabel = (status: FileTransferStatus): string | null => {
    const origin = transferOriginRef.current.get(status.operation_id);
    if (!origin) return null;
    const target = targets.find((item) => item.peer === origin.peer);
    return target ? peerLabel(target) : origin.peer.slice(0, 8);
  };

  const renderStatusLine = (): JSX.Element | null => {
    if (targetsState === "error") {
      return (
        <div className="fp-alert" role="alert">
          <AlertTriangle size={15} />
          <strong>{label(locale, targetsError?.titleKey ?? "file.page.error.generic")}</strong>
          <span>{targetsError?.detail}</span>
          <button className="icon-button" type="button" onClick={() => {
            const controller = new AbortController();
            void loadTargets(controller.signal);
          }} title={label(locale, "file.page.retry")}>
            <RefreshCw size={15} />
          </button>
        </div>
      );
    }
    if (directoryState === "error" && directoryError) {
      return (
        <div className="fp-alert" role="alert">
          <AlertTriangle size={15} />
          <strong>{label(locale, directoryError.titleKey)}</strong>
          <span>{directoryError.detail}</span>
          <button className="icon-button" type="button" onClick={refreshDirectory} title={label(locale, "file.page.retry")}>
            <RefreshCw size={15} />
          </button>
        </div>
      );
    }
    if (uploadError) {
      return (
        <div className="fp-alert" role="alert">
          <AlertTriangle size={15} />
          <strong>{label(locale, uploadError.titleKey)}</strong>
          <span>{uploadError.detail}</span>
        </div>
      );
    }
    if (downloadError) {
      return (
        <div className="fp-alert" role="alert">
          <AlertTriangle size={15} />
          <strong>{label(locale, downloadError.titleKey)}</strong>
          <span>{downloadError.detail}</span>
        </div>
      );
    }
    if (operationError) {
      return (
        <div className="fp-alert" role="alert">
          <AlertTriangle size={15} />
          <strong>{label(locale, operationError.titleKey)}</strong>
          <span>{operationError.detail}</span>
        </div>
      );
    }
    if (uploadNotice || operationNotice) {
      return (
        <div className="fp-notice" role="status">
          <Check size={15} />
          <span>{uploadNotice ?? operationNotice}</span>
        </div>
      );
    }
    return null;
  };

  return (
    <div className="fp-page" data-files-page>
      <div className="fp-toolbar">
        <button
          className="primary-button fp-upload-btn"
          type="button"
          disabled={targetsState !== "ready" || !uploadTarget || uploading}
          onClick={() => uploadInputRef.current?.click()}
          title={uploadTarget ? `${label(locale, "files.upload_to")} ${peerLabel(uploadTarget)}` : undefined}
        >
          {uploading ? <LoaderCircle className="spin" size={15} /> : <Upload size={15} />}
          {uploading ? label(locale, "file.page.uploading") : label(locale, "file.page.upload")}
        </button>
        <div className="fp-spacer" />
        <span
          className={`fp-cap-pill ${localFileState === "enabled" ? "good" : "warn"}`}
          title={label(locale, "file.page.local_state.detail")}
        >
          <HardDrive size={13} />
          {label(locale, `status.capability.${localFileState}`)}
        </span>
        {!restricted ? (
          <button
            className="icon-button fp-transfers-btn"
            type="button"
            onClick={() => setTransfersOpen(true)}
            aria-label={label(locale, "file.page.transfers.title")}
            title={label(locale, "file.page.transfers.title")}
          >
            <ArrowLeftRight size={17} />
            {activeTransfers > 0 ? (
              <span className="fp-count-badge">{activeTransfers}</span>
            ) : null}
          </button>
        ) : null}
      </div>

      <input
        ref={uploadInputRef}
        type="file"
        multiple
        onChange={onUploadInputChange}
        disabled={uploading}
        hidden
      />

      {targetsState === "ready" && targets.length === 0 ? (
        <div className="fp-state-line center" role="status">
          <Users size={18} />
          <div>
            <strong>{label(locale, "file.page.no_targets.title")}</strong>{" "}
            <span>{label(locale, "file.page.no_targets.detail")}</span>
          </div>
        </div>
      ) : null}

      {networkTargets.length > 0 ? (
        <div className="fp-dfiles-shell">
          <aside className="fp-sidebar" aria-label={isZh ? "节点与分类" : "Nodes & Filters"}>
            <div className="fp-side-section">
              <div className="fp-side-title">{isZh ? "共享节点" : "Shared Nodes"}</div>
              <button
                type="button"
                className={`fp-side-item${nodeFilterKey === "all" ? " is-active" : ""}`}
                onClick={() => {
                  setNodeFilterKey("all");
                  setSelectedKeys(new Set());
                }}
              >
                <Users size={14} />
                <span className="fp-side-name">{isZh ? "全部节点" : "All nodes"}</span>
                <span className="fp-side-count">{networkTargets.length}</span>
              </button>
              {networkTargets.map((target) => {
                const tk = targetKey(target);
                const count = dirMap[tk]?.listing?.entries.length;
                const hasErr = Boolean(dirMap[tk]?.error);
                return (
                  <button
                    key={tk}
                    type="button"
                    className={`fp-side-item${nodeFilterKey === tk ? " is-active" : ""}`}
                    onClick={() => {
                      setNodeFilterKey(tk);
                      setUploadTargetKeyState(tk);
                      setSelectedKeys(new Set());
                    }}
                    title={peerLabel(target)}
                  >
                    <Server size={14} className={hasErr ? "fp-ico-warn" : "fp-ico-ok"} />
                    <span className="fp-side-name">{peerLabel(target)}</span>
                    {count !== undefined ? <span className="fp-side-count">{count}</span> : null}
                  </button>
                );
              })}
            </div>
            <div className="fp-side-section">
              <div className="fp-side-title">{isZh ? "文件类型" : "Categories"}</div>
              {(
                [
                  ["all", isZh ? "全部文件" : "All files", HardDrive],
                  ["folder", isZh ? "文件夹" : "Folders", Folder],
                  ["image", isZh ? "图片" : "Images", FileImage],
                  ["doc", isZh ? "文档与代码" : "Docs & Code", FileText],
                  ["media", isZh ? "音视频" : "Media", Film],
                  ["archive", isZh ? "压缩包" : "Archives", Archive],
                ] as const
              ).map(([cat, title, Icon]) => (
                <button
                  key={cat}
                  type="button"
                  className={`fp-side-item${categoryFilter === cat ? " is-active" : ""}`}
                  onClick={() => setCategoryFilter(cat)}
                >
                  <Icon size={14} />
                  <span className="fp-side-name">{title}</span>
                </button>
              ))}
            </div>
          </aside>

          <div className="fp-main">
          <div className="fp-crumb-row">
            <div className="fp-nav-btns">
              <button
                className="icon-button"
                type="button"
                onClick={historyBack}
                disabled={historyRef.current.index <= 0}
                title={isZh ? "后退" : "Back"}
                aria-label={isZh ? "后退" : "Back"}
              >
                <ArrowLeft size={14} />
              </button>
              <button
                className="icon-button"
                type="button"
                onClick={historyForward}
                disabled={historyRef.current.index >= historyRef.current.stack.length - 1}
                title={isZh ? "前进" : "Forward"}
                aria-label={isZh ? "前进" : "Forward"}
              >
                <ArrowRight size={14} />
              </button>
              <button
                className="icon-button"
                type="button"
                onClick={() =>
                  navigateDirectory(directoryPath.split("/").slice(0, -1).join("/"))
                }
                disabled={!directoryPath}
                aria-label={label(locale, "file.page.up")}
                title={label(locale, "file.page.up")}
              >
                <ArrowUp size={14} />
              </button>
            </div>
            <nav className="fp-crumb" aria-label={label(locale, "file.page.breadcrumb")}>
              <button
                type="button"
                onClick={() => navigateDirectory("")}
                aria-current={!directoryPath ? "page" : undefined}
              >
                {label(locale, "file.page.root")}
              </button>
              {segments.map((segment, index) => (
                <span key={segment.path} style={{ display: "inline-flex", alignItems: "center", minWidth: 0 }}>
                  <span className="fp-crumb-sep" aria-hidden="true">/</span>
                  <button
                    type="button"
                    onClick={() => navigateDirectory(segment.path)}
                    aria-current={index === segments.length - 1 ? "page" : undefined}
                  >
                    {segment.name}
                  </button>
                </span>
              ))}
            </nav>
            <div className="fp-view-controls">
              <button
                className="icon-button"
                type="button"
                onClick={() => {
                  const order: FileSortBy[] = ["name", "size", "modified"];
                  const next = order[(order.indexOf(sortBy) + 1) % order.length];
                  setSortBy(next);
                }}
                title={
                  isZh
                    ? `排序：${sortBy === "name" ? "名称" : sortBy === "size" ? "大小" : "修改时间"}`
                    : `Sort: ${sortBy}`
                }
              >
                <ArrowUpDown size={14} />
              </button>
              <button
                className={`icon-button${viewMode === "list" ? " is-active" : ""}`}
                type="button"
                onClick={() => setViewMode("list")}
                title={isZh ? "列表视图" : "List view"}
                aria-label={isZh ? "列表视图" : "List view"}
              >
                <List size={14} />
              </button>
              <button
                className={`icon-button${viewMode === "grid" ? " is-active" : ""}`}
                type="button"
                onClick={() => setViewMode("grid")}
                title={isZh ? "网格视图" : "Grid view"}
                aria-label={isZh ? "网格视图" : "Grid view"}
              >
                <LayoutGrid size={14} />
              </button>
              <button
                className="icon-button"
                type="button"
                onClick={() => openOperationDialog({ kind: "create_directory" })}
                disabled={directoryState !== "ready" || operationBusy || !uploadTarget}
                aria-label={label(locale, "file.page.create_directory")}
                title={label(locale, "file.page.create_directory")}
              >
                <FolderPlus size={15} />
              </button>
              <button
                className="icon-button"
                type="button"
                onClick={refreshDirectory}
                disabled={directoryState === "loading"}
                aria-label={label(locale, "file.page.refresh")}
                title={label(locale, "file.page.refresh")}
              >
                <RefreshCw className={directoryState === "loading" ? "spin" : ""} size={15} />
              </button>
            </div>
            <label className="fp-filter">
              <Search size={14} aria-hidden="true" />
              <input
                type="search"
                value={directoryFilter}
                onChange={(event) => setDirectoryFilter(event.target.value)}
                aria-label={label(locale, "file.page.directory.filter")}
                placeholder={label(locale, "file.page.directory.filter")}
              />
            </label>
          </div>

          {selectedKeys.size > 0 && (
            <div className="fp-batch-bar">
              <span>{isZh ? `已选 ${selectedKeys.size} 项` : `${selectedKeys.size} selected`}</span>
              <div className="fp-batch-actions">
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => {
                    const targetsToDl = visibleRows.filter((r) => selectedKeys.has(r.key) && !r.isDirectory);
                    targetsToDl.forEach((r) => void downloadRow(r));
                  }}
                >
                  <ArrowDownToLine size={13} />
                  {isZh ? "批量下载" : "Download"}
                </button>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => setSelectedKeys(new Set())}
                >
                  {isZh ? "取消选择" : "Clear"}
                </button>
              </div>
            </div>
          )}

          <div
            className={`fp-upload-bar${dragging ? " is-drag" : ""}`}
            role="presentation"
            onClick={() => uploadInputRef.current?.click()}
            onDragOver={(event) => {
              event.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onTableDrop}
          >
            <Upload size={14} />
            <span className="fp-upload-hint">
              {uploading
                ? label(locale, "file.page.uploading")
                : label(locale, "files.upload_hint")}
            </span>
            <span className="fp-upload-target">
              {networkTargets.length > 1 ? (
                <Select
                  value={uploadTarget ? targetKey(uploadTarget) : ""}
                  onChange={(event) => {
                    event.stopPropagation();
                    setUploadTargetKeyState(event.target.value);
                  }}
                  onClick={(event) => event.stopPropagation()}
                  aria-label={label(locale, "files.upload_target_node")}
                >
                  {networkTargets.map((target) => (
                    <option key={targetKey(target)} value={targetKey(target)} title={`node ${target.peer}`}>
                      {peerLabel(target)}{shareSuffix(target)}
                    </option>
                  ))}
                </Select>
              ) : uploadTarget ? (
                nodeChip(uploadTarget)
              ) : null}
            </span>
          </div>

          <div
            className={`fp-table-wrap${dragging ? " is-drag" : ""}`}
            onDragOver={(event) => {
              event.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onTableDrop}
            onContextMenu={(event) => {
              event.preventDefault();
              setCtxMenu({ x: event.clientX, y: event.clientY, row: null });
            }}
          >
            {tableBusy ? (
              <div className="fp-state-line center" role="status">
                <LoaderCircle className="spin" size={16} />
                <span>{label(locale, "file.page.directory.loading")}</span>
              </div>
            ) : directoryState === "error" && rows.length === 0 ? null : (
              <>
                {visibleRows.length === 0 ? (
                  <div className="fp-state-line center" role="status">
                    <FolderOpen size={18} />
                    <span>
                      {label(locale, filter ? "file.page.directory.no_matches" : "file.page.directory.empty")}
                      {filter && anyTruncated ? ` · ${label(locale, "file.page.directory.filter_partial")}` : ""}
                    </span>
                  </div>
                ) : viewMode === "grid" ? (
                  <div className="fp-grid">
                    {visibleRows.map((row) => {
                      const checked = selectedKeys.has(row.key);
                      return (
                        <div
                          key={row.key}
                          className={`fp-grid-card${checked ? " is-selected" : ""}`}
                          onClick={() => toggleSelect(row.key)}
                          onDoubleClick={() => void openPreview(row)}
                          onContextMenu={(event) => {
                            event.preventDefault();
                            event.stopPropagation();
                            setCtxMenu({ x: event.clientX, y: event.clientY, row });
                          }}
                          title={row.path}
                        >
                          <div className="fp-grid-icon">{renderFileTypeIcon(row, 30)}</div>
                          <div className="fp-grid-name">{row.name}</div>
                          <div className="fp-grid-meta">
                            {row.isDirectory ? label(locale, "file.page.folder") : formatBytes(locale, row.size)}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <table className="fp-table">
                    <thead>
                      <tr>
                        <th className="fp-col-check">
                          <input
                            type="checkbox"
                            checked={visibleRows.length > 0 && visibleRows.every((r) => selectedKeys.has(r.key))}
                            onChange={(event) => {
                              if (event.target.checked) {
                                setSelectedKeys(new Set(visibleRows.map((r) => r.key)));
                              } else {
                                setSelectedKeys(new Set());
                              }
                            }}
                            aria-label={isZh ? "全选" : "Select all"}
                          />
                        </th>
                        <th>
                          <button
                            type="button"
                            className="fp-th-sort"
                            onClick={() => {
                              if (sortBy === "name") setSortDir((d) => (d === "asc" ? "desc" : "asc"));
                              else { setSortBy("name"); setSortDir("asc"); }
                            }}
                          >
                            {label(locale, "file.page.table.name")}
                          </button>
                        </th>
                        <th className="fp-col-size">
                          <button
                            type="button"
                            className="fp-th-sort"
                            onClick={() => {
                              if (sortBy === "size") setSortDir((d) => (d === "asc" ? "desc" : "asc"));
                              else { setSortBy("size"); setSortDir("desc"); }
                            }}
                          >
                            {label(locale, "file.page.table.size")}
                          </button>
                        </th>
                        <th className="fp-col-time">
                          <button
                            type="button"
                            className="fp-th-sort"
                            onClick={() => {
                              if (sortBy === "modified") setSortDir((d) => (d === "asc" ? "desc" : "asc"));
                              else { setSortBy("modified"); setSortDir("desc"); }
                            }}
                          >
                            {label(locale, "file.page.table.modified")}
                          </button>
                        </th>
                        <th className="fp-col-source">{label(locale, "files.source_node")}</th>
                        <th className="fp-col-actions">
                          <span className="sr-only">
                            {label(locale, "file.page.table.actions")}
                          </span>
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {visibleRows.map((row) => {
                        const checked = selectedKeys.has(row.key);
                        const canPreview = !row.isDirectory && previewKindOf(row.name) !== null;
                        return (
                        <tr
                          key={row.key}
                          data-file-path={row.path}
                          className={checked ? "is-selected" : undefined}
                          onDoubleClick={() => void openPreview(row)}
                          onContextMenu={(event) => {
                            event.preventDefault();
                            event.stopPropagation();
                            setCtxMenu({ x: event.clientX, y: event.clientY, row });
                          }}
                        >
                          <td className="fp-col-check">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleSelect(row.key)}
                              aria-label={row.name}
                            />
                          </td>
                          <td className="fp-name-cell">
                            <button
                              className="fp-name-btn"
                              type="button"
                              onClick={() => {
                                if (row.isDirectory) navigateDirectory(row.path);
                                else if (canPreview) void openPreview(row);
                              }}
                              title={row.path}
                            >
                              {renderFileTypeIcon(row, 15)}
                              <span>{row.name}</span>
                            </button>
                          </td>
                          <td className="fp-col-size" title={label(locale, "file.page.table.size")}>
                            {row.isDirectory ? label(locale, "file.page.folder") : formatBytes(locale, row.size)}
                          </td>
                          <td
                            className="fp-col-time"
                            title={
                              row.modifiedAt
                                ? formatTimestamp(locale, row.modifiedAt)
                                : label(locale, "file.page.table.modified")
                            }
                          >
                            {row.modifiedAt ? shortTime(row.modifiedAt) : label(locale, "common.unknown")}
                          </td>
                          <td className="fp-col-source">
                            <div className="fp-node-chips">
                              {row.sources.slice(0, 2).map((source) => (
                                <span key={targetKey(source)}>{nodeChip(source)}</span>
                              ))}
                              {row.sources.length > 2 ? (
                                <span
                                  className="fp-node-more"
                                  title={row.sources
                                    .slice(2)
                                    .map((source) => `${peerLabel(source)} (${source.peer})`)
                                    .join("\n")}
                                >
                                  +{row.sources.length - 2}
                                </span>
                              ) : null}
                            </div>
                          </td>
                          <td className="fp-col-actions">
                            <div className="fp-row-actions">
                              {canPreview ? (
                                <button
                                  className="icon-button"
                                  type="button"
                                  onClick={() => void openPreview(row)}
                                  title={isZh ? "预览" : "Preview"}
                                  aria-label={isZh ? "预览" : "Preview"}
                                >
                                  <Eye size={14} />
                                </button>
                              ) : null}
                              {!row.isDirectory ? (
                                <button
                                  className="icon-button"
                                  type="button"
                                  onClick={() => void downloadRow(row)}
                                  disabled={downloadingPath !== null || row.size > MAX_WEB_FILE_BYTES || operationBusy}
                                  data-file-action="download"
                                  aria-label={tr(locale, "file.page.download_aria", { name: row.name })}
                                  title={label(locale, "file.page.download")}
                                >
                                  {downloadingPath === row.path ? (
                                    <LoaderCircle className="spin" size={14} />
                                  ) : (
                                    <ArrowDownToLine size={14} />
                                  )}
                                </button>
                              ) : null}
                              <button
                                className="icon-button"
                                type="button"
                                onClick={() =>
                                  openOperationDialog({
                                    kind: "rename",
                                    entry: {
                                      path: row.path,
                                      is_directory: row.isDirectory,
                                      size: row.size,
                                      modified_at_unix_ms: row.modifiedAt,
                                    },
                                    target: row.sources[0],
                                  })
                                }
                                disabled={operationBusy}
                                data-file-action="rename"
                                aria-label={tr(locale, "file.page.rename_aria", { name: row.name })}
                                title={label(locale, "file.page.rename")}
                              >
                                <Pencil size={14} />
                              </button>
                              <button
                                className="icon-button danger"
                                type="button"
                                onClick={() => void deleteEntry({
                                  path: row.path,
                                  is_directory: row.isDirectory,
                                  size: row.size,
                                  modified_at_unix_ms: row.modifiedAt,
                                }, row.sources[0])}
                                disabled={operationBusy}
                                data-file-action="delete"
                                aria-label={tr(locale, "file.page.delete_aria", { name: row.name })}
                                title={label(locale, "file.page.delete")}
                              >
                                <Trash2 size={14} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                      })}
                    </tbody>
                  </table>
                )}
                {hasMore ? (
                  <div className="fp-load-more-row">
                    <button
                      className="secondary-button"
                      type="button"
                      onClick={() => void loadMore()}
                      disabled={loadingMore}
                    >
                      {loadingMore ? <LoaderCircle className="spin" size={14} /> : <Folder size={14} />}
                      {label(locale, loadingMore ? "file.page.loading" : "file.page.load_more")}
                    </button>
                  </div>
                ) : null}
              </>
            )}
          </div>
          </div>
        </div>
      ) : null}

      {ctxMenu && (
        <div
          className="fp-ctx-menu"
          style={{ left: Math.min(ctxMenu.x, window.innerWidth - 200), top: Math.min(ctxMenu.y, window.innerHeight - 260) }}
          onPointerDown={(e) => e.stopPropagation()}
        >
          {ctxMenu.row ? (
            <>
              <button type="button" onClick={() => { const r = ctxMenu.row!; setCtxMenu(null); void openPreview(r); }}>
                {ctxMenu.row.isDirectory ? <FolderOpen size={14} /> : <Eye size={14} />}
                <span>{ctxMenu.row.isDirectory ? (isZh ? "打开" : "Open") : (isZh ? "预览 / 打开" : "Preview")}</span>
              </button>
              {!ctxMenu.row.isDirectory && (
                <button type="button" onClick={() => { const r = ctxMenu.row!; setCtxMenu(null); void downloadRow(r); }}>
                  <ArrowDownToLine size={14} />
                  <span>{isZh ? "下载" : "Download"}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  const r = ctxMenu.row!;
                  setCtxMenu(null);
                  openOperationDialog({
                    kind: "rename",
                    entry: { path: r.path, is_directory: r.isDirectory, size: r.size, modified_at_unix_ms: r.modifiedAt },
                    target: r.sources[0],
                  });
                }}
              >
                <Pencil size={14} />
                <span>{isZh ? "重命名" : "Rename"}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  const p = ctxMenu.row!.path;
                  setCtxMenu(null);
                  void writeClipboardText(p).catch(() => {});
                }}
              >
                <Copy size={14} />
                <span>{isZh ? "复制路径" : "Copy path"}</span>
              </button>
              <button type="button" onClick={() => { const r = ctxMenu.row!; setCtxMenu(null); setPropsRow(r); }}>
                <Info size={14} />
                <span>{isZh ? "属性详情" : "Properties"}</span>
              </button>
              <div className="fp-ctx-sep" />
              <button
                type="button"
                className="is-danger"
                onClick={() => {
                  const r = ctxMenu.row!;
                  setCtxMenu(null);
                  void deleteEntry({ path: r.path, is_directory: r.isDirectory, size: r.size, modified_at_unix_ms: r.modifiedAt }, r.sources[0]);
                }}
              >
                <Trash2 size={14} />
                <span>{isZh ? "删除" : "Delete"}</span>
              </button>
            </>
          ) : (
            <>
              <button type="button" onClick={() => { setCtxMenu(null); openOperationDialog({ kind: "create_directory" }); }}>
                <FolderPlus size={14} />
                <span>{isZh ? "新建文件夹" : "New folder"}</span>
              </button>
              <button type="button" onClick={() => { setCtxMenu(null); uploadInputRef.current?.click(); }}>
                <Upload size={14} />
                <span>{isZh ? "上传文件" : "Upload files"}</span>
              </button>
              <button type="button" onClick={() => { setCtxMenu(null); refreshDirectory(); }}>
                <RefreshCw size={14} />
                <span>{isZh ? "刷新目录" : "Refresh"}</span>
              </button>
              <button type="button" onClick={() => { setCtxMenu(null); setViewMode((m) => (m === "list" ? "grid" : "list")); }}>
                {viewMode === "list" ? <LayoutGrid size={14} /> : <List size={14} />}
                <span>{viewMode === "list" ? (isZh ? "切换网格视图" : "Grid view") : (isZh ? "切换列表视图" : "List view")}</span>
              </button>
            </>
          )}
        </div>
      )}

      {preview && (
        <Dialog.Root open onOpenChange={(open) => { if (!open) closePreview(); }}>
          <Dialog.Portal>
            <Dialog.Overlay className="dialog-overlay" />
            <Dialog.Content className="dialog-content fp-preview-dialog">
              <div className="card-heading">
                <div>
                  <Dialog.Title asChild>
                    <h3>{preview.row.name}</h3>
                  </Dialog.Title>
                  <p>{formatBytes(locale, preview.row.size)} · {preview.row.path}</p>
                </div>
                <div style={{ display: "inline-flex", gap: 6 }}>
                  <button className="secondary-button" type="button" onClick={() => void downloadRow(preview.row)}>
                    <ArrowDownToLine size={14} />
                    {isZh ? "下载" : "Download"}
                  </button>
                  <button className="icon-button" type="button" onClick={closePreview} aria-label={isZh ? "关闭" : "Close"}>
                    <X size={16} />
                  </button>
                </div>
              </div>
              <div className="fp-preview-body">
                {preview.loading ? (
                  <div className="fp-state-line center"><LoaderCircle className="spin" size={18} /><span>{isZh ? "正在高速加载预览…" : "Loading preview…"}</span></div>
                ) : preview.error ? (
                  <div className="fp-alert"><AlertTriangle size={15} /><span>{preview.error}</span></div>
                ) : preview.kind === "image" && preview.url ? (
                  <img src={preview.url} alt={preview.row.name} className="fp-preview-img" />
                ) : preview.kind === "video" && preview.url ? (
                  <video src={preview.url} controls autoPlay className="fp-preview-video" />
                ) : preview.kind === "audio" && preview.url ? (
                  <audio src={preview.url} controls autoPlay className="fp-preview-audio" />
                ) : (
                  <pre className="fp-preview-code">{preview.text ?? ""}</pre>
                )}
              </div>
            </Dialog.Content>
          </Dialog.Portal>
        </Dialog.Root>
      )}

      {propsRow && (
        <Dialog.Root open onOpenChange={(open) => { if (!open) setPropsRow(null); }}>
          <Dialog.Portal>
            <Dialog.Overlay className="dialog-overlay" />
            <Dialog.Content className="dialog-content confirm-dialog">
              <div className="card-heading">
                <Dialog.Title asChild><h3>{propsRow.name}</h3></Dialog.Title>
                <button className="icon-button" type="button" onClick={() => setPropsRow(null)}><X size={16} /></button>
              </div>
              <dl className="fp-props-dl">
                <dt>{isZh ? "完整路径" : "Path"}</dt>
                <dd>{propsRow.path}</dd>
                <dt>{isZh ? "类型" : "Type"}</dt>
                <dd>{propsRow.isDirectory ? (isZh ? "文件夹" : "Folder") : (fileExt(propsRow.name).toUpperCase() || (isZh ? "文件" : "File"))}</dd>
                <dt>{isZh ? "大小" : "Size"}</dt>
                <dd>{propsRow.isDirectory ? "—" : `${formatBytes(locale, propsRow.size)} (${propsRow.size.toLocaleString()} B)`}</dd>
                <dt>{isZh ? "修改时间" : "Modified"}</dt>
                <dd>{propsRow.modifiedAt ? formatTimestamp(locale, propsRow.modifiedAt) : "—"}</dd>
                <dt>{isZh ? "所在节点" : "Nodes"}</dt>
                <dd>{propsRow.sources.map((s) => peerLabel(s)).join("、")}</dd>
              </dl>
            </Dialog.Content>
          </Dialog.Portal>
        </Dialog.Root>
      )}

      {renderStatusLine()}

      {!restricted ? (
        <Dialog.Root open={transfersOpen} onOpenChange={setTransfersOpen}>
          {transfersOpen ? (
            <Dialog.Portal>
              <Dialog.Overlay className="dialog-overlay" />
              <Dialog.Content className="dialog-content fp-transfers-dialog">
                <div className="card-heading">
                  <div>
                    <Dialog.Title asChild>
                      <h3>{label(locale, "file.page.transfers.title")}</h3>
                    </Dialog.Title>
                    <p>
                      {tr(locale, "file.page.transfers.detail", {
                        active: activeTransfers,
                      })}
                    </p>
                  </div>
                  <div className="file-transfers-tools" style={{ display: "inline-flex", gap: 4 }}>
                    <button
                      className="icon-button"
                      type="button"
                      onClick={refreshTransfers}
                      disabled={transfersState === "loading"}
                      aria-label={label(locale, "file.page.refresh")}
                      title={label(locale, "file.page.refresh")}
                    >
                      <RefreshCw className={transfersState === "loading" ? "spin" : ""} size={16} />
                    </button>
                    <Dialog.Close asChild>
                      <button
                        className="icon-button"
                        type="button"
                        aria-label={label(locale, "file.page.transfers.close")}
                      >
                        <X size={17} />
                      </button>
                    </Dialog.Close>
                  </div>
                </div>

                {transfersState === "error" && transfersError ? (
                  <div className="fp-alert" role="alert">
                    <AlertTriangle size={15} />
                    <strong>{label(locale, transfersError.titleKey)}</strong>
                    <span>{transfersError.detail}</span>
                  </div>
                ) : null}

                {transfers.length === 0 ? (
                  <div className="fp-state-line center" role="status">
                    <ArrowDownToLine size={18} />
                    <span>{label(locale, "file.page.transfers.empty")}</span>
                  </div>
                ) : (
                  <div className="fp-tx-list">
                    {[...transfers]
                      .sort((a, b) => {
                        const aActive = isActiveTransfer(a) ? 0 : 1;
                        const bActive = isActiveTransfer(b) ? 0 : 1;
                        if (aActive !== bActive) return aActive - bActive;
                        return b.updated_at_unix_ms - a.updated_at_unix_ms;
                      })
                      .map((status) => {
                        const paused = status.state === "paused";
                        const canPause = status.state === "active" || status.state === "queued";
                        const terminal = !isActiveTransfer(status);
                        const busyPrefix = `${status.transfer_id}\u0000${status.operation_id}\u0000`;
                        const busy = controlBusy?.startsWith(busyPrefix) ?? false;
                        const progress = transferProgress(status);
                        const sample = speedRef.current.get(
                          `${status.transfer_id}\u0000${status.operation_id}`,
                        );
                        const speed =
                          !terminal && sample?.speed != null
                            ? `${formatBytes(locale, Math.round(sample.speed))}/s`
                            : null;
                        const peerName = transferPeerLabel(status);
                        const name = transferDisplayName(status);
                        return (
                          <article className="fp-tx-row" key={`${status.transfer_id}:${status.operation_id}`}>
                            <div className={`fp-tx-dir${status.direction === "download" ? " download" : ""}`}>
                              {status.direction === "upload" ? (
                                <ArrowUpFromLine size={16} />
                              ) : (
                                <ArrowDownToLine size={16} />
                              )}
                            </div>
                            <div className="fp-tx-main">
                              <div className="fp-tx-title">
                                <strong title={name}>{name}</strong>
                                <span
                                  className={`status-pill ${transferStateTone(status.state)}`}
                                  title={status.error_code ?? undefined}
                                >
                                  {label(locale, transferStateKey(status.state))}
                                </span>
                              </div>
                              <div className="fp-tx-meta">
                                <span>
                                  {label(
                                    locale,
                                    `file.page.transfer.direction.${status.direction}`,
                                  )}
                                </span>
                                {peerName ? (
                                  <span className="fp-node-chip" title={`node ${transferOriginRef.current.get(status.operation_id)?.peer ?? ""}`}>
                                    <span className="fp-node-avatar" aria-hidden="true">
                                      {initialsOf(peerName)}
                                    </span>
                                    <span>{peerName}</span>
                                  </span>
                                ) : null}
                                {speed ? (
                                  <span title={label(locale, "files.throughput")}>
                                    <Zap size={11} style={{ verticalAlign: -1 }} /> {speed}
                                  </span>
                                ) : null}
                              </div>
                            </div>
                            <div className="fp-tx-bar">
                              <progress
                                max={100}
                                value={progress}
                                aria-label={tr(locale, "file.page.transfer.progress_aria", {
                                  direction: label(locale, `file.page.transfer.direction.${status.direction}`),
                                })}
                              />
                              <span title={formatTimestamp(locale, status.updated_at_unix_ms)}>
                                {tr(locale, "file.page.transfer.progress", {
                                  transferred: formatBytes(locale, status.transferred_bytes),
                                  total: formatBytes(locale, status.total_bytes),
                                })}
                                {" · "}
                                {shortTime(status.updated_at_unix_ms)}
                              </span>
                            </div>
                            {!terminal ? (
                              <div className="fp-tx-actions">
                                {canPause ? (
                                  <button
                                    className="icon-button"
                                    type="button"
                                    onClick={() => void controlTransfer(status, "pause")}
                                    disabled={busy}
                                    aria-label={label(locale, "file.page.pause")}
                                    title={label(locale, "file.page.pause")}
                                  >
                                    {busy ? <LoaderCircle className="spin" size={14} /> : <Pause size={14} />}
                                  </button>
                                ) : null}
                                {paused ? (
                                  <button
                                    className="icon-button"
                                    type="button"
                                    onClick={() => void controlTransfer(status, "resume")}
                                    disabled={busy}
                                    aria-label={label(locale, "file.page.resume")}
                                    title={label(locale, "file.page.resume")}
                                  >
                                    {busy ? <LoaderCircle className="spin" size={14} /> : <Play size={14} />}
                                  </button>
                                ) : null}
                                <button
                                  className="icon-button danger"
                                  type="button"
                                  onClick={() => void controlTransfer(status, "cancel")}
                                  disabled={busy}
                                  aria-label={label(locale, "file.page.cancel")}
                                  title={label(locale, "file.page.cancel")}
                                >
                                  {busy ? <LoaderCircle className="spin" size={14} /> : <Trash2 size={14} />}
                                </button>
                              </div>
                            ) : null}
                          </article>
                        );
                      })}
                  </div>
                )}
              </Dialog.Content>
            </Dialog.Portal>
          ) : null}
        </Dialog.Root>
      ) : null}

      <Dialog.Root
        open={operationDialog !== null}
        onOpenChange={(open) => {
          if (!open && !operationBusy) {
            setOperationDialog(null);
            setOperationError(null);
          }
        }}
      >
        {operationDialog ? (
          <Dialog.Portal>
            <Dialog.Overlay className="dialog-overlay" />
            <Dialog.Content
              className={`dialog-content confirm-dialog file-operation-dialog${operationDialog.kind === "delete" ? " danger-confirm-dialog" : ""}`}
              onEscapeKeyDown={(event) => { if (operationBusy) event.preventDefault(); }}
              onPointerDownOutside={(event) => { if (operationBusy) event.preventDefault(); }}
            >
              <div className="dialog-heading">
                <div className="dialog-icon">
                  {operationDialog.kind === "create_directory" ? <FolderPlus size={20} /> :
                    operationDialog.kind === "rename" ? <Pencil size={20} /> : <Trash2 size={20} />}
                </div>
                <div>
                  <Dialog.Title>
                    {label(locale, operationDialog.kind === "create_directory" ? "file.page.create_directory" :
                      operationDialog.kind === "rename" ? "file.page.rename" : "file.page.delete")}
                  </Dialog.Title>
                  <Dialog.Description>
                    {operationDialog.kind === "delete"
                      ? operationDialog.entry.is_directory
                        ? tr(locale, "file.page.delete_directory_detail", { name: entryName(operationDialog.entry.path) })
                        : tr(locale, "file.page.delete_file_detail", { name: entryName(operationDialog.entry.path) })
                      : label(locale, operationDialog.kind === "create_directory" ? "file.page.create_directory_detail" : "file.page.rename_detail")}
                  </Dialog.Description>
                </div>
              </div>
              {operationDialog.kind !== "delete" ? (
                <label className="form-field file-operation-name-field">
                  <span>{label(locale, "file.page.name")}</span>
                  <input
                    autoFocus
                    value={operationName}
                    maxLength={255}
                    onChange={(event) => setOperationName(event.target.value)}
                    onKeyDown={(event) => { if (event.key === "Enter") void submitFileOperation(); }}
                  />
                </label>
              ) : null}
              {operationError ? (
                <div className="fp-alert" role="alert">
                  <strong>{label(locale, operationError.titleKey)}</strong>
                  <span>{operationError.detail}</span>
                </div>
              ) : null}
              <div className="dialog-actions">
                <Dialog.Close asChild>
                  <button className="secondary-button" type="button" disabled={operationBusy}>
                    {label(locale, "common.cancel")}
                  </button>
                </Dialog.Close>
                <button
                  className={operationDialog.kind === "delete" ? "danger-button" : "primary-button"}
                  type="button"
                  onClick={() => void submitFileOperation()}
                  disabled={operationBusy || (operationDialog.kind !== "delete" && !operationName.trim())}
                >
                  {operationBusy ? <LoaderCircle className="spin" size={15} /> :
                    operationDialog.kind === "delete" ? <Trash2 size={15} /> :
                      operationDialog.kind === "rename" ? <Pencil size={15} /> : <FolderPlus size={15} />}
                  {operationBusy ? label(locale, "file.page.operation.pending") :
                    label(locale, operationDialog.kind === "delete" ? "file.page.delete" :
                      operationDialog.kind === "rename" ? "file.page.rename" : "file.page.create_directory")}
                </button>
              </div>
            </Dialog.Content>
          </Dialog.Portal>
        ) : null}
      </Dialog.Root>
    </div>
  );
}
